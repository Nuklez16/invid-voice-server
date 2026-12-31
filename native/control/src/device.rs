//! The wire byte sequences are fixed by src/e2ee.ts and src/nativeRelay.ts.
//! Never accept a device identifier without both signatures and matching pins.
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    v: u8,
    user_id: u64,
    device_id: String,
    x25519: String,
    mlkem: String,
    ed25519: String,
    created_at: u64,
    sig: String,
}

#[derive(PartialEq, Eq)]
struct Pin {
    owner: u64,
    x: [u8; 32],
    kem: [u8; 1184],
    ed: [u8; 32],
}

fn fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    (B64.decode_slice(s, &mut bytes).ok()? == N).then_some(bytes)
}

impl Bundle {
    fn pin(&self, user: u64, device: &str) -> Option<Pin> {
        if self.v != 1
            || self.user_id != user
            || self.device_id != device
            || self.created_at > 9_007_199_254_740_991
        {
            return None;
        }
        fixed::<16>(device)?;
        let pin = Pin {
            owner: user,
            x: fixed(&self.x25519)?,
            kem: fixed(&self.mlkem)?,
            ed: fixed(&self.ed25519)?,
        };
        let mut signed = b"invid-e2ee-device-v1\n".to_vec();
        serde_json::to_writer(
            &mut signed,
            &(
                1,
                user,
                device,
                &self.x25519,
                &self.mlkem,
                &self.ed25519,
                self.created_at,
            ),
        )
        .ok()?;
        UnparsedPublicKey::new(&ED25519, pin.ed)
            .verify(&signed, &fixed::<64>(&self.sig)?)
            .ok()?;
        Some(pin)
    }
}

pub(super) struct Member {
    pub roles: Vec<String>,
    pub server_muted: bool,
    pub timeout_until: Option<i64>,
    /// What they are called on this server, when not their account name.
    pub nickname: Option<String>,
}

/// One visible voice channel's rights for one member, as of registration.
#[derive(Clone)]
pub(crate) struct Voice {
    pub connect: bool,
    pub speak: bool,
    /// Screen sharing, when the channel allows it at all.
    pub share: bool,
    pub bitrate: u32,
    /// Channel audio mode, frozen by supporting clients until they rejoin.
    pub audio_mode: String,
    /// How many people the channel holds; 0 for no limit.
    pub limit: u32,
    /// The scrypt record of the channel's password, when it has one.
    pub password: Option<String>,
    /// For the reason given when someone can no longer be in it.
    pub name: String,
    /// May start a watch together session, and use it while in control.
    pub watch: bool,
    /// May record what is said there, with everyone shown that they do.
    pub record: bool,
    /// May be a priority speaker there.
    pub priority: bool,
    /// May whisper, to anyone in voice here, while in that channel.
    pub whisper: bool,
    /// May take control of watch together from someone else (with `watch`):
    /// holds `member.mute`, the server permission that silences others.
    pub moderate: bool,
    /// On the AFK channel, its timeout in minutes: nobody talks or shares there.
    pub afk: Option<u32>,
}

pub(super) struct Registered {
    pub events: Vec<Value>,
    pub member: Member,
    /// The device's Ed25519 key, which signs its MLS credential.
    pub signing_key: String,
    pub voice: std::collections::HashMap<String, Voice>,
    pub manage: bool,
    pub overseer: bool,
    pub frame_ms: u32,
    /// Every device a client may be asked to trust in a roster.
    pub devices: Vec<Value>,
    /// `member.known`, when this sign-in changes the member list.
    pub known: Option<Value>,
    pub visible: std::collections::HashSet<String>,
}

/// Why a device was not registered, when its app is to be told.
#[derive(Debug)]
struct Unregistered(Refused);

impl std::fmt::Display for Unregistered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.1)
    }
}
impl std::error::Error for Unregistered {}

fn unregistered(code: &'static str, message: &str) -> Box<dyn std::error::Error> {
    Box::new(Unregistered((code, message.to_owned())))
}

/// What a registration came to; the reason is there when the app is told it.
pub(super) type Saved = Result<Registered, Option<Refused>>;

pub(super) struct Registration {
    pub user: u64,
    pub name: String,
    pub avatar: Option<String>,
    pub device: String,
    pub challenge: String,
    pub record: Value,
    pub deadline: Instant,
    /// The hash of the token a bot signed in with.
    pub token: Option<String>,
}

impl Registration {
    fn verified(&self) -> Option<(Bundle, Pin)> {
        let bundle = Bundle::deserialize(self.record.get("bundle")?).ok()?;
        let pin = bundle.pin(self.user, &self.device)?;
        let mut signed = b"invid-device-proof-v2\n".to_vec();
        serde_json::to_writer(&mut signed, &(&self.device, &self.challenge)).ok()?;
        let proof = fixed::<64>(self.record["proof"].as_str()?)?;
        UnparsedPublicKey::new(&ED25519, pin.ed)
            .verify(&signed, &proof)
            .ok()?;
        Some((bundle, pin))
    }

    fn save(
        &self,
        db: &mut Connection,
        version: i64,
    ) -> Result<Registered, Box<dyn std::error::Error>> {
        let (bundle, pin) = self.verified().ok_or_else(|| {
            unregistered("invalid", "The device's keys or its proof are not valid.")
        })?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // An external writer may have revoked access or changed server policy.
        // Refuse further grants until the staged service reloads the snapshot.
        if !unchanged(&tx, version) || self.deadline <= Instant::now() {
            return Err("stale policy or challenge".into());
        }
        let user = i64::try_from(self.user)?;
        if tx
            .prepare_cached("SELECT 1 FROM bans WHERE member_id=?1")?
            .exists([user])?
        {
            return Err("banned".into());
        }
        // The server's own devices are in no list that this could replace.
        if crate::keys::is_own(&tx, &self.device)? {
            return Err(unregistered(
                "forbidden",
                "That device is the server's own.",
            ));
        }
        // A bot may have been deleted, renamed or given a new token since it
        // signed in, also while this waited its turn.
        let bot = crate::bot::is(self.user);
        let name = match bot {
            true => crate::bot::signed_in(&tx, user, self.token.as_deref())?
                .ok_or_else(|| unregistered("bad_token", "That bot token isn't valid."))?,
            false => self.name.clone(),
        };
        let (who, most) = match bot {
            true => ("bot", crate::bot::DEVICES),
            false => ("person", 10),
        };
        let existing = tx
            .prepare_cached("SELECT user_id,bundle FROM devices WHERE device_id=?1")?
            .query_row([&self.device], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?;
        if let Some((owner, stored)) = existing {
            let old: Bundle = serde_json::from_str(&stored)?;
            if owner != user || old.pin(self.user, &self.device).as_ref() != Some(&pin) {
                return Err(unregistered(
                    "forbidden",
                    "That device is registered to someone else, or with other keys.",
                ));
            }
        } else if tx
            .prepare_cached("SELECT count(*) FROM devices WHERE user_id=?1")?
            .query_row([user], |row| row.get::<_, i64>(0))?
            >= most
        {
            return Err(unregistered(
                "full",
                &format!("A {who} can have up to {most} devices on this server."),
            ));
        }
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        // Someone new, renamed or back after leaving is announced to everyone.
        let before = tx
            .prepare_cached("SELECT username,left_server_at IS NOT NULL FROM members WHERE id=?1")?
            .query_row([user], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
            })
            .optional()?;
        let announce = before
            .as_ref()
            .is_none_or(|(old, left)| *left || *old != name);
        tx.prepare_cached("INSERT INTO members (id,username,avatar,first_seen,last_seen)
            VALUES (?1,?2,?3,?4,?4) ON CONFLICT(id) DO UPDATE SET
            username=excluded.username, avatar=excluded.avatar, last_seen=excluded.last_seen,left_server_at=NULL")?
            .execute(params![user,name,self.avatar,now])?;
        tx.prepare_cached(
            "INSERT INTO devices(device_id,user_id,bundle,created_at,last_seen)
            VALUES(?1,?2,?3,?4,?4) ON CONFLICT(device_id) DO UPDATE SET
            bundle=excluded.bundle,last_seen=excluded.last_seen",
        )?
        .execute(params![
            self.device,
            user,
            serde_json::to_string(&bundle)?,
            now
        ])?;
        let Snapshot {
            member,
            voice,
            manage,
            events,
            overseer,
            visible,
        } = snapshot(&tx, user)?;
        let frame_ms = tx
            .prepare_cached("SELECT value FROM settings WHERE key='voiceFrameMs'")?
            .query_row([], |row| row.get::<_, String>(0))
            .optional()?
            .map_or(10, |value| if value == "5" { 5 } else { 10 });
        let devices = bundles(&tx)?;
        let mut events = events;
        // A staged hello has no grants yet. Give the device the same
        // per-channel records as a subsequent permissions change, before
        // it can create an epoch. Never reveal a hidden channel.
        let overridden = tx
            .prepare_cached(
                "SELECT DISTINCT channel_id FROM channel_overrides ORDER BY channel_id",
            )?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in overridden {
            if visible.contains(&id) {
                events.push(crate::admin::overrides_of(&tx, &id).map_err(|(_, message)| message)?);
            }
        }
        // Unread counts, once: later changes arrive as `read` records.
        let reads = crate::messages::reads(&tx, user)?;
        events.push(json!({"event":"reads","reads":reads}));
        // What this server accepts, so the app can say so before sending.
        let limits = crate::files::limits(&tx).map_err(|(_, message)| message)?;
        events.push(json!({"event":"limits","limits":limits}));
        // The server's own emoji, by name; their images are fetched over HTTPS.
        events.push(json!({"event":"emojis","emojis":crate::admin::emojis(&tx)?}));
        let known = match announce {
            true => crate::admin::known(&tx, user).map_err(|(_, message)| message)?,
            false => None,
        };
        if self.deadline <= Instant::now() {
            return Err("expired challenge".into());
        }
        tx.commit()?;
        Ok(Registered {
            events,
            member,
            signing_key: bundle.ed25519,
            voice,
            manage,
            overseer,
            frame_ms,
            devices,
            known,
            visible,
        })
    }
}

/// What one member may do and see now, read in the caller's transaction.
pub(super) struct Snapshot {
    pub member: Member,
    pub voice: std::collections::HashMap<String, Voice>,
    pub manage: bool,
    /// Channels, categories, permissions and `me` as this member sees them.
    pub events: Vec<Value>,
    /// May ban, and so is told when the ban list changes.
    pub overseer: bool,
    /// Every channel and thread this member can see, whose text they may read.
    pub visible: std::collections::HashSet<String>,
}

pub(super) fn snapshot(
    tx: &rusqlite::Transaction<'_>,
    user: i64,
) -> Result<Snapshot, Box<dyn std::error::Error>> {
    let roles=tx.prepare_cached("SELECT role_id FROM member_roles JOIN roles ON roles.id=role_id WHERE member_id=?1 AND role_id!='everyone' ORDER BY roles.position")?
        .query_map([user],|row|row.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
    let (server_muted, timeout_until, name, avatar): (bool, Option<i64>, String, Option<String>) =
        tx.query_row(
            "SELECT server_muted,timeout_until,username,avatar FROM members WHERE id=?1",
            [user],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let mut events = crate::permissions::sidebar(tx, user)?;
    let (voice, manage) = crate::permissions::voice(tx, user)?;
    let access = crate::permissions::read_access(tx, user)?;
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    // What the application shows and offers this person.
    let mut me = json!({"id":user,"username":name,"avatar":avatar,
        "admin":access.admin(),"serverMuted":server_muted,"permissions":access.keys(),
        "roles":roles,"timeoutUntil":timeout_until.filter(|end| *end > now)});
    if crate::bot::is(user as u64) {
        me["kind"] = "bot".into();
    }
    events.push(json!({"event":"me","me":me}));
    events.push(json!({"event":"roles","roles":crate::structure::roles(tx)?}));
    // The history device's public keys, so applications wrap text epochs for it.
    let history = crate::keys::history(tx)?.map(|(_, bundle)| bundle);
    events.push(json!({"event":"history","history":history}));
    let mut seeing = crate::permissions::read_access(tx, user)?;
    // The webhook device's, and in which of their channels it takes part.
    events.push(crate::webhook_device::event(tx, &mut seeing)?);
    let visible = tx
        .prepare_cached("SELECT id FROM channels")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .filter(|id| {
            let grants = seeing.channel(id);
            grants.is_some_and(|grants| grants.contains(crate::permissions::Permission::View))
        })
        .collect();
    Ok(Snapshot {
        visible,
        overseer: access
            .server()
            .contains(crate::permissions::Permission::Ban),
        member: Member {
            roles,
            server_muted,
            timeout_until,
            nickname: crate::nickname::of(tx, user)?,
        },
        voice,
        manage,
        events,
    })
}

pub(super) enum Action {
    Kick(String),
    Ban(String),
    ServerMute(bool),
    /// Minutes out of text; 0 lifts it.
    Timeout(u32),
    /// Into a voice channel, or out of voice.
    Move(Option<String>),
}

/// One moderator's request about one member.
pub(super) struct Moderation {
    pub actor: u64,
    pub actor_name: String,
    /// From the web panel: no permission or rank stands in its way.
    pub panel: bool,
    pub target: u64,
    pub action: Action,
    /// Whether the target has a registered session now.
    pub online: bool,
    /// A move to the AFK channel for being idle, by the server itself.
    pub afk: bool,
}

pub(super) struct Moderated {
    pub action: Action,
    pub actor_name: String,
    pub target: u64,
    /// Bots whose token a ban ended, by id and name.
    pub bots: Vec<(u64, String)>,
    /// The target's rights after the change; none once banned.
    pub state: Option<Snapshot>,
    /// Every remaining device bundle, after a ban.
    pub devices: Vec<Value>,
    /// The name of the channel a member is moved to.
    pub channel: String,
    /// Moved to the AFK channel for being idle.
    pub afk: bool,
}

/// A refusal's code and the sentence shown to the moderator.
pub(super) type Refused = (&'static str, String);

/// What the text re-key scheduler asks the database.
pub(super) struct RekeyRequest {
    pub requested: Option<Option<Vec<String>>>,
    pub pending: Vec<String>,
    pub online: Vec<u64>,
    pub kicked: Vec<u64>,
}

impl Moderation {
    /// Check the moderator's permission and rank and record the change with
    /// its audit entry in one transaction. Nothing is written on a refusal.
    fn apply(self, db: &mut Connection, version: i64) -> Result<Moderated, Refused> {
        use crate::permissions::{Permission, read_access};
        let failed = |_| ("unavailable", "The server could not save that.".to_owned());
        let broken = |_: Box<dyn std::error::Error>| failed(rusqlite::Error::InvalidQuery);
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        if !unchanged(&tx, version) {
            return Err(failed(rusqlite::Error::InvalidQuery));
        }
        let (actor, target) = match (i64::try_from(self.actor), i64::try_from(self.target)) {
            (Ok(actor), Ok(target)) => (actor, target),
            _ => return Err(("not_found", UNKNOWN.into())),
        };
        let access = match self.panel {
            true => None,
            false => Some(read_access(&tx, actor).map_err(broken)?),
        };
        let needed = match self.action {
            Action::Kick(_) => Permission::Kick,
            Action::Ban(_) => Permission::Ban,
            Action::ServerMute(_) | Action::Timeout(_) => Permission::Mute,
            Action::Move(_) => Permission::Move,
        };
        if access
            .as_ref()
            .is_some_and(|access| !access.server().contains(needed))
        {
            return Err(("forbidden", "You don't have permission to do that.".into()));
        }
        // The anti-spam limits time bots out too, and that can be lifted.
        let (_, name) = match self.action {
            Action::Timeout(0) => crate::admin::holder(&tx, &json!(target))?,
            _ => crate::admin::member(&tx, &json!(target))?,
        };
        if matches!(self.action, Action::Kick(_) | Action::Move(_)) && !self.online {
            return Err(("not_found", format!("{name} is not connected.")));
        }
        if matches!(self.action, Action::Timeout(0)) && actor == target && !self.panel {
            return Err(("invalid", "You can't lift your own time-out.".into()));
        }
        if matches!(self.action, Action::Ban(_)) && actor == target && !self.panel {
            return Err(("invalid", "You can't ban yourself.".into()));
        }
        if let Some(access) = &access
            && !access.admin()
            && read_access(&tx, target).map_err(broken)?.highest() >= access.highest()
        {
            return Err((
                "forbidden",
                format!("{name}'s role is as high as yours or higher."),
            ));
        }
        let banned = matches!(self.action, Action::Ban(_));
        let before = match banned {
            true => crate::bot::standing(&tx)?,
            false => Default::default(),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let by = &match self.panel {
            true => self.actor_name.clone(),
            false => crate::bot::label(self.actor, &self.actor_name),
        };
        let with = |reason: &str| {
            if reason.is_empty() {
                name.clone()
            } else {
                format!("{name}: {reason}")
            }
        };
        let mut channel = String::new();
        let audit = match &self.action {
            Action::Kick(reason) => Some(("member.kick", with(reason))),
            Action::Ban(reason) => {
                tx.execute(
                    "INSERT INTO bans (member_id,username,reason,banned_by,created_at) VALUES (?1,?2,?3,?4,?5)
                    ON CONFLICT (member_id) DO UPDATE SET reason=excluded.reason, banned_by=excluded.banned_by",
                    params![target, name, reason, by, now],
                )
                .map_err(failed)?;
                tx.execute(
                    "DELETE FROM member_roles WHERE member_id=?1 AND role_id='admin'",
                    [target],
                )
                .map_err(failed)?;
                Some(("member.ban", with(reason)))
            }
            Action::ServerMute(muted) => {
                tx.execute(
                    "UPDATE members SET server_muted=?1 WHERE id=?2",
                    params![*muted, target],
                )
                .map_err(failed)?;
                Some((
                    if *muted {
                        "member.mute"
                    } else {
                        "member.unmute"
                    },
                    name.clone(),
                ))
            }
            Action::Timeout(minutes) => {
                let until = (*minutes != 0).then(|| now + i64::from(*minutes) * 60_000);
                tx.execute(
                    "UPDATE members SET timeout_until=?1 WHERE id=?2",
                    params![until, target],
                )
                .map_err(failed)?;
                Some(if *minutes == 0 {
                    ("member.untimeout", name.clone())
                } else {
                    ("member.timeout", format!("{name}: {minutes} minutes"))
                })
            }
            Action::Move(None) => Some(("member.move", format!("{name} out of voice"))),
            Action::Move(Some(id)) => {
                channel = tx
                    .query_row("SELECT name FROM channels WHERE id=?1", [id], |r| r.get(0))
                    .optional()
                    .map_err(failed)?
                    .ok_or(("not_found", "That channel no longer exists.".to_owned()))?;
                // The AFK channel may have changed since the member was found idle.
                if self.afk
                    && crate::afk::current(&tx)
                        .map_err(failed)?
                        .is_none_or(|(afk, _)| afk != *id)
                {
                    return Err(("invalid", "That is not the AFK channel.".into()));
                }
                let (rights, _) = crate::permissions::voice(&tx, target).map_err(broken)?;
                if !rights.get(id).is_some_and(|voice| voice.connect) {
                    return Err(("forbidden", format!("{name} can't join {channel}.")));
                }
                Some(("member.move", format!("{name} to {channel}")))
            }
        };
        if let Some((action, detail)) = audit {
            tx.execute(
                "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,?3,?4)",
                params![now, by, action, detail],
            )
            .map_err(failed)?;
        }
        let bots = match banned {
            true => crate::bot::settle(&tx, &before, (!self.panel).then_some(actor), by)?,
            false => Vec::new(),
        };
        let state = if banned {
            None
        } else {
            Some(snapshot(&tx, target).map_err(broken)?)
        };
        let devices = if banned {
            bundles(&tx).map_err(broken)?
        } else {
            Vec::new()
        };
        tx.commit().map_err(failed)?;
        Ok(Moderated {
            action: self.action,
            actor_name: self.actor_name,
            target: self.target,
            bots,
            state,
            devices,
            channel,
            afk: self.afk,
        })
    }
}
const UNKNOWN: &str = "That person has not connected to this server.";

/// Every device bundle of a member who is not banned.
pub(super) fn bundles(
    tx: &rusqlite::Transaction<'_>,
) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    tx.prepare_cached(
        "SELECT bundle FROM devices d WHERE NOT EXISTS
        (SELECT 1 FROM bans b WHERE b.member_id=d.user_id)
        ORDER BY d.user_id,d.created_at,d.device_id",
    )?
    .query_map([], |row| row.get::<_, String>(0))?
    .map(|bundle| Ok(serde_json::from_str::<Value>(&bundle?)?))
    .collect()
}

/// Run one administration request in its own transaction. Nothing is
/// written on a refusal.
fn administer(
    db: &mut Connection,
    version: i64,
    state: &mut crate::messages::State,
    request: &crate::admin::Request,
) -> Result<crate::admin::Applied, Refused> {
    let failed = || ("unavailable", "The server could not save that.".to_owned());
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| failed())?;
    if !unchanged(&tx, version) {
        return Err(failed());
    }
    let applied = crate::admin::apply(&tx, state, request)?;
    tx.commit().map_err(|_| failed())?;
    Ok(applied)
}

fn unchanged(db: &Connection, version: i64) -> bool {
    db.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
        .is_ok_and(|v| v == version)
}

enum Work {
    Policy(oneshot::Sender<bool>),
    /// Another program changed the database: what it holds now is the policy.
    Adopt(oneshot::Sender<()>),
    Register(Box<Registration>, oneshot::Sender<Saved>),
    Moderate(Box<Moderation>, oneshot::Sender<Result<Moderated, Refused>>),
    /// Someone's last session ended: they were last seen now.
    Left(u64),
    /// Something the sessions themselves decided, for the audit log.
    Audit {
        at: i64,
        actor: String,
        action: &'static str,
        detail: String,
    },
    Rekeys(
        Box<RekeyRequest>,
        oneshot::Sender<Option<crate::keys::Rekeys>>,
    ),
    Administer(
        Box<crate::admin::Request>,
        oneshot::Sender<Result<crate::admin::Applied, Refused>>,
    ),
}

/// Nobody is connected when the server starts. Anyone who connected after
/// they were last recorded leaving was still on when it stopped (a restart,
/// an update or a crash), so no leave was recorded: they left about now.
/// Without this the member list would show an older "Last seen", or none.
fn settle_left(db: &Connection, now: i64) -> rusqlite::Result<usize> {
    db.execute(
        "UPDATE members SET left_at=?1 WHERE left_server_at IS NULL
        AND (left_at IS NULL OR left_at<last_seen)",
        [now],
    )
}

#[test]
fn a_restart_records_a_leave_for_whoever_was_still_connected() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(
        "CREATE TABLE members(id INTEGER PRIMARY KEY,last_seen INTEGER,left_at INTEGER,left_server_at INTEGER);
        INSERT INTO members VALUES (1,100,NULL,NULL),(2,100,50,NULL),(3,100,150,NULL),(4,100,NULL,120);",
    )
    .unwrap();
    assert_eq!(settle_left(&db, 200).unwrap(), 2);
    let left = |id: i64| -> Option<i64> {
        db.query_row("SELECT left_at FROM members WHERE id=?1", [id], |r| {
            r.get(0)
        })
        .unwrap()
    };
    // Never recorded leaving, and reconnected after the last leave: now.
    assert_eq!((left(1), left(2)), (Some(200), Some(200)));
    // Left properly after connecting: kept. Gone from the server: untouched.
    assert_eq!((left(3), left(4)), (Some(150), None));
}

/// Only this worker owns the staged SQLite handle. Its bounded inbox cannot
/// block the QUIC accept loop or hold a forwarding lock.
pub(super) struct Worker(mpsc::Sender<Work>);
impl Worker {
    pub fn start(mut db: Connection, mut version: i64) -> std::io::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<Work>(32);
        std::thread::Builder::new()
            .name("voice-db".into())
            .spawn(move || {
                let mut texts = crate::messages::State::default();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as i64);
                let _ = settle_left(&db, now);
                while let Some(work) = rx.blocking_recv() {
                    match work {
                        Work::Policy(done) => {
                            let _ = done.send(unchanged(&db, version));
                        }
                        Work::Adopt(done) => {
                            let read = db.query_row("PRAGMA data_version", [], |row| row.get(0));
                            if let Ok(current) = read {
                                version = current;
                            }
                            let _ = done.send(());
                        }
                        Work::Register(request, done) => {
                            if !done.is_closed() {
                                let saved = request.save(&mut db, version);
                                let _ = done.send(saved.map_err(|why| {
                                    why.downcast::<Unregistered>().ok().map(|why| why.0)
                                }));
                            }
                        }
                        // Applied even if the moderator has gone: the
                        // session owner still has to act on the result.
                        Work::Moderate(request, done) => {
                            let _ = done.send(request.apply(&mut db, version));
                        }
                        Work::Rekeys(request, done) => {
                            let found = db.transaction().ok().and_then(|tx| {
                                let RekeyRequest {
                                    requested,
                                    pending,
                                    online,
                                    kicked,
                                } = *request;
                                crate::keys::rekeys(&tx, requested, &pending, &online, &kicked).ok()
                            });
                            let _ = done.send(found);
                        }
                        Work::Left(user) => {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_or(0, |d| d.as_millis() as i64);
                            let _ = db.execute(
                                "UPDATE members SET left_at=?1 WHERE id=?2",
                                params![now, user as i64],
                            );
                        }
                        Work::Audit {
                            at,
                            actor,
                            action,
                            detail,
                        } => {
                            let _ = db.execute(
                                "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,?3,?4)",
                                params![at, actor, action, detail],
                            );
                        }
                        Work::Administer(request, done) => {
                            let _ = done.send(administer(&mut db, version, &mut texts, &request));
                        }
                    }
                }
            })?;
        Ok(Self(tx))
    }
    // The watchdog waits for queue space instead of treating a busy
    // registration queue as evidence that the policy has changed.
    pub async fn check_policy(&self) -> bool {
        let (done, rx) = oneshot::channel();
        self.0.send(Work::Policy(done)).await.is_ok() && rx.await.unwrap_or(false)
    }
    pub async fn adopt(&self) {
        let (done, rx) = oneshot::channel();
        if self.0.send(Work::Adopt(done)).await.is_ok() {
            let _ = rx.await;
        }
    }
    pub fn policy(&self) -> Option<oneshot::Receiver<bool>> {
        let (done, rx) = oneshot::channel();
        self.0.try_send(Work::Policy(done)).ok()?;
        Some(rx)
    }
    pub fn moderate(
        &self,
        request: Moderation,
    ) -> Option<oneshot::Receiver<Result<Moderated, Refused>>> {
        let (done, rx) = oneshot::channel();
        self.0
            .try_send(Work::Moderate(Box::new(request), done))
            .ok()?;
        Some(rx)
    }
    pub fn rekeys(
        &self,
        request: RekeyRequest,
    ) -> Option<oneshot::Receiver<Option<crate::keys::Rekeys>>> {
        let (done, rx) = oneshot::channel();
        self.0
            .try_send(Work::Rekeys(Box::new(request), done))
            .ok()?;
        Some(rx)
    }
    /// Best effort: a full queue only leaves an older time in the list.
    pub fn left(&self, user: u64) {
        let _ = self.0.try_send(Work::Left(user));
    }
    /// An audit entry. With the queue full it waits its turn elsewhere, so
    /// the caller, who holds the sessions lock, never does.
    pub fn audit(&self, actor: &str, action: &'static str, detail: String) {
        let work = Work::Audit {
            at: crate::admin::now(),
            actor: actor.to_owned(),
            action,
            detail,
        };
        if let Err(mpsc::error::TrySendError::Full(work)) = self.0.try_send(work) {
            let queue = self.0.clone();
            tokio::spawn(async move {
                let _ = queue.send(work).await;
            });
        }
    }
    pub fn administer(
        &self,
        request: crate::admin::Request,
    ) -> Option<oneshot::Receiver<Result<crate::admin::Applied, Refused>>> {
        let (done, rx) = oneshot::channel();
        self.0
            .try_send(Work::Administer(Box::new(request), done))
            .ok()?;
        Some(rx)
    }
    pub fn submit(&self, request: Registration) -> Option<oneshot::Receiver<Saved>> {
        let (done, rx) = oneshot::channel();
        self.0
            .try_send(Work::Register(Box::new(request), done))
            .ok()?;
        Some(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admin::tests::{ask, audited, server},
        history::Keys,
        messages::State,
    };

    const BOT: u64 = 1 << 52;

    fn did(db: &mut Connection, record: Value) -> serde_json::Map<String, Value> {
        ask(db, &mut State::default(), 1, record).unwrap().reply
    }

    fn version(db: &Connection) -> i64 {
        db.query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap()
    }

    fn moderate(
        db: &mut Connection,
        actor: u64,
        target: u64,
        action: Action,
    ) -> Result<Moderated, Refused> {
        let version = version(db);
        Moderation {
            actor,
            actor_name: format!("member{actor}"),
            panel: false,
            target,
            action,
            online: true,
            afk: false,
        }
        .apply(db, version)
    }

    #[test]
    fn a_bot_registers_with_the_token_it_has_now_and_no_other() {
        let (dir, mut db) = server();
        let first = did(&mut db, json!({"op":"bot.create","name":"Helper"}))["token"].clone();
        let register = |db: &mut Connection, token: &Value| {
            let (keys, _) = Keys::create(BOT, 1).unwrap();
            let signed = json!([keys.device, "challenge"]);
            let proof = keys.sign(format!("invid-device-proof-v2\n{signed}").as_bytes());
            let version = version(db);
            let done = Registration {
                user: BOT,
                name: "Old name".into(),
                avatar: None,
                device: keys.device.clone(),
                challenge: "challenge".into(),
                record: json!({"bundle":keys.bundle,"proof":proof.unwrap()}),
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                token: token.as_str().map(crate::webhook::hashed),
            }
            .save(db, version);
            done.map(|_| ()).map_err(|error| error.to_string())
        };
        assert_eq!(register(&mut db, &first), Ok(()));
        let second = did(&mut db, json!({"op":"bot.token","botId":BOT}))["token"].clone();
        for old in [&first, &Value::Null] {
            assert!(register(&mut db, old).is_err());
        }
        assert_eq!(register(&mut db, &second), Ok(()));
        let kept: (i64, String) = db
            .query_row(
                "SELECT (SELECT count(*) FROM devices),username FROM members WHERE id=?1",
                [BOT as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(kept, (2, "Helper".to_owned()));
        did(&mut db, json!({"op":"bot.delete","botId":BOT}));
        assert!(register(&mut db, &second).is_err());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bots_time_out_is_lifted_by_someone_else_and_never_given() {
        let (dir, mut db) = server();
        did(&mut db, json!({"op":"bot.create","name":"Helper"}));
        let admin = json!({"op":"member.admin","userId":BOT,"admin":true});
        did(&mut db, admin);
        db.execute("UPDATE members SET timeout_until=9e15 WHERE kind='bot'", [])
            .unwrap();
        let mut lift =
            |actor, minutes| moderate(&mut db, actor, BOT, Action::Timeout(minutes)).err();
        assert_eq!(lift(1, 5).unwrap().0, "invalid");
        assert_eq!(lift(BOT, 0).unwrap().0, "invalid");
        assert_eq!(lift(2, 0).unwrap().0, "forbidden");
        assert_eq!(lift(1, 0), None);
        let until: Option<i64> = db
            .query_row(
                "SELECT timeout_until FROM members WHERE kind='bot'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(until, None);
        // And the log says when it was a bot that acted.
        moderate(&mut db, BOT, 3, Action::Timeout(5)).unwrap();
        assert_eq!(
            audited(&db).last().unwrap(),
            &format!("member{BOT} (bot)|member.timeout|cy: 5 minutes")
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_ban_ends_the_tokens_of_bots_whose_token_they_had() {
        let (dir, mut db) = server();
        db.execute_batch("UPDATE roles SET permissions='[\"server.manage\"]' WHERE id='mods'")
            .unwrap();
        let made = json!({"op":"bot.create","name":"Helper"});
        ask(&mut db, &mut State::default(), 2, made).unwrap();
        did(&mut db, json!({"op":"bot.create","name":"Mine"}));
        let kicked = moderate(&mut db, 1, 2, Action::Kick(String::new())).unwrap();
        assert!(kicked.bots.is_empty());
        let banned = moderate(&mut db, 1, 2, Action::Ban(String::new())).unwrap();
        assert_eq!(banned.bots, [(BOT, "Helper".to_owned())]);
        let bots = did(&mut db, json!({"op":"bot.list"}))["bots"].clone();
        let need = |at: usize| bots[at]["needsToken"].clone();
        assert_eq!((need(0), need(1)), (true.into(), false.into()));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
