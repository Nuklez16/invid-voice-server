//! Changes to who may do what: roles a member holds, a channel's overrides
//! and lifting a ban. One immediate transaction checks the person asking,
//! makes the change with its audit entry and reads back what every
//! connected member may now do, so sessions are brought into line at once.
use crate::{
    device::{Refused, Snapshot, snapshot},
    permissions::{Permission, read_access},
};
use aws_lc_rs::digest::{SHA256, digest};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub(super) struct Request {
    pub actor: u64,
    pub actor_name: String,
    /// From the web panel's signed-in operator: every permission, above every role.
    pub panel: bool,
    pub record: Value,
    /// Members with a registered session, whose rights are read back.
    pub online: Vec<u64>,
    /// The device asking.
    pub device: String,
    /// Every connected device and its owner, longest connected first.
    pub devices: Vec<(String, u64)>,
    /// People kicked and not yet back.
    pub kicked: Vec<u64>,
    /// Whether this server has somewhere to keep files.
    pub storage: bool,
    /// The generation of each confirmed text group this device is in, by channel.
    pub generations: HashMap<String, String>,
}

impl Request {
    /// Who asked, for the audit log.
    pub fn label(&self) -> String {
        match self.panel {
            true => self.actor_name.clone(),
            false => crate::bot::label(self.actor, &self.actor_name),
        }
    }
}

#[derive(Default)]
pub(super) struct Applied {
    /// Fields of the successful reply, beside `re` and `ok`.
    pub reply: Map<String, Value>,
    pub states: HashMap<u64, Snapshot>,
    /// For every registered session.
    pub everyone: Vec<Value>,
    /// For sessions of people who may ban.
    pub overseers: Vec<Value>,
    /// For sessions of people who can see the named channel.
    pub viewers: Vec<(String, Value)>,
    /// Someone who may sign in again.
    pub unbanned: Option<u64>,
    /// A channel that is gone; whoever was in it is told so.
    pub deleted: Option<String>,
    /// Stored files that went with what was deleted.
    pub remove: Vec<String>,
    /// A poke: who sent it, who it is for and the record they get.
    pub poke: Option<(u64, u64, Value)>,
    /// Someone who left the server, whose sessions end after the reply.
    pub left: Option<u64>,
    /// Records for single devices, by device id.
    pub deliveries: Vec<(String, Value)>,
    /// Holders to ask for text epochs a device lacks.
    pub needs: Vec<crate::keys::Need>,
    /// Channels owed a new text epoch: all with text keys, or those named.
    pub rekey: Option<Option<Vec<String>>>,
    /// A webhook changed, which someone signing in meanwhile may not know.
    pub webhooks: bool,
    /// Bots that were changed, and their sessions with them.
    pub bots: Vec<crate::bot::Change>,
    /// Every bot's commands, when they or a bot's name changed.
    pub commands: Option<crate::command::Listed>,
    /// A channel's new text epoch.
    pub created: Option<(String, u64)>,
    /// A refusal that keeps what was written before it, with its extra fields.
    pub refusal: Option<(&'static str, String, Map<String, Value>)>,
    /// Records for every session of one person.
    pub members: Vec<(u64, Value)>,
    /// A channel whose text group was just used to seal a message.
    pub used: Option<String>,
    /// Someone typing in a channel, told to its other readers.
    pub typing: Option<(String, u64)>,
    /// A thread was made: who can see what is read again.
    pub threads: bool,
}

/// The requests this module answers.
pub(super) fn handles(op: &str) -> bool {
    matches!(
        op,
        "member.roles"
            | "member.admin"
            | "member.unban"
            | "bans.list"
            | "channel.permissions"
            | "member.list"
            | "member.leave"
            | "member.poke"
            | "key.redeem"
            | "server.update"
    ) || crate::keys::handles(op)
        || crate::structure::handles(op)
        || crate::messages::handles(op)
        || crate::files::handles(op)
        || crate::nickname::handles(op)
        || crate::invite::handles(op)
        || crate::webhook::handles(op)
        || crate::bot::handles(op)
        || op == "command.set"
}

const FORBIDDEN: &str = "You don't have permission to do that.";
const UNKNOWN: &str = "That person has not connected to this server.";
/// Moderation, nicknames and pokes are for people, and roles for bots too.
pub(super) const WEBHOOK: &str = "That is a webhook, not a person.";
pub(super) const BOT: &str =
    "That is a bot, not a person. Whoever manages the server can delete it.";

pub(super) fn failed<E>(_: E) -> Refused {
    ("unavailable", "The server could not save that.".to_owned())
}

/// What goes between colons, `:gg:` for an emoji named gg: 2 to 32 lower-case
/// letters, digits or underscores.
pub(super) fn emoji_name(value: &Value) -> Result<String, Refused> {
    let name = value.as_str().unwrap_or("").trim().to_lowercase();
    let name = name.strip_prefix(':').unwrap_or(&name);
    let name = name.strip_suffix(':').unwrap_or(name);
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
    if !(2..=32).contains(&name.len()) || !name.bytes().all(plain) {
        return Err((
            "invalid",
            "An emoji's name is 2 to 32 letters, numbers or underscores, such as gg or pog_champ."
                .into(),
        ));
    }
    Ok(name.to_owned())
}

/// The server's emoji as applications are told of them.
pub(super) fn emojis(tx: &Transaction<'_>) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut rows = tx.prepare_cached("SELECT id,name FROM emojis ORDER BY name")?;
    let list = rows.query_map([], |r| {
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?}))
    })?;
    Ok(list.collect::<rusqlite::Result<_>>()?)
}

/// A list of distinct strings, as the 1.0.0 server reads one.
pub(super) fn strings(value: &Value, what: &str, max: usize) -> Result<Vec<String>, Refused> {
    let invalid = || ("invalid", format!("{what} must be a list."));
    let list = value.as_array().ok_or_else(invalid)?;
    if list.len() > max {
        return Err(("invalid", format!("{what} can name at most {max}.")));
    }
    let mut found = Vec::new();
    for item in list {
        let text = item.as_str().ok_or_else(invalid)?;
        if !found.iter().any(|seen| seen == text) {
            found.push(text.to_owned());
        }
    }
    Ok(found)
}

pub(super) struct Actor<'a> {
    pub name: &'a str,
    pub admin: bool,
    /// The position of their highest role; above every role for an Admin.
    pub highest: u32,
    pub server: crate::permissions::Grants,
}

impl Actor<'_> {
    pub fn require(&self, permission: Permission) -> Result<(), Refused> {
        if self.server.contains(permission) {
            Ok(())
        } else {
            Err(("forbidden", FORBIDDEN.into()))
        }
    }
}

/// The person or bot a request names, whose roles can be changed, and never a
/// webhook.
pub(super) fn holder(tx: &Transaction<'_>, id: &Value) -> Result<(i64, String), Refused> {
    let unknown = || ("not_found", UNKNOWN.to_owned());
    let id = id
        .as_u64()
        .and_then(|id| i64::try_from(id).ok())
        .ok_or_else(unknown)?;
    let (name, webhook, gone): (String, bool, bool) = tx
        .query_row(
            "SELECT username,kind='webhook',kind='bot' AND left_server_at IS NOT NULL FROM members WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(unknown)?;
    match (webhook, gone) {
        (true, _) => Err(("invalid", WEBHOOK.into())),
        (_, true) => Err(("not_found", "That bot no longer exists.".into())),
        _ => Ok((id, name)),
    }
}

/// The person a request names, and never a webhook or a bot.
pub(super) fn member(tx: &Transaction<'_>, id: &Value) -> Result<(i64, String), Refused> {
    let (id, name) = holder(tx, id)?;
    match crate::bot::is(id as u64) {
        true => Err(("invalid", BOT.into())),
        false => Ok((id, name)),
    }
}

pub(super) fn audit(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    action: &str,
    detail: &str,
) -> Result<(), Refused> {
    tx.execute(
        "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,?3,?4)",
        params![now(), actor.name, action, detail],
    )
    .map_err(failed)?;
    Ok(())
}

/// Stops the tokens of bots that the change just made leaves in the wrong
/// hands, and has the reply say that those bots need a new one.
fn tokens_ended(
    tx: &Transaction<'_>,
    before: &crate::bot::Standing,
    by: Option<i64>,
    actor: &Actor<'_>,
    out: &mut Applied,
) -> Result<(), Refused> {
    use crate::bot::{Change, End};
    let ended = crate::bot::settle(tx, before, by, actor.name)?;
    if !ended.is_empty() {
        let list = crate::bot::need_tokens(&ended);
        out.reply.insert("botsNeedToken".into(), list);
        crate::bot::tell_devices(tx, out)?;
        (out.bots).extend((ended.iter()).map(|(id, _)| Change::Ended(*id, End::Token)));
    }
    Ok(())
}

pub(super) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

const MEMBER_PAGE: usize = 1000;

/// The roles someone holds, not counting everyone.
fn held(tx: &Transaction<'_>, id: i64) -> Result<Vec<String>, Refused> {
    tx.prepare_cached("SELECT role_id FROM member_roles JOIN roles ON roles.id=role_id WHERE member_id=?1 AND role_id!='everyone'")
        .and_then(|mut s| s.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>())
        .map_err(failed)
}

/// A sealed poke's outside, as far as the server can check it: from and to
/// whom, by a device of the sender's, wrapped only for the recipient's devices.
fn check_poke(
    tx: &Transaction<'_>,
    sealed: &Value,
    from: i64,
    to: i64,
    at: i64,
) -> Result<Value, Refused> {
    let invalid = |message: &str| ("invalid", message.to_owned());
    if !sealed.is_object() {
        return Err(invalid("A poke's note is sealed."));
    }
    if sealed.to_string().len() > 32_768 {
        return Err(("too_large", "That poke is too long.".into()));
    }
    let owns = |device: &Value, user: i64| -> Result<bool, Refused> {
        let Some(device) = device.as_str() else {
            return Ok(false);
        };
        tx.prepare_cached("SELECT 1 FROM devices WHERE device_id=?1 AND user_id=?2")
            .and_then(|mut s| s.exists(params![device, user]))
            .map_err(failed)
    };
    if sealed["v"].as_f64() != Some(1.0)
        || sealed["from"].as_i64() != Some(from)
        || sealed["to"].as_i64() != Some(to)
    {
        return Err(invalid("That poke is addressed wrongly."));
    }
    if !owns(&sealed["device"], from)? {
        return Err(invalid(
            "That poke was sealed by a device that isn't yours.",
        ));
    }
    if !sealed["sentAt"]
        .as_i64()
        .is_some_and(|sent| (at - sent).abs() <= 5 * 60_000)
    {
        return Err(invalid("That poke's time is off; check your clock."));
    }
    if !sealed["iv"].is_string() || !sealed["ct"].is_string() {
        return Err(invalid("A poke's note is sealed."));
    }
    let wraps = (sealed["wraps"].as_array())
        .filter(|wraps| !wraps.is_empty() && wraps.len() <= 10)
        .ok_or_else(|| invalid("A poke is sealed for the person's devices."))?;
    for wrap in wraps {
        if !wrap.is_object() || !owns(&wrap["device"], to)? {
            return Err(invalid(
                "A poke is sealed only for the person's own devices.",
            ));
        }
    }
    Ok(sealed.clone())
}

/// One person as `member.list` gives them; none once banned or gone, and
/// none for a webhook. `kind` is there only for a bot, so people read as they
/// always have.
pub(super) fn known(tx: &Transaction<'_>, id: i64) -> Result<Option<Value>, Refused> {
    let row = tx
        .query_row(
            "SELECT username,left_at FROM members WHERE id=?1 AND left_server_at IS NULL AND kind!='webhook'
            AND NOT EXISTS (SELECT 1 FROM bans WHERE member_id=?1)",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
        )
        .optional()
        .map_err(failed)?;
    let Some((name, last_seen)) = row else {
        return Ok(None);
    };
    let roles = tx
        .prepare("SELECT role_id FROM member_roles JOIN roles ON roles.id=role_id WHERE member_id=?1 AND role_id!='everyone'")
        .and_then(|mut s| s.query_map([id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>())
        .map_err(failed)?;
    let mut member = json!({"userId":id,"name":name,"roleIds":roles,"lastSeen":last_seen});
    if let Some(nickname) = crate::nickname::of(tx, id).map_err(failed)? {
        member["nickname"] = nickname.into();
    }
    if crate::bot::is(id as u64) {
        member["kind"] = "bot".into();
    }
    Ok(Some(json!({"event":"member.known","member":member})))
}

fn bans(tx: &Transaction<'_>) -> Result<Value, Refused> {
    let list = tx
        .prepare("SELECT member_id,username,reason,banned_by,created_at FROM bans ORDER BY created_at DESC")
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok(json!({"memberId":r.get::<_,i64>(0)?,"username":r.get::<_,String>(1)?,
                    "reason":r.get::<_,String>(2)?,"bannedBy":r.get::<_,String>(3)?,
                    "createdAt":r.get::<_,i64>(4)?}))
            })?
            .collect::<rusqlite::Result<Vec<Value>>>()
        })
        .map_err(failed)?;
    Ok(Value::Array(list))
}

/// Gives someone exactly `wanted`, which never names the everyone role.
fn set_roles(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    target: &Value,
    wanted: Vec<String>,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageRoles)?;
    let (id, name) = holder(tx, target)?;
    let position = |role: &str| -> Result<Option<(String, u32)>, Refused> {
        tx.query_row("SELECT name,position FROM roles WHERE id=?1", [role], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(failed)
    };
    let mut names = Vec::new();
    for role in &wanted {
        if role == "everyone" {
            return Err(("invalid", "Everybody holds the everyone role.".into()));
        }
        let (name, _) =
            position(role)?.ok_or(("not_found", "That role no longer exists.".to_owned()))?;
        names.push(name);
    }
    if !actor.admin && read_access(tx, id).map_err(failed)?.highest() >= actor.highest {
        return Err((
            "forbidden",
            format!("{name}'s role is as high as yours or higher."),
        ));
    }
    let held = tx
        .prepare("SELECT role_id FROM member_roles WHERE member_id=?1")
        .and_then(|mut s| {
            s.query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })
        .map_err(failed)?;
    let changed = (wanted.iter().filter(|role| !held.contains(role))).chain(
        held.iter()
            .filter(|role| !wanted.contains(role) && *role != "everyone"),
    );
    for role in changed {
        if let Some((name, at)) = position(role)?
            && at >= actor.highest
        {
            return Err((
                "forbidden",
                format!("{name} is as high as your highest role or higher."),
            ));
        }
    }
    for role in held.iter().filter(|role| !wanted.contains(role)) {
        tx.execute(
            "DELETE FROM member_roles WHERE member_id=?1 AND role_id=?2",
            params![id, role],
        )
        .map_err(failed)?;
    }
    for role in &wanted {
        tx.execute(
            "INSERT OR IGNORE INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (?1,?2,?3,?4)",
            params![id, role, now(), actor.name],
        )
        .map_err(failed)?;
    }
    let list = if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    };
    audit(tx, actor, "member.roles", &format!("{name}: {list}"))?;
    out.everyone.extend(known(tx, id)?);
    Ok(())
}

fn overrides(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    record: &Value,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageChannels)?;
    let gone = || ("not_found", "That channel no longer exists.".to_owned());
    let channel = record["channelId"].as_str().ok_or_else(gone)?;
    let (name, kind): (String, String) = tx
        .query_row(
            "SELECT name,kind FROM channels WHERE id=?1",
            [channel],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(gone)?;
    if kind == "thread" {
        return Err((
            "invalid",
            "A thread follows its channel's permissions.".into(),
        ));
    }
    let missing = || ("not_found", "That role no longer exists.".to_owned());
    let target = record["target"].as_str().ok_or_else(missing)?;
    let role: String = tx
        .query_row("SELECT name FROM roles WHERE id=?1", [target], |r| r.get(0))
        .optional()
        .map_err(failed)?
        .ok_or_else(missing)?;
    let list = |field: &str, what: &str| match &record[field] {
        Value::Null => Ok(Vec::new()),
        value => strings(value, what, crate::permissions::CHANNEL_PERMISSIONS),
    };
    let allow = list("allow", "Allowed permissions")?;
    let deny = list("deny", "Denied permissions")?;
    for key in allow.iter().chain(&deny) {
        // Only what a channel can change; server permissions belong to roles.
        let scoped = serde_json::from_value::<Permission>(json!(key))
            .is_ok_and(|p| (p as u32) < Permission::ManageChannels as u32);
        if !scoped {
            return Err(("invalid", format!("{key} can't be set per channel.")));
        }
    }
    if allow.iter().any(|key| deny.contains(key)) {
        return Err((
            "invalid",
            "A permission can't be both allowed and denied.".into(),
        ));
    }
    if allow.is_empty() && deny.is_empty() {
        tx.execute(
            "DELETE FROM channel_overrides WHERE channel_id=?1 AND target=?2",
            params![channel, target],
        )
    } else {
        tx.execute(
            "INSERT INTO channel_overrides (channel_id,target,allow,deny) VALUES (?1,?2,?3,?4)
            ON CONFLICT (channel_id,target) DO UPDATE SET allow=excluded.allow, deny=excluded.deny",
            params![
                channel,
                target,
                json!(allow).to_string(),
                json!(deny).to_string()
            ],
        )
    }
    .map_err(failed)?;
    audit(tx, actor, "channel.permissions", &format!("{name}: {role}"))?;
    out.viewers
        .push((channel.to_owned(), overrides_of(tx, channel)?));
    Ok(())
}

/// The `overrides` record of one channel.
pub(super) fn overrides_of(tx: &Transaction<'_>, channel: &str) -> Result<Value, Refused> {
    let rows = tx
        .prepare(
            "SELECT target,allow,deny FROM channel_overrides WHERE channel_id=?1 ORDER BY target",
        )
        .and_then(|mut s| {
            s.query_map([channel], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .map_err(failed)?;
    let mut list = Vec::new();
    for (target, allow, deny) in rows {
        let (allow, deny): (Value, Value) = (
            serde_json::from_str(&allow).map_err(failed)?,
            serde_json::from_str(&deny).map_err(failed)?,
        );
        list.push(json!({"channelId":channel,"target":target,"allow":allow,"deny":deny}));
    }
    Ok(json!({"event":"overrides","channelId":channel,"overrides":list}))
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    state: &mut crate::messages::State,
    request: &Request,
) -> Result<Applied, Refused> {
    let record = &request.record;
    let mut out = Applied::default();
    let op = record["op"].as_str().unwrap_or("");
    // The database was changed from outside (the command line): everything
    // held about who may do what is read again.
    if op == "resync" {
        let bans = tx
            .prepare("SELECT member_id FROM bans")
            .and_then(|mut s| {
                s.query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<i64>>>()
            })
            .map_err(failed)?;
        let setting = |key: &str| -> Result<Option<String>, Refused> {
            tx.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(failed)
        };
        out.reply.insert("bans".into(), bans.into());
        out.reply
            .insert("password".into(), setting("serverPassword")?.into());
        out.reply
            .insert("maxUsers".into(), setting("maxUsers")?.into());
        out.reply
            .insert("name".into(), setting("serverName")?.into());
        let colour = setting("nameColour")?.filter(|colour| !colour.is_empty());
        out.reply.insert("nameColour".into(), colour.into());
        let port = crate::integrations::port(tx).map_err(failed)?;
        out.reply.insert("integrationsPort".into(), port.into());
        let outbound = crate::pictures::outbound(tx)?;
        out.reply.insert("pictures".into(), outbound);
        let address = crate::store::advertised(tx).map_err(failed)?;
        out.reply.insert(
            "address".into(),
            address.map_or(Value::Null, |at| json!({"host": at.host, "port": at.port})),
        );
        out.commands = Some(crate::command::all(tx)?);
        let emojis = emojis(tx).map_err(failed)?;
        out.reply.insert("emojis".into(), emojis.into());
        // The history device follows its setting; first, so the state each
        // person is sent below already shows it.
        crate::keys::sync_history(tx, request, &mut out)?;
        for &user in &request.online {
            let id = i64::try_from(user).map_err(failed)?;
            out.states.insert(user, snapshot(tx, id).map_err(failed)?);
        }
        return Ok(out);
    }
    // The server's own housekeeping has nobody behind it.
    if op == "sweep" {
        crate::files::apply(tx, request, &mut out)?;
        crate::messages::expire_polls(tx, &mut out)?;
        crate::invite::sweep(tx)?;
        return Ok(out);
    }
    // Someone signing in with an invite, before they are anyone here.
    if matches!(op, "invite.check" | "invite.use") {
        let channel = crate::invite::internal(tx, op, record)?;
        out.reply.insert("channelId".into(), channel);
        return Ok(out);
    }
    // Polls that ran out are told of as they end, not only at the next sweep.
    if op == "poll.expire" {
        crate::messages::expire_polls(tx, &mut out)?;
        return Ok(out);
    }
    // A token someone outside posts with, then the post itself, which has it
    // checked again as it is stored, and the
    // webhook device's missing keys.
    if op == "webhook.check" {
        let known = crate::webhook::check(tx, record)?;
        out.reply.insert("known".into(), known.into());
        return Ok(out);
    }
    if op == "bot.check" {
        out.reply
            .insert("bot".into(), crate::bot::check(tx, record)?);
        return Ok(out);
    }
    if op == "webhook.post" {
        crate::webhook_device::post(tx, record, &mut out)?;
        return Ok(out);
    }
    if op == "webhook.keys" {
        crate::webhook_device::keep(tx, request, &mut out)?;
        return Ok(out);
    }
    if op == "webhook.owed" {
        crate::webhook_device::owed(tx, &mut out)?;
        out.commands = Some(crate::command::all(tx)?);
        return Ok(out);
    }
    // For whoever was signing in while a webhook changed.
    if op == "webhook.tell" {
        for user in (record["users"].as_array().into_iter().flatten()).filter_map(Value::as_u64) {
            let id = i64::try_from(user).map_err(failed)?;
            out.states.insert(user, snapshot(tx, id).map_err(failed)?);
        }
        return Ok(out);
    }
    if !request.panel && crate::bot::is(request.actor) && crate::bot::barred(op) {
        return Err(("forbidden", "A bot can't do that.".into()));
    }
    let id = i64::try_from(request.actor).map_err(failed)?;
    let who = request.label();
    let actor = if request.panel {
        Actor {
            name: &who,
            admin: true,
            highest: u32::MAX,
            server: crate::permissions::Grants::all(),
        }
    } else {
        let access = read_access(tx, id).map_err(failed)?;
        Actor {
            name: &who,
            admin: access.admin(),
            highest: if access.admin() {
                u32::MAX
            } else {
                access.highest()
            },
            server: access.server(),
        }
    };
    if request.panel {
        // What the panel may ask for: the server's structure and its people.
        match op {
            "members.inactive" | "members.prune" => {
                let days = crate::structure::whole(&record["days"], 7, 3650, "Days")?;
                let before = now() - days * 24 * 3_600_000;
                let idle = tx
                    .prepare(
                        "SELECT id FROM members WHERE left_server_at IS NULL AND kind='user' AND COALESCE(left_at,last_seen)<?1
                        AND id NOT IN (SELECT member_id FROM bans) ORDER BY id",
                    )
                    .and_then(|mut s| s.query_map([before], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>())
                    .map_err(failed)?;
                let idle: Vec<i64> = (idle.into_iter())
                    .filter(|id| !u64::try_from(*id).is_ok_and(|id| request.online.contains(&id)))
                    .collect();
                out.reply.insert("count".into(), idle.len().into());
                if op == "members.inactive" || idle.is_empty() {
                    return Ok(out);
                }
                let bots = crate::bot::standing(tx)?;
                // As member.leave does for each of them, with one rekey for all.
                for id in &idle {
                    crate::invite::leaving(tx, *id)?;
                    for sql in [
                        "DELETE FROM member_roles WHERE member_id=?1",
                        "DELETE FROM epoch_wraps WHERE device_id IN (SELECT device_id FROM devices WHERE user_id=?1)",
                        "DELETE FROM devices WHERE user_id=?1",
                    ] {
                        tx.execute(sql, [id]).map_err(failed)?;
                    }
                    tx.execute(
                        "UPDATE members SET left_server_at=?1 WHERE id=?2",
                        params![now(), id],
                    )
                    .map_err(failed)?;
                    out.everyone
                        .push(json!({"event":"member.forgotten","userId":id}));
                }
                audit(
                    tx,
                    &actor,
                    "members.prune",
                    &format!("{} inactive for {days}+ days", idle.len()),
                )?;
                tokens_ended(tx, &bots, None, &actor, &mut out)?;
                let devices = crate::device::bundles(tx).map_err(failed)?;
                out.everyone
                    .push(json!({"event":"devices","devices":devices}));
                out.rekey = Some(None);
                return Ok(out);
            }
            // An image the panel has already checked and stored under `file`.
            "emoji.add" => {
                let name = emoji_name(&record["name"])?;
                let taken = tx
                    .prepare("SELECT 1 FROM emojis WHERE name=?1")
                    .and_then(|mut found| found.exists([&name]))
                    .map_err(failed)?;
                if taken {
                    return Err((
                        "invalid",
                        format!("There is already an emoji called :{name}:."),
                    ));
                }
                let (file, kind, size) = (&record["file"], &record["type"], &record["size"]);
                tx.execute(
                    "INSERT INTO emojis (id,name,type,size,created_at) VALUES (?1,?2,?3,?4,?5)",
                    params![file.as_str(), name, kind.as_str(), size.as_i64(), now()],
                )
                .map_err(failed)?;
                audit(tx, &actor, "emoji.add", &format!(":{name}:"))?;
                out.everyone
                    .push(json!({"event":"emojis","emojis":emojis(tx).map_err(failed)?}));
                out.reply.insert(
                    "emoji".into(),
                    json!({"id":file,"name":name,"type":kind,"size":size}),
                );
                return Ok(out);
            }
            "emoji.delete" => {
                let id = record["id"].as_str().unwrap_or("");
                let name: Option<String> = tx
                    .query_row("SELECT name FROM emojis WHERE id=?1", [id], |r| r.get(0))
                    .optional()
                    .map_err(failed)?;
                let name = name.ok_or(("not_found", "That emoji no longer exists.".to_owned()))?;
                tx.execute("DELETE FROM emojis WHERE id=?1", [id])
                    .map_err(failed)?;
                // Its reactions go with it. Whoever sees the latest hundred
                // messages it was on is told; older ones are right whenever
                // history is next loaded, so one delete can't flood anyone.
                let reacted = format!(":{name}:");
                let touched = tx
                    .prepare(
                        "SELECT DISTINCT m.id,m.channel_id FROM reactions r JOIN messages m ON m.id=r.message_id
                        WHERE r.emoji=?1 ORDER BY m.id DESC LIMIT 100",
                    )
                    .and_then(|mut s| {
                        s.query_map([&reacted], |r| Ok((r.get(0)?, r.get(1)?)))?
                            .collect::<rusqlite::Result<Vec<(i64, String)>>>()
                    })
                    .map_err(failed)?;
                tx.execute("DELETE FROM reactions WHERE emoji=?1", [&reacted])
                    .map_err(failed)?;
                for (message, channel) in touched.into_iter().rev() {
                    let updated = crate::messages::message(tx, message)?;
                    out.viewers.push((
                        channel,
                        json!({"event":"message.updated","message":updated}),
                    ));
                }
                out.remove.push(id.to_owned());
                audit(tx, &actor, "emoji.delete", &format!(":{name}:"))?;
                out.everyone
                    .push(json!({"event":"emojis","emojis":emojis(tx).map_err(failed)?}));
                return Ok(out);
            }
            "member.roles"
            | "member.admin"
            | "member.unban"
            | "channel.permissions"
            | "category.image"
            | "server.icon"
            | "invite.create"
            | "invite.list"
            | "invite.update"
            | "invite.revoke"
            | "invite.linked"
            | "invite.unlinked"
            | "webhook.list"
            | "webhook.delete"
            | "bot.list"
            | "bot.delete"
            | "device.remove" => {}
            op if crate::structure::handles(op) => {}
            _ => return Err(("invalid", "Unknown request.".into())),
        }
    }
    // Only from the panel or an app's HTTPS request: `handles` leaves it out.
    if op == "server.icon" {
        crate::icon::apply(tx, &actor, record, &mut out)?;
        return Ok(out);
    }
    if op == "server.update" {
        crate::naming::apply(tx, &actor, record, &mut out)?;
        return Ok(out);
    }
    if crate::files::handles(op) || crate::files::internal(op) {
        crate::files::apply(tx, request, &mut out)?;
        return Ok(out);
    }
    if matches!(op, "e2ee.keys" | "e2ee.commit") {
        crate::keys::apply(tx, &actor, request, &mut out)?;
        return Ok(out);
    }
    if crate::nickname::handles(op) {
        crate::nickname::apply(tx, &mut state.nicknames, &actor, request, &mut out)?;
        return Ok(out);
    }
    if crate::invite::handles(op) {
        crate::invite::apply(tx, &actor, request, &mut out)?;
        return Ok(out);
    }
    if crate::webhook::handles(op) {
        crate::webhook::apply(tx, &actor, request, &mut out)?;
        // Who can see a channel is told that a webhook posts there, or no longer.
        if crate::webhook::changes(op) {
            out.webhooks = true;
            for &user in &request.online {
                let id = i64::try_from(user).map_err(failed)?;
                out.states.insert(user, snapshot(tx, id).map_err(failed)?);
            }
        }
        return Ok(out);
    }
    if crate::bot::handles(op) {
        crate::bot::apply(tx, &actor, request, &mut out)?;
        // A bot's name stands beside its commands.
        if crate::bot::changes(op) {
            out.commands = Some(crate::command::all(tx)?);
        }
        return Ok(out);
    }
    if op == "command.set" {
        crate::command::set(tx, &actor, request, &mut out)?;
        return Ok(out);
    }
    if crate::messages::handles(op) {
        crate::messages::apply(tx, state, request, &mut out)?;
        // A new thread is one more place its channel's readers can see.
        if out.threads {
            for &user in &request.online {
                let id = i64::try_from(user).map_err(failed)?;
                out.states.insert(user, snapshot(tx, id).map_err(failed)?);
            }
        }
        return Ok(out);
    }
    // Who can read each channel with text keys, to see whose readers change.
    let before = crate::keys::readers(tx)?;
    // Bots' tokens, which some changes end. Someone who may change nothing is
    // refused below, and costs nothing here.
    let moves = crate::bot::moves_rights(op);
    let able = matches!(op, "member.leave" | "key.redeem")
        || [Permission::ManageRoles, Permission::ManageChannels]
            .iter()
            .any(|key| actor.server.contains(*key));
    let bots = match moves && able {
        true => crate::bot::standing(tx)?,
        false => Default::default(),
    };
    crate::invite::settle(tx)?;
    match op {
        "member.roles" => {
            let wanted = strings(&record["roleIds"], "Roles", 1000)?;
            set_roles(tx, &actor, &record["userId"], wanted, &mut out)?;
        }
        // A shortcut for giving or taking the Admin role.
        "member.admin" => {
            let (target, _) = holder(tx, &record["userId"])?;
            let mut wanted = tx
                .prepare("SELECT role_id FROM member_roles WHERE member_id=?1 AND role_id NOT IN ('admin','everyone')")
                .and_then(|mut s| s.query_map([target], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>())
                .map_err(failed)?;
            if record["admin"] == true {
                wanted.push("admin".into());
            }
            set_roles(tx, &actor, &record["userId"], wanted, &mut out)?;
        }
        "channel.permissions" => overrides(tx, &actor, record, &mut out)?,
        "member.unban" => {
            actor.require(Permission::Ban)?;
            let target = record["userId"]
                .as_u64()
                .and_then(|id| i64::try_from(id).ok());
            // The name they were banned under, for the audit log.
            let name: Option<String> = match target {
                Some(id) => tx
                    .query_row("SELECT username FROM bans WHERE member_id=?1", [id], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(failed)?,
                None => None,
            };
            let lifted = match target {
                Some(id) => tx
                    .execute("DELETE FROM bans WHERE member_id=?1", [id])
                    .map_err(failed)?,
                None => 0,
            };
            let Some(target) = target.filter(|_| lifted > 0) else {
                return Err(("not_found", "That person is not banned.".into()));
            };
            let who = name
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| target.to_string());
            audit(tx, &actor, "member.unban", &who)?;
            // Back in the member list, and their devices can be trusted again.
            out.everyone.extend(known(tx, target)?);
            let devices = crate::device::bundles(tx).map_err(failed)?;
            out.everyone
                .push(json!({"event":"devices","devices":devices}));
            out.overseers.push(json!({"event":"bans","bans":bans(tx)?}));
            out.unbanned = Some(target as u64);
        }
        "bans.list" => {
            actor.require(Permission::Ban)?;
            out.reply.insert("bans".into(), bans(tx)?);
            return Ok(out);
        }
        // A page of everyone the server knows, by user id, banned people left out.
        "member.list" => {
            let after = match &record["after"] {
                Value::Null => -1,
                value => crate::structure::whole(value, 0, (1 << 53) - 1, "`after`")?,
            };
            let mut page = tx
                .prepare(
                    "SELECT id,username,left_at FROM members WHERE id>?1 AND left_server_at IS NULL AND kind!='webhook'
                    AND id NOT IN (SELECT member_id FROM bans) ORDER BY id LIMIT ?2",
                )
                .and_then(|mut s| {
                    s.query_map(params![after, MEMBER_PAGE as i64 + 1], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<rusqlite::Result<Vec<(i64, String, Option<i64>)>>>()
                })
                .map_err(failed)?;
            let more = page.len() > MEMBER_PAGE;
            page.truncate(MEMBER_PAGE);
            let mut members = Vec::new();
            for (member, name, last_seen) in page {
                let mut entry = json!({"userId":member,"name":name,
                    "roleIds":held(tx, member)?,"lastSeen":last_seen});
                if let Some(nickname) = crate::nickname::of(tx, member).map_err(failed)? {
                    entry["nickname"] = nickname.into();
                }
                if crate::bot::is(member as u64) {
                    entry["kind"] = "bot".into();
                }
                members.push(entry);
            }
            out.reply.insert("members".into(), members.into());
            out.reply.insert("more".into(), more.into());
            return Ok(out);
        }
        "member.poke" => {
            actor.require(Permission::Poke)?;
            let (target, name) = member(tx, &record["userId"])?;
            if target == id {
                return Err(("invalid", "You can't poke yourself.".into()));
            }
            if !request.online.contains(&(target as u64)) {
                return Err(("not_found", format!("{name} isn't connected.")));
            }
            let at = now();
            let until: Option<i64> = tx
                .query_row("SELECT timeout_until FROM members WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .map_err(failed)?;
            if until.is_some_and(|until| until > at) {
                return Err((
                    "timed_out",
                    "You are timed out and can't post for now.".into(),
                ));
            }
            let sealed = match &record["sealed"] {
                Value::Null => Value::Null,
                sealed => check_poke(tx, sealed, id, target, at)?,
            };
            out.poke = Some((
                request.actor,
                target as u64,
                json!({"event":"poke","from":id,"at":at,"sealed":sealed}),
            ));
            return Ok(out);
        }
        // A privilege key makes whoever redeems it an Admin, once.
        "key.redeem" => {
            let key = crate::structure::text(record["key"].as_str(), 64, "A privilege key", true)?;
            let hash: String = (digest(&SHA256, key.as_bytes()).as_ref().iter())
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let used = tx
                .execute(
                    "UPDATE privilege_keys SET used_by=?1, used_at=?2 WHERE key_hash=?3 AND used_at IS NULL",
                    params![actor.name, now(), hash],
                )
                .map_err(failed)?;
            if used == 0 {
                return Err((
                    "invalid_key",
                    "That privilege key is wrong or was already used.".into(),
                ));
            }
            tx.execute(
                "INSERT OR IGNORE INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (?1,'admin',?2,'privilege key')",
                params![id, now()],
            )
            .map_err(failed)?;
            // The first-start key was kept readable for the panel; once any key is spent it goes.
            tx.execute(
                "DELETE FROM settings WHERE key='secret.initialPrivilegeKey'",
                [],
            )
            .map_err(failed)?;
            audit(tx, &actor, "key.redeem", "became admin")?;
            out.everyone.extend(known(tx, id)?);
        }
        // Out of the member list until they sign in again: roles and devices go.
        "member.leave" => {
            crate::invite::leaving(tx, id)?;
            for sql in [
                "DELETE FROM member_roles WHERE member_id=?1",
                "DELETE FROM epoch_wraps WHERE device_id IN (SELECT device_id FROM devices WHERE user_id=?1)",
                "DELETE FROM devices WHERE user_id=?1",
            ] {
                tx.execute(sql, [id]).map_err(failed)?;
            }
            tx.execute(
                "UPDATE members SET left_server_at=?1, left_at=?1 WHERE id=?2",
                params![now(), id],
            )
            .map_err(failed)?;
            audit(tx, &actor, "member.leave", actor.name)?;
            let devices = crate::device::bundles(tx).map_err(failed)?;
            out.everyone
                .push(json!({"event":"member.forgotten","userId":id}));
            out.everyone
                .push(json!({"event":"devices","devices":devices}));
            out.left = Some(request.actor);
            out.rekey = Some(None);
        }
        "device.remove" => crate::keys::apply(tx, &actor, request, &mut out)?,
        "channel.delete" if crate::messages::delete_thread(tx, request, &mut out)? => {}
        // A category's own icon, checked and stored by the panel; none clears it.
        "category.image" if request.panel => {
            let id = record["categoryId"].as_str().unwrap_or("");
            let found: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT name,image_file FROM categories WHERE id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(failed)?;
            let (name, previous) =
                found.ok_or(("not_found", "That category no longer exists.".to_owned()))?;
            let file = record["file"].as_str();
            tx.execute(
                "UPDATE categories SET image_file=?1,image_type=?2,image_size=?3,image_version=image_version+?4 WHERE id=?5",
                params![
                    file,
                    file.and(record["type"].as_str()),
                    file.and(record["size"].as_i64()).unwrap_or(0),
                    i64::from(file.is_some()),
                    id
                ],
            )
            .map_err(failed)?;
            out.remove.extend(previous);
            let what = if file.is_some() { "set" } else { "removed" };
            audit(tx, &actor, "category.image", &format!("{name}: {what}"))?;
            out.reply
                .insert("category".into(), crate::structure::category_json(tx, id)?);
        }
        op => crate::structure::apply(tx, &actor, op, record, &mut out)?,
    }
    crate::invite::settle(tx)?;
    if moves {
        tokens_ended(tx, &bots, (!request.panel).then_some(id), &actor, &mut out)?;
    }
    if out.rekey.is_none() && !before.is_empty() {
        let after = crate::keys::readers(tx)?;
        let changed: Vec<String> = (after.into_iter())
            .filter(|(channel, readers)| before.get(channel) != Some(readers))
            .map(|(channel, _)| channel)
            .collect();
        if !changed.is_empty() {
            out.rekey = Some(Some(changed));
        }
    }
    for &user in &request.online {
        let id = i64::try_from(user).map_err(failed)?;
        out.states.insert(user, snapshot(tx, id).map_err(failed)?);
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rusqlite::Connection;

    /// A server with ana (1, Admin), ben (2) and eve (5) as moderators who
    /// may manage nicknames and make invites, and cy (3) and dee (4) with
    /// only everyone's rights.
    pub(crate) fn server() -> (std::path::PathBuf, Connection) {
        let dir =
            std::env::temp_dir().join(format!("invid-admin-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let db = crate::store::open(&dir.join("voice.db")).unwrap();
        db.execute_batch(
            "INSERT INTO members (id,username,first_seen,last_seen) VALUES
            (1,'ana',0,0),(2,'ben',0,0),(3,'cy',0,0),(4,'dee',0,0),(5,'eve',0,0);
            INSERT INTO roles (id,name,permissions,position) VALUES
            ('mods','Mods','[\"nickname.manage\",\"invite.create\"]',1);
            INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES
            (1,'admin',0,'test'),(2,'mods',0,'test'),(5,'mods',0,'test');",
        )
        .unwrap();
        (dir, db)
    }

    /// What a request answered, and what it told everyone.
    #[derive(Debug)]
    pub(crate) struct Done {
        pub reply: Map<String, Value>,
        pub everyone: Vec<Value>,
    }

    /// One request from `actor`, committed unless refused.
    pub(crate) fn ask(
        db: &mut Connection,
        state: &mut crate::messages::State,
        actor: i64,
        record: Value,
    ) -> Result<Done, Refused> {
        asked(db, state, Some(actor), record, vec![1, 2, 3, 4, 5])
    }

    /// One request from the web panel, with nobody connected.
    pub(crate) fn from_panel(db: &mut Connection, record: Value) -> Result<Done, Refused> {
        asked(db, &mut Default::default(), None, record, Vec::new())
    }

    fn asked(
        db: &mut Connection,
        state: &mut crate::messages::State,
        actor: Option<i64>,
        record: Value,
        online: Vec<u64>,
    ) -> Result<Done, Refused> {
        let tx = db.transaction().unwrap();
        let panel = actor.is_none();
        let actor = actor.unwrap_or(0);
        let actor_name = match panel {
            true => crate::panel::ACTOR.to_owned(),
            false => tx
                .query_row("SELECT username FROM members WHERE id=?1", [actor], |r| {
                    r.get(0)
                })
                .unwrap(),
        };
        let request = Request {
            actor: actor as u64,
            actor_name,
            panel,
            record,
            online,
            device: format!("device{actor}"),
            devices: Vec::new(),
            kicked: Vec::new(),
            storage: false,
            generations: HashMap::new(),
        };
        let mut done = apply(&tx, state, &request)?;
        if let Some((code, message, _)) = done.refusal.take() {
            return Err((code, message));
        }
        tx.commit().unwrap();
        Ok(Done {
            reply: done.reply,
            everyone: done.everyone,
        })
    }

    /// The audit log, oldest first.
    pub(crate) fn audited(db: &Connection) -> Vec<String> {
        db.prepare("SELECT actor||'|'||action||'|'||detail FROM audit_log ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn a_channel_override_can_name_every_channel_key() {
        let dir = std::env::temp_dir().join(format!(
            "invid-overrides-{}",
            crate::store::token(8).unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut db = crate::store::open(&dir.join("voice.db")).unwrap();
        let lobby: String = db
            .query_row("SELECT id FROM channels WHERE name='Lobby'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let tx = db.transaction().unwrap();
        let actor = Actor {
            name: "ana",
            admin: true,
            highest: u32::MAX,
            server: crate::permissions::Grants::all(),
        };
        let every = crate::structure::tests::every_permission();
        let channel = &every[..crate::permissions::CHANNEL_PERMISSIONS];
        assert_eq!(channel.last().unwrap(), "command.use");
        let set = |allow: &[String], deny: &[String]| {
            let record = json!({"channelId":lobby,"target":"everyone","allow":allow,"deny":deny});
            overrides(&tx, &actor, &record, &mut Applied::default())
        };
        set(channel, &[]).unwrap();
        set(&[], channel).unwrap();
        let (_, deny): (String, String) = tx
            .query_row(
                "SELECT allow,deny FROM channel_overrides WHERE channel_id=?1",
                [&lobby],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(serde_json::from_str::<Vec<String>>(&deny).unwrap(), channel);
        // One more than there are is refused for its length, saying so.
        let mut more = channel.to_vec();
        more.push("text.send".into());
        assert_eq!(
            set(&more, &[]).unwrap_err().1,
            format!("Allowed permissions can name at most {}.", channel.len())
        );
        // A server key is still refused by name.
        let mut server = channel[1..].to_vec();
        server.push("channel.manage".into());
        assert_eq!(
            set(&server, &[]).unwrap_err(),
            (
                "invalid",
                "channel.manage can't be set per channel.".to_owned()
            )
        );
        drop(tx);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
