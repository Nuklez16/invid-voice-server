//! The wire byte sequences are fixed by src/e2ee.ts and src/nativeRelay.ts.
//! Never accept a device identifier without both signatures and matching pins.
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::Value;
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
}

/// One visible voice channel's rights for one member, as of registration.
pub(crate) struct Voice {
    pub connect: bool,
    pub speak: bool,
    /// Screen sharing, when the channel allows it at all.
    pub share: bool,
    pub bitrate: u32,
    /// How many people the channel holds; 0 for no limit.
    pub limit: u32,
}

pub(super) struct Registered {
    pub events: Vec<Value>,
    pub member: Member,
    /// The device's Ed25519 key, which signs its MLS credential.
    pub signing_key: String,
    pub voice: std::collections::HashMap<String, Voice>,
    pub manage: bool,
    pub frame_ms: u32,
    /// Every device a client may be asked to trust in a roster.
    pub devices: Vec<Value>,
}

pub(super) struct Registration {
    pub user: u64,
    pub name: String,
    pub avatar: Option<String>,
    pub device: String,
    pub challenge: String,
    pub record: Value,
    pub deadline: Instant,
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
        let (bundle, pin) = self.verified().ok_or("invalid device")?;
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
        let existing = tx
            .prepare_cached("SELECT user_id,bundle FROM devices WHERE device_id=?1")?
            .query_row([&self.device], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?;
        if let Some((owner, stored)) = existing {
            let old: Bundle = serde_json::from_str(&stored)?;
            if owner != user || old.pin(self.user, &self.device).as_ref() != Some(&pin) {
                return Err("changed device".into());
            }
        } else if tx
            .prepare_cached("SELECT count(*) FROM devices WHERE user_id=?1")?
            .query_row([user], |row| row.get::<_, i64>(0))?
            >= 10
        {
            return Err("device limit".into());
        }
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        tx.prepare_cached("INSERT INTO members (id,username,avatar,first_seen,last_seen)
            VALUES (?1,?2,?3,?4,?4) ON CONFLICT(id) DO UPDATE SET
            username=excluded.username, avatar=excluded.avatar, last_seen=excluded.last_seen,left_server_at=NULL")?
            .execute(params![user,self.name,self.avatar,now])?;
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
        let roles=tx.prepare_cached("SELECT role_id FROM member_roles JOIN roles ON roles.id=role_id WHERE member_id=?1 AND role_id!='everyone' ORDER BY roles.position")?
            .query_map([user],|row|row.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        let (server_muted, timeout_until) = tx.query_row(
            "SELECT server_muted,timeout_until FROM members WHERE id=?1",
            [user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let events = crate::permissions::sidebar(&tx, user)?;
        let (voice, manage) = crate::permissions::voice(&tx, user)?;
        let frame_ms = tx
            .prepare_cached("SELECT value FROM settings WHERE key='voiceFrameMs'")?
            .query_row([], |row| row.get::<_, String>(0))
            .optional()?
            .map_or(10, |value| if value == "5" { 5 } else { 10 });
        let devices = tx
            .prepare_cached(
                "SELECT bundle FROM devices d WHERE NOT EXISTS
                (SELECT 1 FROM bans b WHERE b.member_id=d.user_id)
                ORDER BY d.user_id,d.created_at,d.device_id",
            )?
            .query_map([], |row| row.get::<_, String>(0))?
            .map(|bundle| Ok(serde_json::from_str::<Value>(&bundle?)?))
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
        if self.deadline <= Instant::now() {
            return Err("expired challenge".into());
        }
        tx.commit()?;
        Ok(Registered {
            events,
            member: Member {
                roles,
                server_muted,
                timeout_until,
            },
            signing_key: bundle.ed25519,
            voice,
            manage,
            frame_ms,
            devices,
        })
    }
}

fn unchanged(db: &Connection, version: i64) -> bool {
    db.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
        .is_ok_and(|v| v == version)
}

enum Work {
    Policy(oneshot::Sender<bool>),
    Register(Box<Registration>, oneshot::Sender<Option<Registered>>),
}

/// Only this worker owns the staged SQLite handle. Its bounded inbox cannot
/// block the QUIC accept loop or hold a forwarding lock.
pub(super) struct Worker(mpsc::Sender<Work>);
impl Worker {
    pub fn start(mut db: Connection, version: i64) -> std::io::Result<Self> {
        let (tx, mut rx) = mpsc::channel::<Work>(32);
        std::thread::Builder::new()
            .name("voice-db".into())
            .spawn(move || {
                while let Some(work) = rx.blocking_recv() {
                    match work {
                        Work::Policy(done) => {
                            let _ = done.send(unchanged(&db, version));
                        }
                        Work::Register(request, done) => {
                            if !done.is_closed() {
                                let _ = done.send(request.save(&mut db, version).ok());
                            }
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
    pub fn policy(&self) -> Option<oneshot::Receiver<bool>> {
        let (done, rx) = oneshot::channel();
        self.0.try_send(Work::Policy(done)).ok()?;
        Some(rx)
    }
    pub fn submit(&self, request: Registration) -> Option<oneshot::Receiver<Option<Registered>>> {
        let (done, rx) = oneshot::channel();
        self.0
            .try_send(Work::Register(Box::new(request), done))
            .ok()?;
        Some(rx)
    }
}
