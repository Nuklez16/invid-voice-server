//! Protocol 2 admission against a fixed read-only policy snapshot. A connected
//! peer is awaiting device registration and holds no channel or media rights.
use crate::{
    admission::{Admission, Error, Policy},
    lease::Lease,
    pass::{Keys, Passes, Refusal},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use hyper::{
    Request, StatusCode as Code,
    body::{Bytes, Incoming},
};
use invid_relay::{Command, Relay};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(super) struct Security {
    pub database: crate::device::Worker,
    pub keys: Keys,
    pub password: Option<Zeroizing<String>>,
    pub banned: HashSet<u64>,
}

struct Entry {
    user: u64,
    name: String,
    avatar: Option<String>,
    challenge: String,
    device: String,
    joined: bool,
    saving: bool,
    deadline: Option<Instant>,
    member: Option<crate::device::Member>,
    status: crate::status::State,
    _lease: Lease,
}

pub(super) struct Sessions {
    relay: Arc<Relay>,
    admission: Admission,
    security: Security,
    server: Value,
    max_users: usize,
    changed: tokio::sync::Notify,
    invalid: AtomicBool,
    entries: Mutex<HashMap<String, Entry>>,
}

fn random() -> Result<String, Error> {
    let mut value = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *value)
        .map_err(|_| Error::Unavailable)?;
    Ok(B64.encode(value.as_slice()))
}

fn failure(status: Code, error: &str) -> (Code, Bytes) {
    let body = json!({"ok":false,"error":error,"message":"Session request refused."});
    (status, Bytes::from(body.to_string()))
}

impl Sessions {
    pub(super) fn new(
        security: Security,
        info: &super::discovery::Info,
        relay: Arc<Relay>,
    ) -> Self {
        Self {
            admission: Admission::new(Passes::new(info.server_id.clone(), 65536)),
            server: json!({"id":info.server_id,"name":info.name,"version":info.version}),
            max_users: info.max_users as usize,
            entries: Mutex::default(),
            changed: Default::default(),
            invalid: AtomicBool::new(false),
            security,
            relay,
        }
    }

    // External edits invalidate the whole staged policy snapshot. Never
    // keep existing grants alive until a subsequent login happens to check.
    fn invalidate(&self) {
        let mut entries = self.entries.lock().expect("sessions");
        self.invalid.store(true, Ordering::Release);
        entries.clear(); // Dropping every lease revokes tickets and peers.
    }

    pub(super) async fn monitor(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while !self.invalid.load(Ordering::Acquire) {
            tick.tick().await;
            if self.entries.lock().expect("sessions").is_empty() {
                continue;
            }
            let check = self.security.database.check_policy();
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), check).await,
                Ok(true)
            ) {
                self.invalidate();
                break;
            }
        }
        // A stale service must continue refusing logins until restart.
        std::future::pending::<()>().await;
    }

    /// Coalesce registration bursts and serialise once for all verified
    /// recipients. Staged sessions are outside all voice rooms.
    pub(super) async fn presence(&self) {
        loop {
            self.changed.notified().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (members, sessions) = {
                let entries = self.entries.lock().expect("sessions");
                let mut users = std::collections::BTreeMap::new();
                let mut sessions = Vec::new();
                for (id, e) in entries.iter() {
                    if e.member.is_none() {
                        continue;
                    }
                    sessions.push(id.clone());
                    let group = users.entry(e.user).or_insert_with(Vec::new);
                    group.push(e);
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64;
                let members: Vec<_> = users
                    .values()
                    .map(|devices| {
                        let e = devices
                            .iter()
                            .max_by_key(|d| d.status.active)
                            .expect("nonempty");
                        let member = e.member.as_ref().expect("registered");
                        let away=devices.iter().all(|d|d.status.away);
                        let message=if away {devices.iter().find(|d|!d.status.message.is_empty()).map_or("",|d|d.status.message.as_str())} else {""};
                        json!({"id":e.user,"username":e.name,"avatar":e.avatar,"channelId":null,
                        "muted":e.status.muted,"deafened":e.status.deafened,"serverMuted":member.server_muted,
                        "admin":member.roles.iter().any(|role|role=="admin"),"away":away,
                        "awayMessage":message,"roles":member.roles,"devices":devices.len(),
                        "timeoutUntil":member.timeout_until.filter(|end|*end>now)})
                    })
                    .collect();
                (members, sessions)
            };
            if !sessions.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record: json!({"event":"presence","members":members}),
                    text: false,
                });
            }
        }
    }

    pub(super) fn online(&self) -> usize {
        self.entries
            .lock()
            .expect("sessions")
            .values()
            .filter(|e| e.joined && e.deadline.is_none())
            .map(|e| e.user)
            .collect::<HashSet<_>>()
            .len()
    }

    pub(super) async fn login(&self, peer: IpAddr, request: Request<Incoming>) -> (Code, Bytes) {
        if !request
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            })
        {
            return failure(Code::UNSUPPORTED_MEDIA_TYPE, "invalid");
        }
        let mut incoming = request.into_body();
        let mut body = Zeroizing::new(Vec::new());
        while let Some(frame) = incoming.frame().await {
            let Ok(frame) = frame else {
                return failure(Code::BAD_REQUEST, "invalid");
            };
            let Some(data) = frame.data_ref() else {
                continue;
            };
            if data.len() > 65536 - body.len() {
                return failure(Code::PAYLOAD_TOO_LARGE, "invalid");
            }
            body.extend_from_slice(data);
        }
        match self.create(peer, &body).await {
            Ok(payload) => (Code::OK, payload),
            Err(Error::Invalid) => failure(Code::BAD_REQUEST, "invalid"),
            Err(Error::Protocol) => failure(Code::CONFLICT, "protocol"),
            Err(Error::Banned) => failure(Code::FORBIDDEN, "banned"),
            Err(Error::PasswordRequired) => failure(Code::FORBIDDEN, "password_required"),
            Err(Error::WrongPassword) => failure(Code::FORBIDDEN, "wrong_password"),
            Err(Error::SlowDown) => failure(Code::TOO_MANY_REQUESTS, "slow_down"),
            Err(Error::Full) => failure(Code::SERVICE_UNAVAILABLE, "full"),
            Err(Error::Busy | Error::Unavailable | Error::Pass(Refusal::Busy)) => {
                failure(Code::SERVICE_UNAVAILABLE, "unavailable")
            }
            Err(Error::Pass(_)) => failure(Code::UNAUTHORIZED, "bad_pass"),
        }
    }

    async fn create(&self, peer: IpAddr, body: &[u8]) -> Result<Bytes, Error> {
        if self.invalid.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis() as u64;
        let checked = self
            .admission
            .check(
                peer,
                now,
                Policy {
                    keys: &self.security.keys,
                    banned: &self.security.banned,
                    password_record: self.security.password.as_ref().map(|s| s.as_str()),
                    relay_available: true,
                },
                body,
            )
            .await?;
        if !self
            .security
            .database
            .policy()
            .ok_or(Error::Busy)?
            .await
            .unwrap_or(false)
        {
            self.invalidate();
            return Err(Error::Unavailable);
        }
        let device = B64.encode(checked.device());
        let user = checked.identity().id;
        let name = checked.identity().username.clone();
        let avatar = checked.identity().avatar.clone();
        let mut entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
        if self.invalid.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        let at = Instant::now();
        entries.retain(|_, entry| entry.deadline.is_none_or(|d| d > at));
        // Reserve capacity before issuing a ticket. Parallel requests cannot
        // both take the final place, even before their QUIC connections arrive.
        let held = entries.values().filter(|e| e.user == user).count();
        if entries.len() >= 4096 || held >= 10 {
            return Err(Error::Busy);
        }
        if held == 0
            && entries
                .values()
                .map(|e| e.user)
                .collect::<HashSet<_>>()
                .len()
                >= self.max_users
        {
            return Err(Error::Full);
        }
        let token = Zeroizing::new(random()?);
        let challenge = random()?;
        let port = self
            .relay
            .local_addr()
            .map_err(|_| Error::Unavailable)?
            .port();
        let (lease, ticket) = checked
            .issue(self.relay.clone())
            .map_err(|_| Error::Unavailable)?;
        let payload = Zeroizing::new(
            serde_json::to_vec(&json!({"ok":true,"protocol":2,
            "sender":lease.sender(),"port":port,"ticket":ticket.as_str(),"token":token.as_str(),
            "expiresAt":now+120000}))
            .map_err(|_| Error::Unavailable)?,
        );
        entries.insert(
            lease.session().to_owned(),
            Entry {
                user,
                name,
                avatar,
                challenge,
                device,
                joined: false,
                saving: false,
                deadline: Some(at + Duration::from_secs(30)),
                member: None,
                status: Default::default(),
                _lease: lease,
            },
        );
        Ok(Bytes::from_owner(payload))
    }

    pub(super) fn expire(&self) {
        let now = Instant::now();
        self.entries
            .lock()
            .expect("sessions")
            .retain(|_, e| e.deadline.is_none_or(|d| d > now));
    }

    fn complete(&self, id: &str, re: Value, saved: Option<crate::device::Registered>) {
        let mut entries = self.entries.lock().expect("sessions");
        let Some(entry) = entries.get(id) else { return };
        if let Some(crate::device::Registered { events, member }) = saved
            && entry.saving
            && entry.deadline.is_some_and(|end| end > Instant::now())
            && events.into_iter().all(|record| {
                self.relay
                    .apply(Command::Deliver {
                        session: Some(id.to_owned()),
                        sessions: vec![],
                        record,
                        text: false,
                    })
                    .is_ok()
            })
            && self
                .relay
                .apply(Command::Deliver {
                    session: Some(id.to_owned()),
                    sessions: vec![],
                    record: json!({"re":re,"ok":true}),
                    text: false,
                })
                .is_ok()
        {
            let old = entries
                .iter()
                .find(|(_, e)| {
                    e.deadline.is_none() && e.user == entry.user && e.device == entry.device
                })
                .map(|(k, _)| k.clone());
            if let Some(old) = old {
                entries.remove(&old);
            }
            let registered = entries.get_mut(id).expect("current session");
            registered.member = Some(member);
            registered.status.active = Some(Instant::now());
            self.changed.notify_one();
            registered.saving = false;
            registered.deadline = None;
            registered.challenge.clear();
            return;
        }
        entries.remove(id);
    }

    pub(super) fn event(self: &Arc<Self>, event: Value) {
        let Some(id) = event["session"].as_str() else {
            return;
        };
        let mut entries = self.entries.lock().expect("sessions");
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        if entry.deadline.is_some_and(|d| d <= Instant::now()) {
            entries.remove(id);
            return;
        }
        if event["event"] == "record"
            && event["text"] == false
            && entry.member.is_some()
            && let Some(reply) = entry.status.handle(&event["record"])
        {
            if reply["ok"] == true && event["record"]["op"] == "voice.state" {
                self.changed.notify_one();
            }
            if self
                .relay
                .apply(Command::Deliver {
                    session: Some(id.into()),
                    sessions: vec![],
                    record: reply,
                    text: false,
                })
                .is_ok()
            {
                return;
            }
        }
        if event["event"] == "record"
            && event["text"] == false
            && entry.joined
            && !entry.saving
            && let Some(deadline) = entry.deadline
        {
            let record = &event["record"];
            let user = entry.user;
            let device = entry.device.clone();
            let challenge = entry.challenge.clone();
            let valid_id = record["id"]
                .as_str()
                .is_some_and(|id| !id.is_empty() && id.len() <= 128)
                || record["id"].is_u64();
            let request = crate::device::Registration {
                user,
                device: device.clone(),
                challenge,
                name: entry.name.clone(),
                avatar: entry.avatar.clone(),
                record: record.clone(),
                deadline,
            };
            let reserved: HashSet<_> = entries
                .values()
                .filter(|e| e.user == user && (e.deadline.is_none() || e.saving))
                .map(|e| e.device.as_str())
                .collect();
            if valid_id
                && record["op"] == "device.register"
                && (reserved.contains(device.as_str()) || reserved.len() < 5)
                && let Some(done) = self.security.database.submit(request)
            {
                entries.get_mut(id).expect("current session").saving = true;
                let owner = self.clone();
                let id = id.to_owned();
                let re = record["id"].clone();
                tokio::spawn(async move {
                    owner.complete(&id, re, done.await.ok().flatten());
                });
                return;
            }
            entries.remove(id);
            return;
        }
        match event["event"].as_str() {
            Some("joined") if !entry.joined => {
                let hello = json!({"event":"hello","protocol":2,"challenge":entry.challenge,
                    "server":self.server,"features":[],
                    "me":{"id":entry.user,"username":entry.name,"avatar":entry.avatar}});
                if self
                    .relay
                    .apply(Command::Deliver {
                        session: Some(id.into()),
                        sessions: vec![],
                        record: hello,
                        text: false,
                    })
                    .is_ok()
                {
                    entry.joined = true;
                    entry.deadline = Some(Instant::now() + Duration::from_secs(30));
                    return;
                }
            }
            Some("stats") if entry.joined => return,
            // Never accept a room operation before registered device proof.
            _ => {}
        }
        if entry.member.is_some() {
            self.changed.notify_one();
        }
        entries.remove(id);
    }
}
