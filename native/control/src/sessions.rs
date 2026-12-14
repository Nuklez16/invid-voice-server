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
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(super) struct Security {
    pub registry: Mutex<crate::device::Registry>,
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
    deadline: Option<Instant>,
    _lease: Lease,
}

pub(super) struct Sessions {
    relay: Arc<Relay>,
    admission: Admission,
    security: Security,
    server: Value,
    max_users: usize,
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
            security,
            relay,
        }
    }

    pub(super) fn online(&self) -> usize {
        self.entries
            .lock()
            .expect("sessions")
            .values()
            .filter(|e| e.joined && e.deadline.is_none_or(|d| d > Instant::now()))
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
        let device = B64.encode(checked.device());
        let user = checked.identity().id;
        let name = checked.identity().username.clone();
        let avatar = checked.identity().avatar.clone();
        let mut entries = self.entries.lock().map_err(|_| Error::Unavailable)?;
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
                deadline: Some(at + Duration::from_secs(30)),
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

    pub(super) fn event(&self, event: Value) {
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
            && entry.joined
            && entry.deadline.is_some()
        {
            let record = &event["record"];
            let user = entry.user;
            let device = entry.device.clone();
            let challenge = entry.challenge.clone();
            let valid_id = record["id"]
                .as_str()
                .is_some_and(|id| !id.is_empty() && id.len() <= 128)
                || record["id"].is_u64();
            let other = entries
                .iter()
                .find(|(_, e)| e.deadline.is_none() && e.device == device && e.user == user)
                .map(|(id, _)| id.clone());
            if valid_id
                && record["op"] == "device.register"
                && (other.is_some()
                    || entries
                        .values()
                        .filter(|e| e.user == user && e.deadline.is_none())
                        .count()
                        < 5)
                && self
                    .security
                    .registry
                    .lock()
                    .expect("device registry")
                    .register(user, &device, &challenge, record)
                    .is_some()
                && self
                    .relay
                    .apply(Command::Deliver {
                        session: Some(id.to_owned()),
                        sessions: vec![],
                        record: json!({"re":record["id"],"ok":true}),
                        text: false,
                    })
                    .is_ok()
            {
                if let Some(old) = other {
                    entries.remove(&old);
                }
                if let Some(registered) = entries.get_mut(id) {
                    registered.deadline = None;
                    registered.challenge.clear();
                }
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
        entries.remove(id);
    }
}
