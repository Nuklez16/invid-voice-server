//! Protocol 2 login checks before session creation. A successful result is
//! NOT a relay ticket. Recheck mutable policy in the session owner on commit.
use crate::{
    pass::{Identity, Keys, Passes, Refusal},
    password,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    pin::Pin,
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const WINDOW: Duration = Duration::from_secs(600);
const LIMIT: usize = 8;
const MAX_PEERS: usize = 16384;

#[derive(Default)]
struct Attempts {
    failures: Vec<Instant>,
    pending: usize,
}

impl Attempts {
    fn active(&mut self, now: Instant) -> bool {
        self.failures.retain(|at| now.duration_since(*at) < WINDOW);
        self.pending != 0 || !self.failures.is_empty()
    }
}

/// Failures counted by address over the last ten minutes. Sign-in has one, and
/// the integrations port another (integrations.rs): neither counts for the other.
pub(crate) struct Limits {
    peers: HashMap<IpAddr, Attempts>,
    last_sweep: Option<Instant>,
    /// How many failures shut an address out.
    failures: usize,
    /// How many failures and attempts still running it may have together.
    together: usize,
}

impl Limits {
    pub(crate) fn new(failures: usize, together: usize) -> Self {
        Self {
            peers: HashMap::new(),
            last_sweep: None,
            failures,
            together,
        }
    }

    /// How long an address that is shut out has to wait.
    pub(crate) fn wait(&self, peer: IpAddr, now: Instant) -> Duration {
        let failures = self.peers.get(&peer).map_or(&[][..], |a| &a.failures);
        (failures.len().checked_sub(self.failures))
            .and_then(|at| failures.get(at))
            .map_or(Duration::ZERO, |at| {
                (*at + WINDOW).saturating_duration_since(now)
            })
    }

    fn reserve(&mut self, peer: IpAddr, now: Instant) -> Result<(), Error> {
        if self
            .last_sweep
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(30))
        {
            self.peers.retain(|_, a| a.active(now));
            self.last_sweep = Some(now);
        }
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&peer) {
            return Err(Error::Busy);
        }
        let attempts = self.peers.entry(peer).or_default();
        attempts.active(now);
        if attempts.failures.len() >= self.failures
            || attempts.failures.len() + attempts.pending >= self.together
        {
            return Err(Error::SlowDown);
        }
        attempts.pending += 1;
        Ok(())
    }
}

// Count pending requests too. A cancelled login cannot evade the failure limit.
pub(crate) struct Attempt<'a> {
    limits: &'a Mutex<Limits>,
    peer: IpAddr,
    pub(crate) failed: bool,
}

impl<'a> Attempt<'a> {
    pub(crate) fn begin(limits: &'a Mutex<Limits>, peer: IpAddr) -> Result<Self, Error> {
        (limits.lock().map_err(|_| Error::Busy)?).reserve(peer, Instant::now())?;
        Ok(Self {
            limits,
            peer,
            failed: false,
        })
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if let Ok(mut limits) = self.limits.lock()
            && let Some(a) = limits.peers.get_mut(&self.peer)
        {
            a.pending -= 1;
            if self.failed {
                a.failures.push(Instant::now());
            } else if a.pending == 0 && a.failures.is_empty() {
                limits.peers.remove(&self.peer);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Protocol,
    Unavailable,
    Pass(Refusal),
    Banned,
    Full,
    PasswordRequired,
    WrongPassword,
    InviteInvalid,
    SlowDown,
    Busy,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    protocol: u32,
    device_id: String,
    pass: String,
    password: Option<String>,
    invite: Option<String>,
}

pub struct Checked {
    pub(crate) identity: Identity,
    pub(crate) device: [u8; 16],
    /// The live invite they came with, whose use is still to be counted.
    pub(crate) invite: Option<String>,
}

/// Asks whether an account may come in with an invite's token.
pub type Invites<'a> = dyn Fn(String, u64) -> Pin<Box<dyn Future<Output = Result<bool, Error>> + Send + 'a>>
    + Send
    + Sync
    + 'a;

/// Supplied by the server, never deserialised from the request. None denotes
/// an explicitly unprotected server. A failed settings read must abort login.
pub struct Policy<'a> {
    pub keys: &'a Keys,
    pub banned: &'a HashSet<u64>,
    pub password_record: Option<&'a str>,
    pub relay_available: bool,
    /// How invites are looked up; none refuses every invite.
    pub invites: Option<&'a Invites<'a>>,
}

pub struct Admission {
    passes: Mutex<Passes>,
    limits: Mutex<Limits>,
}

impl Admission {
    pub fn new(passes: Passes) -> Self {
        Self {
            passes: Mutex::new(passes),
            limits: Mutex::new(Limits::new(LIMIT, LIMIT)),
        }
    }

    /// Use the transport peer address and server time. HTTP callers must
    /// enforce the body limit while reading and discard the buffer securely.
    pub async fn check(
        &self,
        peer: IpAddr,
        now_ms: u64,
        policy: Policy<'_>,
        body: &[u8],
    ) -> Result<Checked, Error> {
        let peer = peer.to_canonical();
        let mut attempt = Attempt::begin(&self.limits, peer)?;
        if body.len() > 65536 {
            return Err(Error::Invalid);
        }
        let req: Request = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        let password = req.password.map(Zeroizing::new);
        let pass = Zeroizing::new(req.pass);
        if req.protocol != 2 {
            return Err(Error::Protocol);
        }
        let mut device = [0; 16];
        if URL_SAFE_NO_PAD
            .decode_slice(req.device_id, &mut device)
            .ok()
            != Some(device.len())
        {
            return Err(Error::Invalid);
        }
        if !policy.relay_available {
            return Err(Error::Unavailable);
        }
        let identity = self
            .passes
            .lock()
            .map_err(|_| Error::Busy)?
            .consume(&pass, policy.keys, now_ms)
            .map_err(|e| {
                attempt.failed = e != Refusal::Busy;
                Error::Pass(e)
            })?;
        if policy.banned.contains(&identity.id) {
            return Err(Error::Banned);
        }
        // A live invite stands in for the server password. A dead one is
        // refused whatever password came with it, and counts as a wrong one.
        if let Some(token) = &req.invite {
            attempt.failed = true;
            let live = match policy.invites {
                Some(live) => live(token.clone(), identity.id).await,
                None => Ok(false),
            };
            attempt.failed = live == Ok(false);
            if !live? {
                return Err(Error::InviteInvalid);
            }
        } else if let Some(record) = policy.password_record {
            let password = password
                .filter(|p| !p.is_empty())
                .ok_or(Error::PasswordRequired)?;
            attempt.failed = true;
            match password::verify(password, record).await {
                Ok(true) => attempt.failed = false,
                Ok(false) => return Err(Error::WrongPassword),
                Err(_) => {
                    attempt.failed = false;
                    return Err(Error::Busy);
                }
            }
        }
        Ok(Checked {
            identity,
            device,
            invite: req.invite,
        })
    }
}

impl Checked {
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn device(&self) -> &[u8; 16] {
        &self.device
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limit_includes_in_flight_and_expires_at_ten_minutes() {
        let mut limits = Limits::new(LIMIT, LIMIT);
        let peer = "127.0.0.1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..LIMIT {
            limits.reserve(peer, now).unwrap();
        }
        assert_eq!(limits.reserve(peer, now + WINDOW), Err(Error::SlowDown));
        let a = limits.peers.get_mut(&peer).unwrap();
        a.pending = 0;
        a.failures = vec![now + WINDOW; LIMIT];
        assert_eq!(
            limits.reserve(peer, now + WINDOW * 2 - Duration::from_millis(1)),
            Err(Error::SlowDown)
        );
        limits.reserve(peer, now + WINDOW * 2).unwrap();
    }

    #[test]
    fn another_limit_counts_only_its_own_failures() {
        let (signing_in, posting) = (
            Mutex::new(Limits::new(LIMIT, LIMIT)),
            Mutex::new(Limits::new(20, 100)),
        );
        let peer = "192.0.2.1".parse().unwrap();
        for _ in 0..20 {
            Attempt::begin(&posting, peer).unwrap().failed = true;
        }
        assert!(matches!(
            Attempt::begin(&posting, peer),
            Err(Error::SlowDown)
        ));
        let wait = posting.lock().unwrap().wait(peer, Instant::now());
        assert!(wait > WINDOW - Duration::from_secs(5) && wait <= WINDOW);
        let other = "192.0.2.2".parse().unwrap();
        assert_eq!(
            posting.lock().unwrap().wait(other, Instant::now()),
            Duration::ZERO
        );
        // Many at once are no failures.
        let running: Vec<_> = (0..64).map(|_| Attempt::begin(&posting, other)).collect();
        assert!(running.iter().all(Result::is_ok));
        drop(running);
        assert!(!posting.lock().unwrap().peers.contains_key(&other));
        assert!(Attempt::begin(&signing_in, peer).is_ok());
    }
}
