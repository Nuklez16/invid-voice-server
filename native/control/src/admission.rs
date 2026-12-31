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

#[derive(Default)]
struct Limits {
    peers: HashMap<IpAddr, Attempts>,
    last_sweep: Option<Instant>,
}

impl Limits {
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
        if attempts.failures.len() + attempts.pending >= LIMIT {
            return Err(Error::SlowDown);
        }
        attempts.pending += 1;
        Ok(())
    }
}

// Count pending requests too. A cancelled login cannot evade the failure limit.
struct Attempt<'a> {
    limits: &'a Mutex<Limits>,
    peer: IpAddr,
    failed: bool,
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

/// Bad bot tokens by address. A token is too long to guess, so this only
/// spares the database: a program that keeps coming back with one old token
/// counts once, and the bots beside it with good ones come in, however many.
#[derive(Default)]
struct BadTokens(HashMap<IpAddr, Vec<(String, Instant)>>);

impl BadTokens {
    /// Whether a token's hash is one that was found bad already. Refused for
    /// anyone at an address that had too many different ones.
    fn known(&mut self, peer: IpAddr, hash: &str, now: Instant) -> Result<bool, Error> {
        let Some(bad) = self.0.get_mut(&peer) else {
            return Ok(false);
        };
        bad.retain(|(_, at)| now.duration_since(*at) < WINDOW);
        if bad.iter().any(|(old, _)| old == hash) {
            return Ok(true);
        }
        match bad.len() >= LIMIT {
            true => Err(Error::SlowDown),
            false => Ok(false),
        }
    }

    fn note(&mut self, peer: IpAddr, hash: String, now: Instant) {
        if self.0.len() >= MAX_PEERS && !self.0.contains_key(&peer) {
            self.0.retain(|_, bad| {
                bad.retain(|(_, at)| now.duration_since(*at) < WINDOW);
                !bad.is_empty()
            });
            if self.0.len() >= MAX_PEERS {
                return;
            }
        }
        let bad = self.0.entry(peer).or_default();
        if bad.len() < LIMIT && bad.iter().all(|(old, _)| *old != hash) {
            bad.push((hash, now));
        }
    }
}

/// Whether something could be a bot's token at all.
fn is_token(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
    /// No bot has the token.
    WrongBot,
    SlowDown,
    Busy,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    protocol: u32,
    device_id: String,
    pass: Option<String>,
    password: Option<String>,
    invite: Option<String>,
    /// A bot's token, which stands in for the pass and the password.
    bot: Option<String>,
}

pub struct Checked {
    pub(crate) identity: Identity,
    pub(crate) device: [u8; 16],
    /// The live invite they came with, whose use is still to be counted.
    pub(crate) invite: Option<String>,
    /// The hash of the token a bot came with, to be looked at once more.
    pub(crate) bot: Option<String>,
}

/// Asks whether an account may come in with an invite's token.
pub type Invites<'a> = dyn Fn(String, u64) -> Pin<Box<dyn Future<Output = Result<bool, Error>> + Send + 'a>>
    + Send
    + Sync
    + 'a;

/// Asks which bot has the token with a hash.
pub type Bots<'a> = dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<Option<Identity>, Error>> + Send + 'a>>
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
    /// How bots are looked up; none refuses every bot.
    pub bots: Option<&'a Bots<'a>>,
}

pub struct Admission {
    passes: Mutex<Passes>,
    limits: Mutex<Limits>,
    /// Bots' own, so one with an old token shuts out nobody at its address.
    bots: Mutex<BadTokens>,
}

impl Admission {
    pub fn new(passes: Passes) -> Self {
        Self {
            passes: Mutex::new(passes),
            limits: Mutex::default(),
            bots: Mutex::default(),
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
        let req = (body.len() <= 65536)
            .then(|| serde_json::from_slice::<Request>(body).ok())
            .flatten();
        // A bot's sign-ins are counted on their own.
        let mut attempt = match &req {
            Some(req) if req.bot.is_some() => None,
            _ => {
                self.limits
                    .lock()
                    .map_err(|_| Error::Busy)?
                    .reserve(peer, Instant::now())?;
                Some(Attempt {
                    limits: &self.limits,
                    peer,
                    failed: false,
                })
            }
        };
        let req = req.ok_or(Error::Invalid)?;
        let password = req.password.map(Zeroizing::new);
        let pass = req.pass.map(Zeroizing::new);
        let bot = req.bot.map(Zeroizing::new);
        // Who comes is one or the other, and a bot needs nothing else.
        let alone = pass.is_none() && password.is_none() && req.invite.is_none();
        if (bot.is_some() && !alone) || (bot.is_none() && pass.is_none()) {
            return Err(Error::Invalid);
        }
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
        if let Some(token) = bot {
            return self.check_bot(peer, &token, device, policy.bots).await;
        }
        // Only a bot comes without either.
        let (Some(pass), Some(attempt)) = (pass, &mut attempt) else {
            return Err(Error::Invalid);
        };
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
            bot: None,
        })
    }

    async fn check_bot(
        &self,
        peer: IpAddr,
        token: &str,
        device: [u8; 16],
        bots: Option<&Bots<'_>>,
    ) -> Result<Checked, Error> {
        // Whoever has one address of an IPv6 network has them all.
        let peer = crate::integrations::source(peer);
        let hash = crate::webhook::hashed(token);
        let bad = || self.bots.lock().map_err(|_| Error::Busy);
        if bad()?.known(peer, &hash, Instant::now())? {
            return Err(Error::WrongBot);
        }
        let found = match bots {
            Some(bots) if is_token(token) => bots(hash.clone()).await?,
            _ => None,
        };
        let Some(identity) = found else {
            bad()?.note(peer, hash, Instant::now());
            return Err(Error::WrongBot);
        };
        Ok(Checked {
            identity,
            device,
            invite: None,
            bot: Some(hash),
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
        let mut limits = Limits::default();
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
    fn a_bad_token_counts_once_and_good_ones_never() {
        let mut bad = BadTokens::default();
        let (peer, other) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let now = Instant::now();
        for _ in 0..LIMIT * 3 {
            bad.note(peer, "old".into(), now);
        }
        assert_eq!(bad.known(peer, "old", now), Ok(true));
        assert_eq!(bad.known(peer, "new", now), Ok(false));
        for n in 1..LIMIT {
            bad.note(peer, n.to_string(), now);
        }
        assert_eq!(bad.known(peer, "new", now), Err(Error::SlowDown));
        assert_eq!(bad.known(peer, "old", now), Ok(true));
        assert_eq!(bad.known(other, "new", now), Ok(false));
        assert_eq!(bad.known(peer, "new", now + WINDOW), Ok(false));
        for (text, good) in [
            ("A".repeat(43), true),
            ("A".repeat(42), false),
            ("=".repeat(43), false),
            (String::new(), false),
        ] {
            assert_eq!(is_token(&text), good);
        }
    }

    #[tokio::test]
    async fn a_token_is_looked_up_only_if_it_could_be_one() {
        let admission = Admission::new(Passes::new("srv".to_owned(), 32));
        let asked = Mutex::new(0);
        let bots = |hash: String| -> Pin<Box<dyn Future<Output = Result<Option<Identity>, Error>> + Send>> {
            *asked.lock().unwrap() += 1;
            let good = hash == crate::webhook::hashed(&"g".repeat(43));
            Box::pin(async move {
                Ok(good.then(|| Identity {
                    id: 1 << 52,
                    username: "Helper".into(),
                    avatar: None,
                }))
            })
        };
        let check = async |peer: &str, token: &str| {
            let peer = peer.parse().unwrap();
            (admission.check_bot(peer, token, [0; 16], Some(&bots)).await)
                .map(|found| found.identity.id)
        };
        // Two addresses of one network.
        let (one, two) = ("2001:db8::1", "2001:db8::2");
        let good = "g".repeat(43);
        for _ in 0..3 {
            assert_eq!(check(one, &"x".repeat(43)).await, Err(Error::WrongBot));
        }
        assert_eq!(*asked.lock().unwrap(), 1);
        for n in 1..LIMIT {
            assert_eq!(check(one, &"x".repeat(n)).await, Err(Error::WrongBot));
        }
        assert_eq!(*asked.lock().unwrap(), 1);
        assert_eq!(check(two, &good).await, Err(Error::SlowDown));
        for _ in 0..LIMIT * 2 {
            assert_eq!(check("2001:db8:0:1::1", &good).await, Ok(1 << 52));
        }
    }
}
