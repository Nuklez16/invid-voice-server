//! Protocol 2 admission against a fixed read-only policy snapshot. A connected
//! peer is awaiting device registration and holds no channel or media rights.
//! A registered device may join one voice channel it is allowed to connect
//! to. Media opens only through a confirmed group (see rooms.rs).
use crate::{
    admission::{Admission, Error, Policy},
    lease::Lease,
    pass::{Keys, Passes, Refusal},
    rooms::{Out, Participant, Rooms},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use hyper::{
    Request, StatusCode as Code,
    body::{Bytes, Incoming},
};
use invid_relay::{Command, Grant, Relay};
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
    /// Invid's public keys, replaced whole when they are fetched again.
    pub keys: std::sync::RwLock<Arc<Keys>>,
    /// Where newer keys come from, when this service fetches them itself.
    pub source: Option<crate::fetch::Source>,
    pub password: std::sync::RwLock<Option<Zeroizing<String>>>,
    /// Whether a change made by another program is taken up (the service)
    /// or ends every session (a staged copy under test).
    pub adopt: bool,
    /// Replaced whole when someone is banned here; a login reads one copy.
    pub banned: std::sync::RwLock<Arc<HashSet<u64>>>,
    /// Where uploads and icons are kept, beside the database.
    pub files: Option<std::path::PathBuf>,
}

struct Entry {
    /// The connection's measured round trip, in milliseconds.
    ping: Option<u64>,
    /// A digest of the session token, which opens file transfers over HTTPS.
    token: [u8; 32],
    /// The hash of the token a bot signed in with.
    bot_token: Option<String>,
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
    /// The device's Ed25519 key, once registered.
    signing_key: String,
    /// The voice channel this device is in.
    channel: Option<String>,
    voice: HashMap<String, crate::device::Voice>,
    manage: bool,
    /// May ban, and so is told when the ban list changes.
    overseer: bool,
    /// The sidebar and identity records last sent, by event name, so only
    /// what changed is sent again.
    seen: HashMap<String, String>,
    opened: Instant,
    /// Channels and threads this member can see.
    visible: HashSet<String>,
    /// The connection figures this device last reported, and when.
    stats: Option<(Instant, Value)>,
    frame_ms: u32,
    /// Registration order. The earliest member of a channel leads its group.
    order: u64,
    lease: Lease,
    /// When this session gave wrong channel passwords in the last minute.
    wrong: Vec<Instant>,
    /// Whether a channel password it gave is being checked.
    verifying: bool,
    /// Held once more by each of its hub requests waiting on the database.
    flight: Arc<()>,
    /// What its app said it can do (`client.caps`), as given.
    caps: Vec<String>,
    /// The app version and operating system it said it runs (`client.info`).
    client: Option<Client>,
    /// Set while it records its voice channel.
    recording: Option<crate::recording::Active>,
    /// The channel it is a priority speaker in.
    priority: Option<String>,
    whispers: crate::whisper::Whispers,
    /// Whether it ever declared that it knows of webhooks.
    declared: bool,
    /// A webhook changed while it signed in, so what it was told may be old.
    outdated: bool,
}

impl Entry {
    /// Whether its app wraps text keys for the webhook device.
    fn knows_webhooks(&self) -> bool {
        (self.caps.iter()).any(|cap| cap == crate::webhook_device::CAPABILITY)
    }
}

/// What a device's app says it is (`client.info`), as `member.info` shows it.
#[derive(Clone, Debug, PartialEq)]
struct Client {
    version: String,
    os: String,
}

impl Client {
    /// Both are cleaned as names are, and neither may be empty.
    fn parse(record: &Value) -> Result<Self, crate::device::Refused> {
        Ok(Self {
            version: crate::structure::name_text(&record["version"], 32, "The app version")?,
            os: crate::structure::name_text(&record["os"], 64, "The operating system")?,
        })
    }
}

/// Why a session ends, as everyone else is told when it was the person's
/// last (`member.gone`).
#[derive(Clone)]
enum Gone {
    /// Nothing is said: the server is stopping, or the device reconnected.
    Quiet,
    /// The app hung up.
    Closed,
    /// The connection dropped or broke the protocol.
    Lost,
    /// They left the server's roster (`member.leave`).
    Left,
    /// Kicked or banned, by whom (when known) and why.
    Out {
        banned: bool,
        by: Option<String>,
        reason: String,
    },
}

impl Gone {
    fn banned(by: Option<String>, reason: String) -> Self {
        Self::Out {
            banned: true,
            by,
            reason,
        }
    }

    /// The `member.gone` record for someone, or None when nothing is said.
    fn record(&self, user: u64, name: &str) -> Option<Value> {
        let cause = match self {
            Self::Quiet => return None,
            Self::Closed => "closed",
            Self::Lost => "lost",
            Self::Left => "left",
            Self::Out { banned: true, .. } => "banned",
            Self::Out { .. } => "kicked",
        };
        let mut record = json!({"event":"member.gone","userId":user,"username":name,"cause":cause});
        if let Self::Out { by, reason, .. } = self {
            if let Some(by) = by {
                record["by"] = by.as_str().into();
            }
            if !reason.is_empty() {
                record["reason"] = reason.as_str().into();
            }
        }
        Some(record)
    }
}

impl Entry {
    fn bot(&self) -> bool {
        crate::bot::is(self.user)
    }

    /// What it may do in the voice channel it is in.
    fn rights(&self) -> Option<&crate::device::Voice> {
        self.voice.get(self.channel.as_ref()?)
    }

    /// Whether its microphone is open to that channel.
    fn speaks(&self) -> bool {
        self.rights().is_some_and(|rights| rights.speak)
            && self.member.as_ref().is_some_and(|m| !m.server_muted)
            && !self.status.muted
            && !self.status.deafened
    }

    /// Why it may not whisper now, if it may not. A time-out stops it as it
    /// stops messages and pokes.
    fn no_whispers(&self) -> Option<Value> {
        let refuse = |code: &str, message: &str| json!({"error":code,"message":message});
        let Some(rights) = self.rights() else {
            return Some(refuse("not_found", "You aren't in a voice channel."));
        };
        if !rights.whisper {
            return Some(refuse("forbidden", "You can't whisper from this channel."));
        }
        let now = now_ms() as i64;
        let until = (self.member.as_ref()).and_then(|m| m.timeout_until.filter(|end| *end > now));
        until.map(|until| {
            let mut refused = refuse("timed_out", "You are timed out and can't whisper for now.");
            refused["timeoutUntil"] = until.into();
            refused["retryAfter"] = (until - now).into();
            refused
        })
    }

    /// Count a wrong channel password, forgetting those past the window.
    fn wrong(&mut self, now: Instant) {
        (self.wrong).retain(|at| now.saturating_duration_since(*at) < WRONG_WINDOW);
        self.wrong.push(now);
    }
}

/// How long a dropped connection's place in a full channel is kept for it.
const SEAT: Duration = Duration::from_secs(120);
/// Pokes one person may send in a window, to anyone.
/// Channel and category changes one person may make at once; one more each second.
const CHANGES: f64 = 10.0;
const QUALITY: Duration = Duration::from_secs(5);
const SWEEP: Duration = Duration::from_secs(10 * 60);
/// How often polls and custom statuses that ran out are looked for.
const POLL_CHECK: Duration = Duration::from_secs(15);

/// How often housekeeping runs. A build for testing may shorten it.
pub(crate) fn sweep_every() -> Duration {
    let asked = cfg!(debug_assertions)
        .then(|| std::env::var("INVID_VOICE_SWEEP_MS").ok())
        .flatten();
    asked
        .and_then(|ms| ms.parse().ok())
        .map_or(SWEEP, Duration::from_millis)
}
/// Hub requests one session may have waiting on the database at once.
const IN_FLIGHT: usize = 16;

/// A place for one more of a session's hub requests while it waits on the
/// database, or None when all IN_FLIGHT are taken. Dropping it frees it.
fn hold(flight: &Arc<()>) -> Option<Arc<()>> {
    (Arc::strong_count(flight) <= IN_FLIGHT).then(|| flight.clone())
}

fn too_many(re: &Value) -> Value {
    json!({"re":re,"ok":false,"error":"busy","message":"Too many requests at once. Wait for some answers.","retryAfter":1})
}

const POKE_BURST: usize = 5;
const POKE_WINDOW: Duration = Duration::from_secs(30);
/// Changes to invites one person may ask for in a window: each is written
/// down in the audit log, and may have the website told of it.
const INVITE_BURST: usize = 10;
const INVITE_WINDOW: Duration = Duration::from_secs(60);
/// Changes to webhooks one person may ask for in a window: each is written
/// down in the audit log, and a deleted webhook's author is kept for good.
const WEBHOOK_BURST: usize = 20;
const WEBHOOK_WINDOW: Duration = Duration::from_secs(60);
/// The same for bots, for the same reasons.
const BOT_BURST: usize = 20;
const BOT_WINDOW: Duration = Duration::from_secs(60);
/// Invites one person may open in a window, refused ones included.
const OPEN_BURST: usize = 10;
const OPEN_WINDOW: Duration = Duration::from_secs(60);
/// Changes to the server's icon one person may ask for in a window: each is
/// told to everyone and written down in the audit log.
const ICON_BURST: usize = 10;
const ICON_WINDOW: Duration = Duration::from_secs(60);
/// Changes to the server's name and name colour one person may ask for in a
/// window, for the same reason.
const RENAME_BURST: usize = 10;
const RENAME_WINDOW: Duration = Duration::from_secs(60);
/// Recordings one person may start in a window: each start, and its stop, is
/// an entry in the audit log.
const RECORD_BURST: usize = 5;
const RECORD_WINDOW: Duration = Duration::from_secs(60);
/// How long until someone who did something at each of `recent` may do it
/// again, in ms, if they have to wait. Forgets what is past the window.
fn too_soon(
    recent: &mut Vec<Instant>,
    burst: usize,
    window: Duration,
    now: Instant,
) -> Option<u64> {
    recent.retain(|at| now.saturating_duration_since(*at) < window);
    (recent.len() >= burst).then(|| {
        (recent[0] + window)
            .saturating_duration_since(now)
            .as_millis() as u64
    })
}
/// Wrong channel passwords one session may give in a window.
const WRONG_BURST: usize = 5;
const WRONG_WINDOW: Duration = Duration::from_secs(60);
/// How long a device has to answer a request for a text epoch, and how
/// often holders are asked to share one.
const TEXT_ASK: Duration = Duration::from_secs(30);

/// Who is watching one person's screen share.
struct Watch {
    /// The channel the sharer was in when the first viewer came.
    channel: String,
    /// Watching sessions and whose they are.
    sessions: HashMap<String, u64>,
    /// The viewers last told to the channel: distinct users, sorted.
    told: Vec<u64>,
}

/// A channel password to check before someone joins: the record it must
/// match, and what they gave.
pub(super) struct Verify {
    record: String,
    password: Zeroizing<String>,
}

/// A text epoch a channel is owed.
#[derive(Default)]
struct Pending {
    epoch: u64,
    asked: Option<String>,
    tried: HashSet<String>,
    since: Option<Instant>,
}

/// Channels a new text epoch was asked for that the database has not yet
/// looked at. They stay here until it has, so that a full queue, a failed read
/// or a caller who went away loses none of them.
#[derive(Default)]
struct Wanted {
    asked: u64,
    /// Every channel with text keys, and which request that was.
    all: Option<u64>,
    named: HashMap<String, u64>,
}

impl Wanted {
    fn add(&mut self, requested: Option<Option<Vec<String>>>) {
        let Some(channels) = requested else { return };
        self.asked += 1;
        match channels {
            None => self.all = Some(self.asked),
            Some(named) => (self.named).extend(named.into_iter().map(|id| (id, self.asked))),
        }
    }

    fn is_empty(&self) -> bool {
        self.all.is_none() && self.named.is_empty()
    }

    /// Everything wanted now, as `keys::rekeys` takes it.
    fn requested(&self) -> Option<Option<Vec<String>>> {
        match (self.all, self.named.is_empty()) {
            (Some(_), _) => Some(None),
            (None, false) => Some(Some(self.named.keys().cloned().collect())),
            (None, true) => None,
        }
    }

    /// The database has looked at all that was asked up to `upto` and found
    /// `found` to be owed an epoch. Gives those that another look had not
    /// already dealt with.
    fn settle(&mut self, upto: u64, found: Vec<String>) -> Vec<String> {
        let all = self.all.take_if(|asked| *asked <= upto).is_some();
        let found = (found.into_iter())
            .filter(|id| all || self.named.get(id).is_some_and(|asked| *asked <= upto))
            .collect();
        self.named.retain(|_, asked| *asked > upto);
        found
    }
}
const STRIKE: Duration = Duration::from_secs(30);
const STRIKE_MAX: Duration = Duration::from_secs(600);
const REJECTS_PER_LEADER: usize = 3;
const FAILED: &str =
    "Voice encryption could not be confirmed. Check device security codes and rejoin.";

/// Voice state shared by every session. Lock it only while holding the
/// sessions lock, never the other way round.
#[derive(Default)]
struct Voice {
    rooms: Rooms,
    /// Places kept for members whose connection dropped, by user.
    seats: HashMap<u64, (String, Instant)>,
    /// Devices that stalled or spoiled a group, kept out of voice for a while.
    strikes: HashMap<String, (u32, Instant)>,
    /// When each leader reported a bad key package, by device.
    rejects: HashMap<String, Vec<Instant>>,
    /// When connection quality was last compared, and what was last sent.
    quality: (Option<Instant>, String),
    /// What each person has left to spend on channel and category changes.
    budgets: HashMap<u64, (f64, Instant)>,
    /// The groups that protect each channel's text.
    texts: crate::texts::Texts,
    /// When each person last poked someone, to keep pokes from flooding.
    pokes: HashMap<u64, Vec<Instant>>,
    /// When each person last asked to change an invite.
    invites: HashMap<u64, Vec<Instant>>,
    /// When each person last asked to change a webhook.
    webhooks: HashMap<u64, Vec<Instant>>,
    /// When each person last asked to change a bot.
    bots: HashMap<u64, Vec<Instant>>,
    /// When each person last asked to change the server's icon.
    icons: HashMap<u64, Vec<Instant>>,
    /// When each person last asked to change the server's name or name colour.
    renames: HashMap<u64, Vec<Instant>>,
    /// When each person last opened an invite.
    opened: HashMap<u64, Vec<Instant>>,
    /// When each person last started a recording. By person and not by
    /// connection, or connecting again would start the count over.
    recordings: HashMap<u64, Vec<Instant>>,
    /// Channels owed a new text epoch, and which device was asked for it.
    rekeys: HashMap<String, Pending>,
    wanted: Wanted,
    /// Who was asked for the webhook device's key of each channel.
    hooks: HashMap<String, crate::webhook_device::Asking>,
    /// Set when who is connected changed while an epoch is owed.
    redispatch: bool,
    /// When holders were last asked to share a channel's epochs with a device.
    needs: HashMap<String, Instant>,
    /// People kicked and not yet back: new text keys are withheld from them.
    kicked: HashSet<u64>,
    registered: u64,
    /// Who watches each person's screen share, by the sharer's user id.
    watches: HashMap<u64, Watch>,
    /// The channel each session was last told viewers for.
    watch_seen: HashMap<String, String>,
    /// Each voice channel's watch together session.
    together: crate::together::Together,
    /// The channel each session was last told the watch together state of.
    together_seen: HashMap<String, String>,
}

impl Voice {
    fn strike(&mut self, device: &str, now: Instant) {
        let count = self.strikes.get(device).map_or(0, |(count, _)| *count) + 1;
        let wait = STRIKE
            .saturating_mul(1u32 << (count - 1).min(8))
            .min(STRIKE_MAX);
        self.strikes.insert(device.to_owned(), (count, now + wait));
    }
    /// Seconds this device must wait before joining voice again, or 0.
    fn cooldown(&self, device: &str, now: Instant) -> u64 {
        self.strikes.get(device).map_or(0, |(_, until)| {
            until.saturating_duration_since(now).as_secs_f64().ceil() as u64
        })
    }
}

pub(super) struct Sessions {
    relay: Arc<Relay>,
    admission: Admission,
    security: Security,
    /// What apps are told of the server; its name can change while it runs.
    server: std::sync::RwLock<Value>,
    /// Held while the icon changes, so `server` ends with the latest one.
    icon: tokio::sync::Mutex<()>,
    /// Held while the name, name colour and address are changed or read
    /// again, so `server` ends with the latest ones. Taken after `icon`.
    naming: tokio::sync::Mutex<()>,
    /// The names of the server's own emoji, for custom statuses. Lock it
    /// only while holding the sessions lock, or on its own.
    emojis: std::sync::RwLock<HashSet<String>>,
    /// The port apps connect on.
    port: u16,
    max_users: std::sync::atomic::AtomicUsize,
    changed: tokio::sync::Notify,
    /// Every bot's commands, as last read, and that they or who of the bots is
    /// connected changed.
    commands: std::sync::RwLock<Vec<Value>>,
    commanded: tokio::sync::Notify,
    invalid: AtomicBool,
    /// Off while the operator has stopped voice from the panel.
    enabled: AtomicBool,
    /// The port posts to webhooks are taken on, and how that is going.
    pub(super) integrations: crate::integrations::Door,
    /// The pictures webhook posts name, and whether they are fetched.
    pub(super) pictures: Arc<crate::pictures::Gallery>,
    /// Set while what another program wrote may not have been read yet.
    owed: AtomicBool,
    /// Set when the webhook device's missing keys are to be looked at soon.
    webhooks_owed: AtomicBool,
    entries: Mutex<HashMap<String, Entry>>,
    voice: Mutex<Voice>,
    /// Bytes of uploads still arriving, which count against the storage limit.
    pub(super) incoming: std::sync::atomic::AtomicI64,
    swept: Mutex<Instant>,
    /// Keyframe requests and reports on screen shares (`share.feedback`).
    feedback: Mutex<crate::feedback::Feedback>,
    /// The next whisper's id. It starts at the clock, so a commit signed for
    /// a whisper before a restart never fits one after it.
    whisper: std::sync::atomic::AtomicU64,
}

/// The most entries in `client.caps`, and the longest entry.
const MAX_CAPS: usize = 16;
const MAX_CAP_LENGTH: usize = 32;

/// How often `watch.sync` goes out while something plays. Debug builds
/// take `INVID_TEST_WATCH_SYNC_MS` for tests.
fn watch_sync_every() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("INVID_TEST_WATCH_SYNC_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|ms| *ms > 0)
    {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(10)
}

/// The server clock, in ms since the Unix epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn digest(token: &[u8]) -> [u8; 32] {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, token);
    hash.as_ref().try_into().expect("SHA-256")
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

/// The names in a list of the server's own emoji.
fn emoji_names(emojis: &[Value]) -> HashSet<String> {
    (emojis.iter())
        .filter_map(|emoji| emoji["name"].as_str().map(str::to_owned))
        .collect()
}

/// Puts the address for invite links in what apps are told of the server, or
/// takes it out when none is set. Without a port of its own it is reached on
/// `port`, the one apps connect on.
fn set_address(server: &mut Value, address: &Value, port: u16) {
    let server = server.as_object_mut().expect("server");
    match address["host"].as_str() {
        Some(host) => {
            let port = address["port"].as_u64().unwrap_or(port.into());
            server.insert("address".into(), json!({"host":host,"port":port}));
        }
        None => {
            server.remove("address");
        }
    }
}

impl Sessions {
    pub(super) fn new(
        security: Security,
        info: &super::discovery::Info,
        relay: Arc<Relay>,
    ) -> Self {
        let port = relay.local_addr().map_or(0, |at| at.port());
        let mut server = json!({"id":info.server_id,"name":info.name,"version":info.version,"nameColour":info.name_colour,"icon":info.icon});
        if let Some(at) = &info.address {
            set_address(&mut server, &json!({"host":at.host,"port":at.port}), port);
        }
        Self {
            admission: Admission::new(Passes::new(info.server_id.clone(), 65536)),
            server: std::sync::RwLock::new(server),
            icon: Default::default(),
            naming: Default::default(),
            emojis: std::sync::RwLock::new(emoji_names(&info.emojis)),
            port,
            max_users: (info.max_users as usize).into(),
            entries: Mutex::default(),
            voice: Mutex::default(),
            incoming: Default::default(),
            swept: Mutex::new(Instant::now()),
            feedback: Mutex::default(),
            whisper: now_ms().into(),
            changed: Default::default(),
            commands: Default::default(),
            commanded: Default::default(),
            invalid: AtomicBool::new(false),
            enabled: AtomicBool::new(true),
            integrations: Default::default(),
            pictures: Default::default(),
            owed: AtomicBool::new(false),
            webhooks_owed: AtomicBool::new(false),
            security,
            relay,
        }
    }

    /// Another program changed the database (a setting, a privilege key, a
    /// ban): what each session may do is read again, and what changed is sent.
    /// When it can't be read, or whoever asked for it hangs up halfway, it is
    /// owed, and `monitor` reads it.
    async fn resync(&self) {
        let _one = self.naming.lock().await;
        // Before the change is adopted, after which nothing else shows it.
        self.owed.store(true, Ordering::Release);
        self.security.database.adopt().await;
        let Ok(now) = self.internal(None, json!({"op":"resync"})).await else {
            return;
        };
        let bans: HashSet<u64> = (now["bans"].as_array().into_iter().flatten())
            .filter_map(Value::as_u64)
            .collect();
        {
            let mut entries = self.entries.lock().expect("sessions");
            let gone: Vec<String> = (entries.iter())
                .filter(|(_, e)| bans.contains(&e.user))
                .map(|(id, _)| id.clone())
                .collect();
            for id in gone {
                self.drop_entry(&mut entries, &id, false, Gone::banned(None, String::new()));
            }
        }
        *self.security.banned.write().expect("bans") = Arc::new(bans);
        let password = now["password"].as_str().filter(|hash| !hash.is_empty());
        *self.security.password.write().expect("password") =
            password.map(|hash| Zeroizing::new(hash.to_owned()));
        if let Some(most) = now["maxUsers"]
            .as_str()
            .and_then(|text| text.parse::<usize>().ok())
        {
            self.max_users.store(most, Ordering::Relaxed);
        }
        let port = now["integrationsPort"].as_u64().unwrap_or(0);
        self.integrations.move_to(port as u16);
        self.pictures.follow(&now["pictures"]);
        if let Some(emojis) = now["emojis"].as_array() {
            let names = emoji_names(emojis);
            let mut held = self.emojis.write().expect("emojis");
            if *held != names {
                *held = names;
                self.changed.notify_one();
            }
        }
        self.describe_as(|server| {
            if let Some(name) = now["name"].as_str() {
                server["name"] = name.into();
            }
            server["nameColour"] = now["nameColour"].clone();
            set_address(server, &now["address"], self.port);
        });
        self.owed.store(false, Ordering::Release);
    }

    /// Changes what apps are told of the server, tells everyone connected if
    /// that made a difference, and answers it whole.
    fn describe_as(&self, change: impl FnOnce(&mut Value)) -> Value {
        let (server, changed) = {
            let mut server = self.server.write().expect("server");
            let before = server.clone();
            change(&mut server);
            (server.clone(), *server != before)
        };
        if changed {
            self.tell_server();
        }
        server
    }

    /// Tells everyone connected what the server is now called and looks like.
    /// Read while holding the sessions lock, so of two changes at once the
    /// record sent last has both.
    fn tell_server(&self) {
        let entries = self.entries.lock().expect("sessions");
        let server = self.server.read().expect("server").clone();
        for (id, _) in entries.iter().filter(|(_, e)| e.member.is_some()) {
            self.tell(id, json!({"event":"server","server":server}));
        }
    }

    /// Makes `image` the server's icon, or takes the icon away with None, for
    /// `session`, or with none for the panel. Answers `icon` as apps are told
    /// of it. Runs to its end even if whoever asked hangs up, or apps would
    /// not hear of a change already made.
    pub(super) async fn set_icon(
        self: &Arc<Self>,
        session: Option<String>,
        image: Option<Vec<u8>>,
    ) -> Result<Value, crate::transfer::Refusal> {
        let owner = self.clone();
        let done = tokio::spawn(async move { owner.change_icon(session, image).await });
        done.await.unwrap_or_else(|_| {
            let message = "The server could not save that.".to_owned();
            Err(("unavailable", message, Default::default()))
        })
    }

    async fn change_icon(
        &self,
        session: Option<String>,
        image: Option<Vec<u8>>,
    ) -> Result<Value, crate::transfer::Refusal> {
        let _one = self.icon.lock().await;
        if let Some(id) = &session {
            // Whether they may comes before what is wrong with the picture.
            let check = json!({"op":"server.icon","check":true});
            self.internal(Some(id), check).await?;
            self.icon_wait(id)?;
        }
        let mut record = json!({"op":"server.icon"});
        let mut kept = None;
        if let Some(data) = image {
            let Some(dir) = self.storage() else {
                let message = "File transfer is switched off on this server.".to_owned();
                return Err(("files_off", message, Default::default()));
            };
            let _ = std::fs::create_dir_all(dir);
            let (file, kind, size) = crate::files::keep_image(dir, &data, "A server icon")
                .map_err(|(code, message)| (code, message, Default::default()))?;
            kept = Some(dir.join(&file));
            record = json!({"op":"server.icon","file":file,"type":kind,"size":size});
        }
        let done = match &session {
            Some(id) => self.internal(Some(id), record).await,
            None => self.panel(record).await,
        };
        let mut reply = done.inspect_err(|_| {
            if let Some(path) = &kept {
                let _ = std::fs::remove_file(path);
            }
        })?;
        let icon = reply.remove("icon").unwrap_or_default();
        self.describe_as(|server| server["icon"] = icon.clone());
        Ok(icon)
    }

    /// `server.update`: changes the server's name, name colour or both for
    /// `session`, and answers its request `re`.
    async fn rename(&self, session: &str, re: Value, record: Value) -> Value {
        let _one = self.naming.lock().await;
        match self.internal(Some(session), record).await {
            Ok(now) => {
                let server = self.describe_as(|server| {
                    for field in ["name", "nameColour"] {
                        server[field] = now[field].clone();
                    }
                });
                json!({"re":re,"ok":true,"server":server})
            }
            Err((code, message, mut reply)) => {
                reply.insert("re".into(), re);
                reply.insert("ok".into(), false.into());
                reply.insert("error".into(), code.into());
                reply.insert("message".into(), message.into());
                Value::Object(reply)
            }
        }
    }

    /// Refuses someone changing the icon over and over.
    fn icon_wait(&self, session: &str) -> Result<(), crate::transfer::Refusal> {
        let entries = self.entries.lock().expect("sessions");
        let Some(entry) = entries.get(session) else {
            return Ok(());
        };
        let now = Instant::now();
        let mut voice = self.voice.lock().expect("voice");
        let recent = voice.icons.entry(entry.user).or_default();
        if let Some(wait) = too_soon(recent, ICON_BURST, ICON_WINDOW, now) {
            let extra = serde_json::Map::from_iter([("retryAfter".to_owned(), wait.into())]);
            let message = "You're changing the server's icon too quickly.".to_owned();
            return Err(("slow_down", message, extra));
        }
        recent.push(now);
        Ok(())
    }

    /// The address apps put in invite links, `{ host, port }`, or null.
    pub(super) fn address(&self) -> Value {
        self.server.read().expect("server")["address"].clone()
    }

    /// The parts of the public description that can change while running.
    pub(super) fn describe(&self, info: &mut crate::discovery::Info) {
        info.online = self.online();
        info.max_users = self.max_users.load(Ordering::Relaxed) as u32;
        info.password_required = self.security.password.read().expect("password").is_some();
        if let Some(name) = self.server.read().expect("server")["name"].as_str() {
            info.name = name.to_owned();
        }
    }

    /// Whether applications may sign in. Turning it off ends every session.
    pub(super) fn enable(&self, on: bool) {
        match on {
            true => self.enabled.store(true, Ordering::Release),
            false => self.disable("voice_off"),
        }
    }

    /// Turns sign-in off and ends every session, telling apps `kind`:
    /// `voice_off`, or `restart` when voice is restarted from the panel.
    pub(super) fn disable(&self, kind: &str) {
        self.enabled.store(false, Ordering::Release);
        self.close_all("Voice was stopped from the panel.", kind);
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Reads again what another connection wrote, now instead of at the next check.
    pub(super) async fn reread(&self) {
        self.resync().await;
    }

    /// Tells every connected device the server is going, and ends its session.
    /// `kind` is `shutdown`, `restart`, `voice_off` or `update`.
    pub(super) fn close_all(&self, reason: &str, kind: &str) {
        let mut entries = self.entries.lock().expect("sessions");
        let ids: Vec<String> = entries.keys().cloned().collect();
        for id in ids {
            if entries.get(&id).is_some_and(|e| e.member.is_some()) {
                self.tell(&id, json!({"event":"closing","reason":reason,"kind":kind}));
            }
            self.drop_entry(&mut entries, &id, false, Gone::Quiet);
        }
        self.voice.lock().expect("voice").seats.clear();
    }

    // External edits invalidate the whole staged policy snapshot. Never
    // keep existing grants alive until a subsequent login happens to check.
    fn invalidate(&self) {
        let mut entries = self.entries.lock().expect("sessions");
        self.invalid.store(true, Ordering::Release);
        entries.clear(); // Dropping every lease revokes tickets and peers.
        self.voice.lock().expect("voice").seats.clear();
        self.refresh(&mut entries);
    }

    fn tell(&self, session: &str, record: Value) -> bool {
        self.relay
            .apply(Command::Deliver {
                session: Some(session.to_owned()),
                sessions: vec![],
                record,
                text: false,
            })
            .is_ok()
    }

    /// Bring every voice room in line with who is in each channel now and
    /// what they may publish. Call after anything that changes either, with
    /// the sessions lock held. Unchanged rosters only have grants refreshed.
    fn refresh(&self, entries: &mut HashMap<String, Entry>) {
        let mut voice = self.voice.lock().expect("voice");
        let now = Instant::now();
        let mut out = Vec::new();
        voice.rooms.sync(Self::participants(entries), now, &mut out);
        if self.apply(entries, &mut voice, out, now) {
            // Someone was put out of voice: the rosters without them.
            let mut out = Vec::new();
            voice.rooms.sync(Self::participants(entries), now, &mut out);
            self.apply(entries, &mut voice, out, now);
        }
        // Text groups follow who is connected and may read each channel.
        let mut out = Vec::new();
        (voice.texts).sync(|channel| Self::readers(entries, channel), now, &mut out);
        self.text_tells(out);
        self.viewers(entries, &mut voice);
        self.together(entries, &mut voice, Vec::new());
        drop(voice);
        self.settle(entries);
    }

    /// Everyone in voice, as the recording rules see them.
    fn inside(entries: &HashMap<String, Entry>) -> Vec<crate::recording::Inside<'_>> {
        (entries.values())
            .filter_map(|e| {
                Some(crate::recording::Inside {
                    user: e.member.as_ref().and(Some(e.user))?,
                    channel: e.channel.as_deref()?,
                    notice: e.caps.iter().any(|cap| cap == crate::recording::NOTICE),
                })
            })
            .collect()
    }

    /// End what a device does in voice once it may no longer: recording and
    /// speaking with priority; and bring its whispers in line. Call with the sessions lock held, after
    /// anything that changes who is where, what they may do or what their
    /// apps can do.
    fn settle(&self, entries: &mut HashMap<String, Entry>) {
        let mut stopped = Vec::new();
        if entries.values().any(|e| e.recording.is_some()) {
            let inside = Self::inside(entries);
            for (id, e) in entries.iter() {
                let allowed = e.rights().is_some_and(|rights| rights.record);
                let reason = e.recording.as_ref().and_then(|active| {
                    crate::recording::ended(active, e.channel.as_deref(), allowed, &inside, e.user)
                });
                stopped.extend(reason.map(|reason| (id.clone(), reason)));
            }
        }
        for (id, reason) in stopped {
            let entry = entries.get_mut(&id).expect("listed session");
            self.stop_recording(entry, reason);
            self.tell(&id, json!({"event":"recording.stopped","reason":reason}));
        }
        for entry in entries.values_mut().filter(|e| e.priority.is_some()) {
            let keeps = entry.priority == entry.channel
                && entry.speaks()
                && entry.rights().is_some_and(|rights| rights.priority);
            if !keeps {
                entry.priority = None;
                self.changed.notify_one();
            }
        }
        // Taken out while they are compared with everyone's entries.
        let open: Vec<(String, crate::whisper::Whispers)> = (entries.iter_mut())
            .filter(|(_, e)| !e.whispers.is_empty())
            .map(|(id, e)| (id.clone(), std::mem::take(&mut e.whispers)))
            .collect();
        for (id, mut whispers) in open {
            let mut out = Vec::new();
            let entry = &entries[&id];
            match entry.no_whispers() {
                Some(_) => whispers.clear(entry.user, &mut out),
                None => whispers.settle(entry.user, &id, &Self::people(entries), &mut out),
            }
            self.carry_out(&id, out);
            entries.get_mut(&id).expect("listed session").whispers = whispers;
        }
    }

    /// Everyone connected, by user id, as whispers see them.
    fn people(entries: &HashMap<String, Entry>) -> Vec<crate::whisper::Person<'_>> {
        let mut people = std::collections::BTreeMap::new();
        for (id, e) in entries {
            let Some(member) = &e.member else {
                continue;
            };
            let person = (people.entry(e.user)).or_insert_with(|| crate::whisper::Person {
                user: e.user,
                roles: &member.roles,
                voice: None,
            });
            if let (Some(channel), Some(rights)) = (&e.channel, e.rights()) {
                person.voice = Some(crate::whisper::Spot {
                    session: id,
                    device: &e.device,
                    channel,
                    afk: rights.afk.is_some(),
                    capable: e.caps.iter().any(|cap| cap == crate::whisper::CAPABILITY),
                });
            }
        }
        people.into_values().collect()
    }

    /// What `session`'s whispers came to: records to send, and who the
    /// relay may send its whispered audio to.
    fn carry_out(&self, session: &str, out: Vec<crate::whisper::Act>) {
        for act in out {
            match act {
                crate::whisper::Act::Tell(to, record) => {
                    self.tell(&to, record);
                }
                crate::whisper::Act::Relay(media_epoch, to) => {
                    let _ = self.relay.apply(Command::Whisper {
                        session: session.to_owned(),
                        media_epoch,
                        to,
                    });
                }
            }
        }
    }

    /// `whisper.targets`, `whisper.open` and `whisper.close`.
    fn whisper_op(&self, entries: &mut HashMap<String, Entry>, id: &str, record: &Value) -> Value {
        let re = &record["id"];
        let op = record["op"].as_str().unwrap_or("");
        let entry = entries.get_mut(id).expect("current session");
        if op != "whisper.close"
            && let Some(mut refused) = entry.no_whispers()
        {
            refused["re"] = re.clone();
            refused["ok"] = false.into();
            return refused;
        }
        let mut whispers = std::mem::take(&mut entry.whispers);
        let entry = &entries[id];
        let mut out = Vec::new();
        let result = match op {
            "whisper.targets" => whispers.targets(
                self.whisper.fetch_add(1, Ordering::Relaxed),
                record,
                entry.user,
                &Self::people(entries),
                |channel| entry.voice.contains_key(channel),
            ),
            "whisper.open" => {
                let me = crate::whisper::Caller {
                    user: entry.user,
                    device: &entry.device,
                    sender: entry.lease.sender(),
                    key: &entry.signing_key,
                };
                whispers.open(
                    record,
                    &me,
                    &Self::people(entries),
                    Instant::now(),
                    &mut out,
                )
            }
            _ => whispers.close(record, entry.user, &mut out),
        };
        self.carry_out(id, out);
        entries.get_mut(id).expect("current session").whispers = whispers;
        result.unwrap_or_else(|refusal| refusal.reply(re))
    }

    /// Why this device may not record its channel now, if it may not.
    fn may_record(&self, entries: &HashMap<String, Entry>, id: &str, re: &Value) -> Option<Value> {
        let entry = entries.get(id)?;
        let refusal = crate::recording::refusal(
            re,
            entry.channel.as_deref(),
            entry.rights().is_some_and(|rights| rights.record),
            &Self::inside(entries),
            entry.user,
        );
        // Going on with one it already makes starts nothing.
        if refusal.is_some() || entry.recording.is_some() {
            return refusal;
        }
        let mut voice = self.voice.lock().expect("voice");
        let recent = voice.recordings.entry(entry.user).or_default();
        too_soon(recent, RECORD_BURST, RECORD_WINDOW, Instant::now()).map(|wait| {
            json!({"re":re,"ok":false,"error":"slow_down","message":"You're starting recordings too quickly. Try again in a minute.","retryAfter":wait})
        })
    }

    /// Sets the recording flag, with its audit entry; asked again while it
    /// records, nothing changes.
    fn start_recording(&self, entry: &mut Entry) {
        if entry.recording.is_some() {
            return;
        }
        let (Some(channel), Some(rights)) = (&entry.channel, entry.rights()) else {
            return;
        };
        let active = crate::recording::Active {
            channel: channel.clone(),
            name: rights.name.clone(),
        };
        let mut voice = self.voice.lock().expect("voice");
        (voice.recordings.entry(entry.user).or_default()).push(Instant::now());
        drop(voice);
        (self.security.database).audit(&entry.name, "recording.start", active.name.clone());
        entry.recording = Some(active);
    }

    /// Clears the recording flag, with its audit entry. An empty `reason` is
    /// the recorder's own doing.
    fn stop_recording(&self, entry: &mut Entry, reason: &str) {
        let Some(active) = entry.recording.take() else {
            return;
        };
        let detail = match reason {
            "" => active.name,
            "left" => format!("{}: left the channel", active.name),
            "permission" => format!("{}: no longer allowed", active.name),
            "notice" => format!("{}: someone's app can't show it", active.name),
            other => format!("{}: {other}", active.name),
        };
        (self.security.database).audit(&entry.name, "recording.stop", detail);
        self.changed.notify_one();
    }

    /// `voice.priority`: this device speaks over the others in its channel.
    fn priority(entry: &mut Entry, record: &Value) -> Value {
        let re = &record["id"];
        let refuse =
            |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
        let Some(on) = record["on"].as_bool() else {
            return refuse("invalid", "Say whether priority is on.");
        };
        if on {
            let Some(rights) = entry.rights() else {
                return refuse("not_found", "You aren't in a voice channel.");
            };
            if !rights.priority || !rights.speak {
                return refuse(
                    "forbidden",
                    "You can't be a priority speaker in this channel.",
                );
            }
            if !entry.speaks() {
                return refuse("forbidden", "You can't be a priority speaker while muted.");
            }
        }
        entry.priority = entry.channel.clone().filter(|_| on);
        json!({"re":re,"ok":true})
    }

    /// Whether every device `user` has in voice channel `channel` declared
    /// `cap` (`client.caps`).
    fn able(entries: &HashMap<String, Entry>, channel: &str, user: u64, cap: &str) -> bool {
        (entries.values())
            .filter(|e| {
                e.user == user && e.member.is_some() && e.channel.as_deref() == Some(channel)
            })
            .all(|e| e.caps.iter().any(|c| c == cap))
    }

    /// Bring each channel's watch together session in line with who is in
    /// it (leaving, changing channel or disconnecting is `watch.leave`) and
    /// whose apps play what is in it, and send `watch.state` to everyone in
    /// each channel that changed, along with `changed`. A session that
    /// arrived in a channel since it was last told is sent that channel's
    /// state, whatever it is. Call with the sessions lock held.
    fn together(
        &self,
        entries: &HashMap<String, Entry>,
        voice: &mut Voice,
        mut changed: Vec<String>,
    ) {
        let inside = |channel: &str, user: u64| {
            (entries.values()).any(|e| {
                e.user == user && e.member.is_some() && e.channel.as_deref() == Some(channel)
            })
        };
        changed.extend(voice.together.retain(inside));
        changed.extend(
            (voice.together)
                .retain_able(|channel, user, cap| Self::able(entries, channel, user, cap)),
        );
        changed.sort_unstable();
        changed.dedup();
        let now = now_ms();
        for channel in changed {
            let sessions: Vec<String> = (entries.iter())
                .filter(|(_, e)| e.member.is_some() && e.channel.as_deref() == Some(&channel))
                .map(|(id, _)| id.clone())
                .collect();
            for id in &sessions {
                voice.together_seen.insert(id.clone(), channel.clone());
            }
            if !sessions.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record: voice.together.state(&channel, now),
                    text: false,
                });
            }
        }
        voice.together_seen.retain(|id, _| entries.contains_key(id));
        for (id, entry) in entries.iter().filter(|(_, e)| e.member.is_some()) {
            let Some(channel) = &entry.channel else {
                voice.together_seen.remove(id);
                continue;
            };
            if voice.together_seen.get(id) != Some(channel) {
                voice.together_seen.insert(id.clone(), channel.clone());
                self.tell(id, voice.together.state(channel, now));
            }
        }
    }

    /// Bring who watches each screen share in line with who is where, and
    /// tell each channel what changed. A newcomer to a channel is told every
    /// share there that has viewers. Call with the sessions lock held.
    fn viewers(&self, entries: &HashMap<String, Entry>, voice: &mut Voice) {
        let inside = |user: u64, channel: &str| {
            (entries.values()).any(|e| {
                e.user == user && e.member.is_some() && e.channel.as_deref() == Some(channel)
            })
        };
        let in_channel = |channel: &str| -> Vec<String> {
            (entries.iter())
                .filter(|(_, e)| e.member.is_some() && e.channel.as_deref() == Some(channel))
                .map(|(id, _)| id.clone())
                .collect()
        };
        let mut told = HashSet::new();
        for (&sharer, watch) in &mut voice.watches {
            let present = inside(sharer, &watch.channel);
            if present {
                (watch.sessions).retain(|session, _| {
                    entries.get(session).is_some_and(|e| {
                        e.member.is_some() && e.channel.as_deref() == Some(watch.channel.as_str())
                    })
                });
            } else {
                // The sharer left, moved or dropped: nobody watches them now.
                watch.sessions.clear();
            }
            let mut users: Vec<u64> = watch.sessions.values().copied().collect();
            users.sort_unstable();
            users.dedup();
            if users == watch.told {
                continue;
            }
            let mut sessions = in_channel(&watch.channel);
            if !present {
                // The sharer's own devices hear that the list was cleared.
                sessions.extend(
                    (entries.iter())
                        .filter(|(id, e)| {
                            e.user == sharer && e.member.is_some() && !sessions.contains(*id)
                        })
                        .map(|(id, _)| id.clone())
                        .collect::<Vec<_>>(),
                );
            }
            for session in &sessions {
                told.insert((session.clone(), sharer));
            }
            if !sessions.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record: json!({"event":"share.viewers","userId":sharer,"viewers":users}),
                    text: false,
                });
            }
            watch.told = users;
        }
        (voice.watches).retain(|_, w| !w.sessions.is_empty() || !w.told.is_empty());
        // Whoever arrived in a channel since last time learns its viewers.
        voice.watch_seen.retain(|id, _| entries.contains_key(id));
        for (id, entry) in entries.iter().filter(|(_, e)| e.member.is_some()) {
            let Some(channel) = &entry.channel else {
                voice.watch_seen.remove(id);
                continue;
            };
            if voice.watch_seen.get(id) == Some(channel) {
                continue;
            }
            voice.watch_seen.insert(id.clone(), channel.clone());
            for (&sharer, watch) in &voice.watches {
                if watch.channel == *channel
                    && !watch.told.is_empty()
                    && !told.contains(&(id.clone(), sharer))
                {
                    self.tell(
                        id,
                        json!({"event":"share.viewers","userId":sharer,"viewers":watch.told}),
                    );
                }
            }
        }
    }

    fn tell_text(&self, session: &str, record: Value) -> bool {
        self.relay
            .apply(Command::Deliver {
                session: Some(session.to_owned()),
                sessions: vec![],
                record,
                text: true,
            })
            .is_ok()
    }

    /// What text groups have to say to their readers.
    fn text_tells(&self, out: Vec<Out>) {
        for item in out {
            if let Out::Tell(session, record) = item {
                self.tell_text(&session, record);
            }
        }
    }

    /// The connected devices that may read a channel's text, in the order
    /// they registered: the first leads the channel's group.
    fn readers(entries: &HashMap<String, Entry>, channel: &str) -> Vec<Participant> {
        let mut list: Vec<(u64, Participant)> = (entries.iter())
            .filter(|(_, e)| e.member.is_some() && e.visible.contains(channel))
            .map(|(id, e)| {
                let reader = Participant {
                    session: id.clone(),
                    device: e.device.clone(),
                    sender: e.lease.sender(),
                    user: e.user,
                    channel: channel.to_owned(),
                    microphone: false,
                    screenshare: false,
                    bitrate: 0,
                    frame_ms: e.frame_ms,
                    audio_mode: "voice".into(),
                    signing_key: e.signing_key.clone(),
                };
                (e.order, reader)
            })
            .collect();
        list.sort_by_key(|(order, _)| *order);
        list.into_iter().map(|(_, reader)| reader).collect()
    }

    /// A step in agreeing a channel's text group.
    fn text_op(&self, entries: &mut HashMap<String, Entry>, id: &str, record: &Value) -> Value {
        let re = &record["id"];
        let now = Instant::now();
        let channel = record["channelId"].as_str().unwrap_or("").to_owned();
        let mut out = Vec::new();
        let mut voice = self.voice.lock().expect("voice");
        let reply = if record["op"] == "text.prepare" {
            let readers = Self::readers(entries, &channel);
            match voice.texts.prepare(&channel, id, readers, now, &mut out) {
                Ok((generation, ready)) => {
                    json!({"re":re,"ok":true,"generation":generation,"ready":ready})
                }
                Err(crate::texts::Busy(code, message, wait)) => {
                    let mut refusal = json!({"re":re,"ok":false,"error":code,"message":message});
                    if let Some(wait) = wait {
                        refusal["retryAfter"] = wait.into();
                    }
                    refusal
                }
            }
        } else {
            match voice.texts.handle(id, record, now, &mut out) {
                Ok(()) => json!({"re":re,"ok":true}),
                Err(crate::rooms::Refusal(code, message)) => {
                    json!({"re":re,"ok":false,"error":code,"message":message})
                }
            }
        };
        let mut left = false;
        for item in out {
            match item {
                Out::Tell(session, record) => {
                    self.tell_text(&session, record);
                }
                Out::Reject { offender, leader } => {
                    let key = entries.get(&leader).map(|e| e.device.clone());
                    let recent = key.map_or(0, |device| {
                        let list = voice.rejects.entry(device).or_default();
                        list.retain(|at| now.saturating_duration_since(*at) < STRIKE_MAX);
                        list.push(now);
                        list.len()
                    });
                    if recent > REJECTS_PER_LEADER {
                        // A leader rejecting everyone is the likelier fault.
                        left |= self.eject(entries, &mut voice, &leader, true, now);
                    } else {
                        // The device whose key package failed sits out; the rest start again.
                        voice.texts.strike(&channel, &offender, now);
                        let mut out = Vec::new();
                        (voice.texts).sync(
                            |channel| Self::readers(entries, channel),
                            now,
                            &mut out,
                        );
                        self.text_tells(out);
                    }
                }
                Out::Publish(_) => {}
            }
        }
        drop(voice);
        if left {
            self.refresh(entries);
        }
        reply
    }

    fn participants(entries: &HashMap<String, Entry>) -> Vec<Participant> {
        let mut list: Vec<(u64, Participant)> = entries
            .iter()
            .filter_map(|(id, e)| {
                let member = e.member.as_ref()?;
                let channel = e.channel.as_ref()?;
                let rights = e.voice.get(channel).filter(|rights| rights.connect)?;
                Some((
                    e.order,
                    Participant {
                        session: id.clone(),
                        device: e.device.clone(),
                        sender: e.lease.sender(),
                        user: e.user,
                        channel: channel.clone(),
                        microphone: e.speaks(),
                        screenshare: rights.share && !member.server_muted,
                        bitrate: rights.bitrate,
                        frame_ms: e.frame_ms,
                        audio_mode: rights.audio_mode.clone(),
                        signing_key: e.signing_key.clone(),
                    },
                ))
            })
            .collect();
        list.sort_by_key(|(order, _)| *order);
        list.into_iter().map(|(_, member)| member).collect()
    }

    /// Carry out what the rooms decided. Returns whether anyone left voice.
    fn apply(
        &self,
        entries: &mut HashMap<String, Entry>,
        voice: &mut Voice,
        out: Vec<Out>,
        now: Instant,
    ) -> bool {
        let mut left = false;
        for item in out {
            match item {
                Out::Publish(media) => {
                    let open = !media.room.is_empty();
                    let grant =
                        Grant::initial(media.session, media.device, media.user, media.sender)
                            .media(
                                open.then_some(media.room),
                                media.microphone,
                                media.screenshare,
                                media.bitrate,
                                media.frame_ms,
                            );
                    // The relay revokes a session whose identity disagrees.
                    let _ = self.relay.apply(Command::Update { grant });
                }
                Out::Tell(session, record) => {
                    self.tell(&session, record);
                }
                Out::Reject { offender, leader } => {
                    let key = entries.get(&leader).map(|e| e.device.clone());
                    let recent = key.map_or(0, |device| {
                        let list = voice.rejects.entry(device).or_default();
                        list.retain(|at| now.saturating_duration_since(*at) < STRIKE_MAX);
                        list.push(now);
                        list.len()
                    });
                    // A leader rejecting everyone is the likelier fault.
                    let blamed = if recent > REJECTS_PER_LEADER {
                        leader
                    } else {
                        offender
                    };
                    left |= self.eject(entries, voice, &blamed, true, now);
                }
            }
        }
        left
    }

    /// Put one session out of voice after a failed negotiation. Chat and
    /// the member's other sessions are untouched.
    fn eject(
        &self,
        entries: &mut HashMap<String, Entry>,
        voice: &mut Voice,
        session: &str,
        strike: bool,
        now: Instant,
    ) -> bool {
        let Some(entry) = entries.get_mut(session) else {
            return false;
        };
        if entry.channel.take().is_none() {
            return false;
        }
        voice.seats.remove(&entry.user);
        if strike {
            voice.strike(&entry.device, now);
        }
        self.tell(
            session,
            json!({"event":"moved","channelId":null,"reason":FAILED}),
        );
        self.changed.notify_one();
        true
    }

    /// Remove a session. A device that was in voice keeps its place in the
    /// channel for a while, so a dropped connection can come back to it.
    /// When it was the person's last registered session, everyone else is
    /// told why (`member.gone`), before `presence` leaves them out.
    fn drop_entry(
        &self,
        entries: &mut HashMap<String, Entry>,
        id: &str,
        keep_seat: bool,
        gone: Gone,
    ) {
        let Some(mut entry) = entries.remove(id) else {
            return;
        };
        self.stop_recording(&mut entry, "disconnected");
        let mut out = Vec::new();
        entry.whispers.clear(entry.user, &mut out);
        self.carry_out(id, out);
        // One announcement for each registered device that goes.
        if entry.member.is_some() {
            self.changed.notify_one();
            {
                let mut voice = self.voice.lock().expect("voice");
                voice.redispatch = true;
                voice.watch_seen.remove(id);
                voice.together_seen.remove(id);
                // The text groups it was reading go on without it.
                voice.texts.forget(id);
                let mut out = Vec::new();
                let now = Instant::now();
                (voice.texts).sync(|channel| Self::readers(entries, channel), now, &mut out);
                self.text_tells(out);
            }
            let online = |e: &Entry| e.user == entry.user && e.member.is_some();
            if !entries.values().any(online) {
                self.security.database.left(entry.user);
                self.bot_moved(entry.user);
                let others: Vec<String> = (entries.iter())
                    .filter(|(_, e)| e.member.is_some())
                    .map(|(id, _)| id.clone())
                    .collect();
                if let Some(record) = gone.record(entry.user, &entry.name)
                    && !others.is_empty()
                {
                    let _ = self.relay.apply(Command::Deliver {
                        session: None,
                        sessions: others,
                        record,
                        text: false,
                    });
                }
            }
        }
        if let Some(channel) = entry.channel.clone() {
            if keep_seat {
                self.voice
                    .lock()
                    .expect("voice")
                    .seats
                    .insert(entry.user, (channel, Instant::now() + SEAT));
            }
            drop(entry); // Revokes the relay peer before the roster changes.
            self.refresh(entries);
        }
    }

    /// A request that changes who may do what. The database worker checks
    /// it and answers; a refusal to queue it is returned to send now.
    fn administer(
        self: &Arc<Self>,
        entries: &HashMap<String, Entry>,
        id: &str,
        record: &Value,
    ) -> Option<Value> {
        let re = record["id"].clone();
        let entry = entries.get(id).expect("current session");
        if record["op"] == "member.poke" {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            let recent = voice.pokes.entry(entry.user).or_default();
            if let Some(wait) = too_soon(recent, POKE_BURST, POKE_WINDOW, now) {
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're poking too quickly.","retryAfter":wait}),
                );
            }
        }
        if record["op"] == "invite.update" {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            let recent = voice.invites.entry(entry.user).or_default();
            if let Some(wait) = too_soon(recent, INVITE_BURST, INVITE_WINDOW, now) {
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're changing invites too quickly.","retryAfter":wait}),
                );
            }
            recent.push(now);
        }
        if record["op"].as_str().is_some_and(crate::webhook::changes) {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            let recent = voice.webhooks.entry(entry.user).or_default();
            if let Some(wait) = too_soon(recent, WEBHOOK_BURST, WEBHOOK_WINDOW, now) {
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're changing webhooks too quickly.","retryAfter":wait}),
                );
            }
            recent.push(now);
        }
        // One that is a bot itself is told it may not at all.
        let bots = match record["op"].as_str() {
            Some("command.set") => entry.bot(),
            op => op.is_some_and(crate::bot::changes) && !entry.bot(),
        };
        if bots {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            let recent = voice.bots.entry(entry.user).or_default();
            if let Some(wait) = too_soon(recent, BOT_BURST, BOT_WINDOW, now) {
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're changing bots or commands too quickly.","retryAfter":wait}),
                );
            }
            recent.push(now);
        }
        if record["op"] == "invite.open" {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            let recent = voice.opened.entry(entry.user).or_default();
            if let Some(wait) = too_soon(recent, OPEN_BURST, OPEN_WINDOW, now) {
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're opening invites too quickly.","retryAfter":wait}),
                );
            }
            recent.push(now);
        }
        if record["op"] == "server.update" {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            let recent = voice.renames.entry(entry.user).or_default();
            if let Some(wait) = too_soon(recent, RENAME_BURST, RENAME_WINDOW, now) {
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're changing the server's settings too quickly.","retryAfter":wait}),
                );
            }
            recent.push(now);
        }
        // Each of these can send everyone a channel list, so one person
        // looping them would flood every connection.
        if matches!(
            record["op"].as_str(),
            Some(
                "channel.create"
                    | "channel.update"
                    | "channel.delete"
                    | "channel.reorder"
                    | "channel.permissions"
                    | "category.create"
                    | "category.update"
                    | "category.delete"
            )
        ) {
            let now = Instant::now();
            let mut voice = self.voice.lock().expect("voice");
            if voice.budgets.len() > 10_000 {
                voice.budgets.clear();
            }
            let (tokens, at) = voice.budgets.entry(entry.user).or_insert((CHANGES, now));
            *tokens = (*tokens + now.saturating_duration_since(*at).as_secs_f64()).min(CHANGES);
            *at = now;
            if *tokens < 1.0 {
                let wait = ((1.0 - *tokens) * 1000.0).ceil() as u64;
                return Some(
                    json!({"re":re,"ok":false,"error":"slow_down","message":"You're changing channels too quickly.","retryAfter":wait}),
                );
            }
            *tokens -= 1.0;
        }
        let Some(held) = hold(&entry.flight) else {
            return Some(too_many(&re));
        };
        if record["op"] == "server.update" {
            let (owner, id, record) = (self.clone(), id.to_owned(), record.clone());
            tokio::spawn(async move {
                let _held = held;
                let reply = owner.rename(&id, re, record).await;
                owner.tell(&id, reply);
            });
            return None;
        }
        let request = self.request(entries, Some(id), record.clone());
        let text = record["op"]
            .as_str()
            .is_some_and(|op| op.starts_with("text."));
        let Some(done) = self.security.database.administer(request) else {
            return Some(
                json!({"re":re,"ok":false,"error":"busy","message":"The server is busy. Try again."}),
            );
        };
        let (owner, id) = (self.clone(), id.to_owned());
        let record_id = re.clone();
        tokio::spawn(async move {
            let _held = held;
            let mut left = None;
            let mut rekey = None;
            let reply = match done.await {
                Ok(Ok(mut change)) => {
                    let mut reply = std::mem::take(&mut change.reply);
                    left = change.left;
                    rekey = change.rekey.take();
                    let refusal = change.refusal.take();
                    owner.applied(change);
                    reply.insert("re".into(), re);
                    match refusal {
                        None => {
                            reply.insert("ok".into(), true.into());
                        }
                        Some((code, message, extra)) => {
                            reply = extra;
                            reply.insert("re".into(), record_id.clone());
                            reply.insert("ok".into(), false.into());
                            reply.insert("error".into(), code.into());
                            reply.insert("message".into(), message.into());
                        }
                    }
                    Value::Object(reply)
                }
                Ok(Err((code, message))) => {
                    json!({"re":re,"ok":false,"error":code,"message":message})
                }
                Err(_) => {
                    json!({"re":re,"ok":false,"error":"unavailable","message":"The server could not save that."})
                }
            };
            match text {
                true => owner.tell_text(&id, reply),
                false => owner.tell(&id, reply),
            };
            if rekey.is_some() {
                owner.rekey(rekey).await;
            }
            // After the reply: the leaver's application sees ok first, then
            // "left" as its sessions end.
            if let Some(user) = left {
                let mut entries = owner.entries.lock().expect("sessions");
                owner.voice.lock().expect("voice").seats.remove(&user);
                let ids: Vec<String> = (entries.iter())
                    .filter(|(_, e)| e.user == user)
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in ids {
                    owner.tell(&id, json!({"event":"left","reason":""}));
                    owner.drop_entry(&mut entries, &id, false, Gone::Left);
                }
            }
        });
        None
    }

    /// A request as the database worker takes it, from a session or, with
    /// none, from the server itself.
    fn request(
        &self,
        entries: &HashMap<String, Entry>,
        id: Option<&str>,
        record: Value,
    ) -> crate::admin::Request {
        let entry = id.and_then(|id| entries.get(id));
        let mut online: Vec<u64> = (entries.values())
            .filter(|e| e.member.is_some())
            .map(|e| e.user)
            .collect();
        online.sort_unstable();
        online.dedup();
        // One lock at a time: a guard taken inside the request would be held to its end.
        let (kicked, generations) = {
            let voice = self.voice.lock().expect("voice");
            let generations = match (id, record["op"].as_str()) {
                (Some(id), Some("text.send" | "text.edit")) => voice.texts.generations(id),
                _ => HashMap::new(),
            };
            (voice.kicked.iter().copied().collect(), generations)
        };
        crate::admin::Request {
            actor: entry.map_or(0, |e| e.user),
            actor_name: entry.map_or_else(String::new, |e| e.name.clone()),
            panel: false,
            record,
            online,
            device: entry.map_or_else(String::new, |e| e.device.clone()),
            devices: Self::devices(entries),
            kicked,
            storage: self.security.files.is_some(),
            generations,
        }
    }

    /// The registered session a token belongs to, while its connection is open.
    pub(super) fn caller(&self, token: &str) -> Option<String> {
        use subtle::ConstantTimeEq;
        let given = digest(token.as_bytes());
        let entries = self.entries.lock().expect("sessions");
        (entries.iter())
            .find(|(_, e)| e.member.is_some() && bool::from(e.token.ct_eq(&given)))
            .map(|(id, _)| id.clone())
    }

    /// Where stored files are kept, if anywhere.
    pub(super) fn storage(&self) -> Option<&std::path::Path> {
        self.security.files.as_deref()
    }

    /// A step the server takes for itself, for `session` or for nobody: the
    /// reply's fields, or a refusal with its extra fields.
    /// A change the signed-in operator asked the web panel for.
    pub(super) async fn panel(
        &self,
        record: Value,
    ) -> Result<serde_json::Map<String, Value>, crate::transfer::Refusal> {
        match self.run(None, record.clone(), true).await {
            // Something else wrote to the database since it was last read
            // (the panel's own connection, or the command line): read it and ask again.
            Err(("unavailable", ..)) => {
                self.resync().await;
                self.run(None, record, true).await
            }
            done => done,
        }
    }

    /// Whether `hash` is the hash of this webhook's token.
    pub(super) async fn webhook_known(
        &self,
        webhook: u64,
        hash: &str,
    ) -> Result<bool, crate::webhook_device::Unposted> {
        let record = json!({"op":"webhook.check","webhookId":webhook,"hash":hash});
        Ok(self.outside(record).await?["known"] == true)
    }

    /// Whether a post could be made as it is, without pictures: whatever would
    /// refuse it does so here, before anything is fetched for it.
    pub(super) async fn webhook_try(
        &self,
        post: crate::webhook_device::Post,
    ) -> Result<(), crate::webhook_device::Unposted> {
        let mut record = post.record();
        record["trial"] = true.into();
        self.outside(record).await.map(|_| ())
    }

    /// Posts what a program outside sent to a webhook, if the hash that comes
    /// with it is still that of the webhook's token. Answers the message as `message` events carry it.
    pub(super) async fn webhook_post(
        &self,
        post: crate::webhook_device::Post,
    ) -> Result<Value, crate::webhook_device::Unposted> {
        let mut record = post.record();
        // What else is on its way to storage counts, as for an upload.
        record["incoming"] = self.incoming.load(Ordering::Acquire).into();
        let mut reply = self.outside(record).await?;
        Ok(reply.remove("message").unwrap_or_default())
    }

    /// A step for a program outside, who is nobody here.
    async fn outside(
        &self,
        record: Value,
    ) -> Result<serde_json::Map<String, Value>, crate::webhook_device::Unposted> {
        let done = match self.internal(None, record.clone()).await {
            // Something else wrote to the database since it was last read.
            // Nothing of this was kept, so it can be asked again.
            Err(("unavailable", ..)) => {
                self.resync().await;
                self.internal(None, record).await
            }
            done => done,
        };
        done.map_err(|(code, message, _)| (code, message).into())
    }

    pub(super) async fn internal(
        &self,
        session: Option<&str>,
        record: Value,
    ) -> Result<serde_json::Map<String, Value>, crate::transfer::Refusal> {
        self.run(session, record, false).await
    }

    async fn run(
        &self,
        session: Option<&str>,
        record: Value,
        panel: bool,
    ) -> Result<serde_json::Map<String, Value>, crate::transfer::Refusal> {
        let busy = || {
            (
                "busy",
                "The server is busy. Try again.".to_owned(),
                Default::default(),
            )
        };
        let request = {
            let entries = self.entries.lock().expect("sessions");
            if session.is_some_and(|id| entries.get(id).is_none_or(|e| e.member.is_none())) {
                return Err((
                    "signed_out",
                    "Connect to the server first.".into(),
                    Default::default(),
                ));
            }
            let mut request = self.request(&entries, session, record);
            if panel {
                request.panel = true;
                request.actor_name = crate::panel::ACTOR.to_owned();
            }
            request
        };
        let done = self
            .security
            .database
            .administer(request)
            .ok_or_else(busy)?;
        match done.await {
            Ok(Ok(mut change)) => {
                let reply = std::mem::take(&mut change.reply);
                let refusal = change.refusal.take();
                let rekey = change.rekey.take();
                self.applied(change);
                if rekey.is_some() {
                    self.rekey(rekey).await;
                }
                match refusal {
                    Some(refusal) => Err(refusal),
                    None => Ok(reply),
                }
            }
            Ok(Err((code, message))) => Err((code, message, Default::default())),
            Err(_) => Err((
                "unavailable",
                "The server could not save that.".into(),
                Default::default(),
            )),
        }
    }

    /// Every connected device and its owner, longest connected first. Bots come
    /// last, so that people's apps are asked for keys before them.
    fn devices(entries: &HashMap<String, Entry>) -> Vec<(String, u64)> {
        let mut list: Vec<&Entry> = entries.values().filter(|e| e.member.is_some()).collect();
        list.sort_by_key(|e| (e.bot(), e.opened));
        (list.into_iter().map(|e| (e.device.clone(), e.user))).collect()
    }

    /// Ask a connected device for each text epoch still owed. `requested`
    /// adds channels: all with text keys after a ban, kick or device
    /// removal, or those whose readers changed. A device that has not
    /// committed within TEXT_ASK is passed over for the next, and after
    /// every one has been tried the first is asked again.
    async fn rekey(&self, requested: Option<Option<Vec<String>>>) {
        let upto;
        let request = {
            let entries = self.entries.lock().expect("sessions");
            let mut voice = self.voice.lock().expect("voice");
            voice.redispatch = false;
            voice.wanted.add(requested);
            if voice.wanted.is_empty() && voice.rekeys.is_empty() {
                return;
            }
            upto = voice.wanted.asked;
            let mut online: Vec<u64> = Self::devices(&entries)
                .into_iter()
                .map(|(_, user)| user)
                .collect();
            online.sort_unstable();
            online.dedup();
            crate::device::RekeyRequest {
                requested: voice.wanted.requested(),
                pending: voice.rekeys.keys().cloned().collect(),
                online,
                kicked: voice.kicked.iter().copied().collect(),
            }
        };
        let Some(done) = self.security.database.rekeys(request) else {
            // Tried again on the next tick.
            self.voice.lock().expect("voice").redispatch = true;
            return;
        };
        let Ok(Some(state)) = done.await else {
            self.voice.lock().expect("voice").redispatch = true;
            return;
        };
        let entries = self.entries.lock().expect("sessions");
        let mut voice = self.voice.lock().expect("voice");
        for channel in &voice.wanted.settle(upto, state.requested) {
            if let Some(found) = state.channels.get(channel) {
                let pending = Pending {
                    epoch: found.latest + 1,
                    ..Pending::default()
                };
                voice.rekeys.insert(channel.clone(), pending);
            }
        }
        let online = Self::devices(&entries);
        let knowing: HashSet<String> = (entries.values())
            .filter(|e| e.member.is_some() && e.knows_webhooks())
            .map(|e| e.device.clone())
            .collect();
        let now = Instant::now();
        let mut ask = Vec::new();
        voice.rekeys.retain(|channel, pending| {
            let Some(found) = state.channels.get(channel) else {
                return true;
            };
            if found.latest >= pending.epoch || !found.exists {
                return false;
            }
            let seeing = |device: &str| {
                (online.iter()).any(|(id, user)| id == device && found.viewers.contains(user))
            };
            if pending.asked.as_deref().is_some_and(seeing) {
                return true;
            }
            let mut candidates: Vec<&String> = (online.iter())
                .filter(|(_, user)| found.viewers.contains(user))
                .map(|(device, _)| device)
                .collect();
            if found.webhook {
                // An older app leaves out a device it doesn't know.
                // Bots stay last.
                let bot = |device: &str| {
                    (online.iter()).any(|(id, user)| id == device && crate::bot::is(*user))
                };
                candidates.sort_by_key(|device| (bot(device), !knowing.contains(*device)));
            }
            let fresh = candidates.iter().find(|id| !pending.tried.contains(**id));
            let chosen = match (fresh, candidates.first()) {
                (Some(fresh), _) => Some((*fresh).clone()),
                (None, Some(first)) => {
                    pending.tried.clear();
                    Some((*first).clone())
                }
                (None, None) => None,
            };
            pending.asked = chosen.clone();
            pending.since = chosen.as_ref().map(|_| now);
            if let Some(device) = chosen {
                pending.tried.insert(device.clone());
                ask.push((
                    device,
                    json!({"event":"e2ee.rekey","scope":"text","channelId":channel,
                    "epoch":found.latest + 1,"devices":found.devices}),
                ));
            }
            true
        });
        for (device, record) in ask {
            let session = (entries.iter()).find(|(_, e)| e.device == device && e.member.is_some());
            if let Some((id, _)) = session {
                self.tell(id, record);
            }
        }
    }

    /// Asks one app that knows of webhooks for the webhook device's key of a
    /// channel. The next one's turn comes from the monitor, if it is still
    /// lacking then.
    fn ask_for_webhook(
        &self,
        entries: &HashMap<String, Entry>,
        voice: &mut Voice,
        need: &crate::keys::Need,
        now: Instant,
        asks: &mut Vec<(String, Value)>,
    ) {
        let able: HashMap<&str, &String> = (entries.iter())
            .filter(|(_, e)| e.member.is_some() && e.knows_webhooks())
            .map(|(id, e)| (e.device.as_str(), id))
            .collect();
        let holders: Vec<&str> = (need.tells.iter())
            .map(|(holder, _)| holder.as_str())
            .filter(|holder| able.contains_key(holder))
            .collect();
        let Some(epoch) = (need.tells.first()).and_then(|(_, epochs)| epochs.first()) else {
            return;
        };
        voice.hooks.retain(|_, asking| asking.recent(now));
        let asking = voice.hooks.entry(need.channel.clone()).or_default();
        let (next, soon) = asking.next(*epoch, &holders, now);
        if soon {
            self.webhooks_owed.store(true, Ordering::Release);
        }
        if let Some(session) = next.and_then(|device| able.get(device.as_str())) {
            asks.push((
                (*session).clone(),
                json!({"event":"e2ee.need","channelId":need.channel,
                "device":need.device,"epochs":[epoch]}),
            ));
        }
    }

    /// Take up what a member may now do, and return the sidebar and identity
    /// records that differ from what this session was last sent.
    fn adopt(entry: &mut Entry, state: &crate::device::Snapshot) -> Vec<Value> {
        entry.member = Some(crate::device::Member {
            roles: state.member.roles.clone(),
            server_muted: state.member.server_muted,
            timeout_until: state.member.timeout_until,
            nickname: state.member.nickname.clone(),
        });
        entry.manage = state.manage;
        entry.overseer = state.overseer;
        entry.visible = state.visible.clone();
        let mut changed = Vec::new();
        for record in &state.events {
            let text = record.to_string();
            let name = record["event"].as_str().unwrap_or("").to_owned();
            if entry.seen.get(&name) != Some(&text) {
                entry.seen.insert(name, text);
                changed.push(record.clone());
            }
        }
        changed
    }

    /// Requests answered from what the sessions themselves hold.
    fn inform(&self, entries: &mut HashMap<String, Entry>, id: &str, record: &Value) -> Value {
        let re = &record["id"];
        let now = Instant::now();
        if record["op"] == "stats.report" {
            let number = |field: &str| record[field].as_f64().filter(|n| *n > 0.0);
            let count = |field: &str, max: f64| number(field).map_or(0.0, |n| n.round().min(max));
            let percent = |field: &str| number(field).map_or(0.0, |n| n.min(100.0));
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            let stats = json!({"at":at,
                "bytesSent":count("bytesSent", 1e13),"bytesReceived":count("bytesReceived", 1e13),
                "rateSent":count("rateSent", 1e9),"rateReceived":count("rateReceived", 1e9),
                "lossSent":percent("lossSent"),"lossReceived":percent("lossReceived"),
                "voiceBitrate":count("voiceBitrate", 1e7)});
            if let Some(entry) = entries.get_mut(id) {
                entry.stats = Some((now, stats));
            }
            return json!({"re":re,"ok":true});
        }
        // member.info: what a person sees when they ask about someone here.
        let target = record["userId"].as_u64();
        let list: Vec<&Entry> = (entries.values())
            .filter(|e| Some(e.user) == target && e.member.is_some())
            .collect();
        let active = |e: &Entry| e.status.active.unwrap_or(e.opened);
        // The device in voice, or else the one used most recently.
        let main = (list.iter().find(|e| e.channel.is_some()))
            .or_else(|| list.iter().max_by_key(|e| active(e)));
        let Some(main) = main else {
            return json!({"re":re,"ok":false,"error":"not_found","message":"That person is not connected."});
        };
        let since = |at: Option<Instant>| {
            at.map_or(0, |at| now.saturating_duration_since(at).as_millis() as u64)
        };
        // Figures older than this are from a media connection that has ended.
        let stats = (main.stats.as_ref())
            .filter(|(at, _)| {
                main.channel.is_some()
                    && now.saturating_duration_since(*at) < Duration::from_secs(15)
            })
            .map(|(_, stats)| stats.clone());
        let admin =
            (main.member.as_ref()).is_some_and(|m| m.roles.iter().any(|role| role == "admin"));
        let mut info = json!({"id":main.user,"username":main.name,"admin":admin,
            "channelId":main.channel,"connectedMs":since(list.iter().map(|e| e.opened).min()),
            "idleMs":since(list.iter().map(|e| active(e)).max()),"ping":main.ping,"stats":stats,
            "devices":list.len()});
        if let Some(client) = &main.client {
            info["version"] = json!(client.version);
            info["os"] = json!(client.os);
        }
        json!({"re":re,"ok":true,"info":info})
    }

    /// How good each person's connection is: the round trip of the device
    /// in voice, or else the one used most recently, and its packet loss
    /// while in a channel.
    fn quality(entries: &HashMap<String, Entry>) -> Value {
        let now = Instant::now();
        let mut users: std::collections::BTreeMap<u64, Vec<&Entry>> = Default::default();
        for entry in entries.values().filter(|e| e.member.is_some()) {
            users.entry(entry.user).or_default().push(entry);
        }
        let members: Vec<Value> = (users.into_iter())
            .map(|(id, list)| {
                let main = (list.iter().find(|e| e.channel.is_some()))
                    .or_else(|| {
                        list.iter()
                            .max_by_key(|e| e.status.active.unwrap_or(e.opened))
                    })
                    .expect("nonempty");
                let recent =
                    |at: &Instant| now.saturating_duration_since(*at) < Duration::from_secs(15);
                let loss = (main.stats.as_ref())
                    .filter(|(at, _)| main.channel.is_some() && recent(at))
                    .map(|(_, stats)| {
                        let worst = |a: &Value, b: &Value| {
                            a.as_f64().unwrap_or(0.0).max(b.as_f64().unwrap_or(0.0))
                        };
                        (worst(&stats["lossSent"], &stats["lossReceived"]) * 10.0).round() / 10.0
                    });
                json!({"id":id,"ping":main.ping,"loss":loss})
            })
            .collect();
        json!({"event":"quality","members":members})
    }

    /// Bring every session into line with a recorded change: what each may
    /// see and do, who is told what, and who may no longer be in voice.
    fn applied(&self, change: crate::admin::Applied) {
        let mut entries = self.entries.lock().expect("sessions");
        if let Some(user) = change.unbanned {
            let mut bans = self.security.banned.write().expect("bans");
            let mut next = (**bans).clone();
            next.remove(&user);
            *bans = Arc::new(next);
        }
        if let Some(commands) = change.commands {
            let mut held = self.commands.write().expect("commands");
            if *held != commands {
                *held = commands;
                self.commanded.notify_one();
            }
        }
        for renamed in &change.bots {
            let crate::bot::Change::Renamed(user, name) = renamed else {
                continue;
            };
            for entry in entries.values_mut().filter(|e| e.user == *user) {
                entry.name = name.clone();
            }
        }
        let mut out = Vec::new();
        let mut asks = Vec::new();
        let mut left = Vec::new();
        {
            let mut voice = self.voice.lock().expect("voice");
            // The epoch that was owed has been made.
            if let Some((channel, epoch)) = &change.created
                && voice
                    .rekeys
                    .get(channel)
                    .is_some_and(|pending| *epoch >= pending.epoch)
            {
                voice.rekeys.remove(channel);
            }
            let now = Instant::now();
            for need in &change.needs {
                if need.webhook {
                    self.ask_for_webhook(&entries, &mut voice, need, now, &mut asks);
                    continue;
                }
                let key = format!("{}\0{}", need.channel, need.device);
                let recent = |at: &Instant| now.saturating_duration_since(*at) < TEXT_ASK;
                if voice.needs.get(&key).is_some_and(recent) {
                    continue;
                }
                voice.needs.retain(|_, at| recent(at));
                voice.needs.insert(key, now);
                for (holder, epochs) in &need.tells {
                    let found =
                        (entries.iter()).find(|(_, e)| e.device == *holder && e.member.is_some());
                    if let Some((id, _)) = found {
                        asks.push((
                            id.clone(),
                            json!({"event":"e2ee.need","channelId":need.channel,
                            "device":need.device,"epochs":epochs}),
                        ));
                    }
                }
            }
        }
        for (device, record) in &change.deliveries {
            let found = (entries.iter()).find(|(_, e)| e.device == *device && e.member.is_some());
            if let Some((id, _)) = found {
                out.push((id.clone(), record.clone()));
            }
        }
        if let Some(channel) = &change.used {
            let mut voice = self.voice.lock().expect("voice");
            voice.texts.touch(channel, Instant::now());
        }
        for (user, record) in &change.members {
            for (id, _) in (entries.iter()).filter(|(_, e)| e.user == *user && e.member.is_some()) {
                out.push((id.clone(), record.clone()));
            }
        }
        if let Some((from, to, record)) = &change.poke {
            let mut voice = self.voice.lock().expect("voice");
            voice.pokes.entry(*from).or_default().push(Instant::now());
            for (id, _) in entries
                .iter()
                .filter(|(_, e)| e.user == *to && e.member.is_some())
            {
                out.push((id.clone(), record.clone()));
            }
        }
        // Someone who was signing in when this was decided is not among those it
        // was worked out for, and may have been told how it was before.
        if change.webhooks {
            for entry in entries.values_mut() {
                let missed = entry.member.is_some() && !change.states.contains_key(&entry.user);
                entry.outdated |= entry.saving || missed;
            }
        }
        for (id, entry) in entries.iter_mut().filter(|(_, e)| e.member.is_some()) {
            // A session that registered while this was decided keeps what it
            // was just given, read after the change.
            let Some(state) = change.states.get(&entry.user) else {
                continue;
            };
            for record in Self::adopt(entry, state) {
                out.push((id.clone(), record));
            }
            // Voice needs both sight of the channel and the right to connect.
            let gone = (entry.channel.as_ref())
                .filter(|channel| !state.voice.get(*channel).is_some_and(|v| v.connect))
                .and_then(|channel| entry.voice.get(channel))
                .map(|old| match &change.deleted {
                    Some(deleted) if Some(deleted) == entry.channel.as_ref() => {
                        "The channel was deleted.".to_owned()
                    }
                    _ => format!("You can no longer be in {}.", old.name),
                });
            entry.voice = state.voice.clone();
            if let Some(reason) = gone {
                entry.channel = None;
                left.push(entry.user);
                out.push((
                    id.clone(),
                    json!({"event":"moved","channelId":null,"reason":reason}),
                ));
            }
        }
        if !left.is_empty() || change.deleted.is_some() {
            let mut voice = self.voice.lock().expect("voice");
            for user in left {
                voice.seats.remove(&user);
            }
            // Nobody waits to come back to a channel that is gone.
            (voice.seats).retain(|_, (channel, _)| Some(&*channel) != change.deleted.as_ref());
        }
        // Ids this server made; anything else is left where it is.
        let plain = |name: &String| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        if let Some(dir) = &self.security.files {
            let stored: Vec<_> = (change.remove.iter().filter(|name| plain(name)))
                .map(|name| dir.join(name))
                .collect();
            if !stored.is_empty() {
                tokio::task::spawn_blocking(move || {
                    for path in stored {
                        let _ = std::fs::remove_file(path);
                    }
                });
            }
        }
        let registered = |keep: &dyn Fn(&Entry) -> bool| -> Vec<String> {
            (entries.iter())
                .filter(|(_, e)| e.member.is_some() && keep(e))
                .map(|(id, _)| id.clone())
                .collect()
        };
        let mut groups = Vec::new();
        for record in change.everyone {
            // Statuses show with these from the `presence` sent below on.
            if record["event"] == "emojis"
                && let Some(emojis) = record["emojis"].as_array()
            {
                *self.emojis.write().expect("emojis") = emoji_names(emojis);
            }
            groups.push((registered(&|_| true), record));
        }
        for record in change.overseers {
            groups.push((registered(&|e| e.overseer), record));
        }
        for (channel, record) in change.viewers {
            groups.push((registered(&|e| e.visible.contains(&channel)), record));
        }
        if let Some((channel, typist)) = change.typing {
            // Not to the typist's own devices.
            let others = registered(&|e| e.user != typist && e.visible.contains(&channel));
            let record = json!({"event":"typing","channelId":channel,"userId":typist});
            groups.push((others, record));
        }
        // An app is told of a device before it is asked for that device's keys.
        for (session, record) in out.into_iter().chain(asks) {
            self.tell(&session, record);
        }
        for (sessions, record) in groups {
            if !sessions.is_empty() {
                // Messages go out on the text stream, in order with each other.
                let text = matches!(
                    record["event"].as_str(),
                    Some("message" | "message.updated")
                );
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record,
                    text,
                });
            }
        }
        for ended in change.bots {
            if let crate::bot::Change::Ended(user, end) = ended {
                self.end_bot(&mut entries, user, end);
            }
        }
        self.changed.notify_one();
        self.refresh(&mut entries);
    }

    /// Ends every session of a bot that was deleted or whose token ended, one
    /// that is still signing in included, and tells it why.
    fn end_bot(&self, entries: &mut HashMap<String, Entry>, user: u64, end: crate::bot::End) {
        let (kind, reason, gone) = match end {
            crate::bot::End::Deleted => ("bot_deleted", "This bot was deleted.", Gone::Left),
            crate::bot::End::Token => (
                "bot_token",
                "This bot's token no longer works.",
                Gone::Closed,
            ),
        };
        let ids: Vec<String> = (entries.iter())
            .filter(|(_, e)| e.user == user)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.tell(&id, json!({"event":"closing","reason":reason,"kind":kind}));
            self.drop_entry(entries, &id, false, gone.clone());
        }
    }

    /// A moderator's request. Returns a refusal to send now; otherwise the
    /// database worker checks permission and rank and the reply follows.
    /// What a kick, ban, mute, time-out or move asks for, and of whom.
    fn moderation(
        record: &Value,
    ) -> Result<(crate::device::Action, u64), (&'static str, &'static str)> {
        use crate::device::Action;
        // Control characters are dropped, as the 1.0.0 server does.
        let reason = || -> Option<String> {
            let text: String = (record["reason"].as_str().unwrap_or(""))
                .chars()
                .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
                .collect();
            let text = text.trim();
            (text.encode_utf16().count() <= 200).then(|| text.to_owned())
        };
        let action = match record["op"].as_str() {
            Some("member.kick") => reason().map(Action::Kick),
            Some("member.ban") => reason().map(Action::Ban),
            Some("member.mute") => Some(Action::ServerMute(record["muted"] == true)),
            Some("member.timeout") => match record["minutes"].as_u64() {
                Some(minutes @ 0..=10_080) => Some(Action::Timeout(minutes as u32)),
                _ => return Err(("invalid", "A time-out must be between 0 and 10080.")),
            },
            _ => match &record["channelId"] {
                Value::Null => Some(Action::Move(None)),
                Value::String(channel) => Some(Action::Move(Some(channel.clone()))),
                _ => return Err(("not_found", "That channel no longer exists.")),
            },
        };
        let action = action.ok_or(("invalid", "A reason can be up to 200 characters."))?;
        let target = (record["userId"].as_u64())
            .ok_or(("not_found", "That person has not connected to this server."))?;
        Ok((action, target))
    }

    /// A kick, ban, mute, time-out or move from the web panel. Gives the bots
    /// whose tokens it ended.
    pub(super) async fn panel_moderate(
        self: &Arc<Self>,
        record: &Value,
    ) -> Result<Vec<(u64, String)>, (String, String)> {
        use crate::device::Action;
        let mut retried = false;
        let change = loop {
            let (action, target) = Self::moderation(record)
                .map_err(|(code, message)| (code.to_owned(), message.to_owned()))?;
            let online = {
                let entries = self.entries.lock().expect("sessions");
                entries
                    .values()
                    .any(|e| e.user == target && e.member.is_some())
            };
            let request = crate::device::Moderation {
                actor: 0,
                actor_name: crate::panel::ACTOR.to_owned(),
                panel: true,
                target,
                action,
                online,
                afk: false,
            };
            let busy = || {
                (
                    "busy".to_owned(),
                    "The server is busy. Try again.".to_owned(),
                )
            };
            let done = self.security.database.moderate(request).ok_or_else(busy)?;
            match done.await {
                Ok(Ok(change)) => break change,
                // Something else wrote to the database since it was last read: read it and ask again.
                Ok(Err((code, _))) if code == "unavailable" && !retried => {
                    retried = true;
                    self.resync().await;
                }
                Ok(Err((code, message))) => return Err((code.to_owned(), message)),
                Err(_) => {
                    return Err((
                        "unavailable".to_owned(),
                        "The server could not save that.".to_owned(),
                    ));
                }
            }
        };
        // Text keys are remade without someone kicked or banned.
        let out = matches!(change.action, Action::Kick(_) | Action::Ban(_));
        let bots = change.bots.clone();
        self.moderated(change);
        if out {
            self.rekey(Some(None)).await;
        }
        Ok(bots)
    }

    fn moderate(
        self: &Arc<Self>,
        entries: &HashMap<String, Entry>,
        id: &str,
        record: &Value,
    ) -> Option<Value> {
        use crate::device::Action;
        let re = record["id"].clone();
        let refuse = |code: &str, message: &str| {
            Some(json!({"re":record["id"],"ok":false,"error":code,"message":message}))
        };
        let (action, target) = match Self::moderation(record) {
            Ok(wanted) => wanted,
            Err((code, message)) => return refuse(code, message),
        };
        let entry = entries.get(id).expect("current session");
        let Some(held) = hold(&entry.flight) else {
            return Some(too_many(&re));
        };
        let request = crate::device::Moderation {
            actor: entry.user,
            actor_name: entry.name.clone(),
            panel: false,
            target,
            action,
            online: entries
                .values()
                .any(|e| e.user == target && e.member.is_some()),
            afk: false,
        };
        let Some(done) = self.security.database.moderate(request) else {
            return refuse("busy", "The server is busy. Try again.");
        };
        let (owner, id) = (self.clone(), id.to_owned());
        tokio::spawn(async move {
            let _held = held;
            let reply = match done.await {
                Ok(Ok(change)) => {
                    // Text keys are remade without someone kicked or banned.
                    let out = matches!(change.action, Action::Kick(_) | Action::Ban(_));
                    let mut reply = json!({"re":re,"ok":true});
                    if !change.bots.is_empty() {
                        reply["botsNeedToken"] = crate::bot::need_tokens(&change.bots);
                    }
                    owner.moderated(change);
                    if out {
                        owner.rekey(Some(None)).await;
                    }
                    reply
                }
                Ok(Err((code, message))) => {
                    json!({"re":re,"ok":false,"error":code,"message":message})
                }
                Err(_) => {
                    json!({"re":re,"ok":false,"error":"unavailable","message":"The server could not save that."})
                }
            };
            owner.tell(&id, reply);
        });
        None
    }

    /// Carry out a change the database has recorded.
    fn moderated(&self, change: crate::device::Moderated) {
        use crate::device::Action;
        let mut entries = self.entries.lock().expect("sessions");
        let target = change.target;
        let sessions = |entries: &HashMap<String, Entry>| -> Vec<String> {
            let mut found: Vec<_> = (entries.iter())
                .filter(|(_, e)| e.user == target && e.member.is_some())
                .collect();
            // The session in voice first, then the earliest registered.
            found.sort_by_key(|(_, e)| (e.channel.is_none(), e.order));
            found.into_iter().map(|(id, _)| id.clone()).collect()
        };
        let everyone = |entries: &HashMap<String, Entry>| -> Vec<String> {
            (entries.iter())
                .filter(|(_, e)| e.member.is_some())
                .map(|(id, _)| id.clone())
                .collect()
        };
        for (bot, _) in &change.bots {
            self.end_bot(&mut entries, *bot, crate::bot::End::Token);
        }
        // The member's rights as the same transaction left them.
        if let Some(state) = &change.state {
            let leaving = matches!(change.action, Action::Kick(_) | Action::Ban(_));
            for id in sessions(&entries) {
                let entry = entries.get_mut(&id).expect("listed session");
                let changed = Self::adopt(entry, state);
                entry.voice = state.voice.clone();
                // Their own record of being muted or timed out follows.
                for record in changed.into_iter().filter(|_| !leaving) {
                    self.tell(&id, record);
                }
            }
        }
        let banned = matches!(change.action, Action::Ban(_));
        match change.action {
            Action::Kick(reason) | Action::Ban(reason) => {
                if banned {
                    let mut bans = self.security.banned.write().expect("bans");
                    let mut next = (**bans).clone();
                    next.insert(target);
                    *bans = Arc::new(next);
                }
                {
                    let mut voice = self.voice.lock().expect("voice");
                    voice.seats.remove(&target);
                    if !banned {
                        voice.kicked.insert(target);
                    }
                }
                let event = if banned { "banned" } else { "kicked" };
                let by = &change.actor_name;
                let gone = Gone::Out {
                    banned,
                    by: Some(by.clone()),
                    reason: reason.clone(),
                };
                for id in sessions(&entries) {
                    // The reason is queued before the connection is released.
                    self.tell(&id, json!({"event":event,"reason":reason,"by":by}));
                    self.drop_entry(&mut entries, &id, false, gone.clone());
                }
                if banned {
                    // Out of the member list, and their devices are no
                    // longer anyone's to trust.
                    for record in [
                        json!({"event":"member.forgotten","userId":target}),
                        json!({"event":"devices","devices":change.devices}),
                    ] {
                        let _ = self.relay.apply(Command::Deliver {
                            session: None,
                            sessions: everyone(&entries),
                            record,
                            text: false,
                        });
                    }
                }
            }
            Action::ServerMute(_) | Action::Timeout(_) => {
                self.changed.notify_one();
                self.refresh(&mut entries);
            }
            Action::Move(destination) => {
                let ids = sessions(&entries);
                let Some(main) = ids.first() else {
                    return;
                };
                let by = &change.actor_name;
                let reason = match &destination {
                    Some(_) => format!("{by} moved you to {}.", change.channel),
                    None => format!("{by} removed you from the channel."),
                };
                self.voice.lock().expect("voice").seats.remove(&target);
                let from = entries.get(main).and_then(|e| e.channel.clone());
                for id in &ids {
                    let entry = entries.get_mut(id).expect("listed session");
                    if id == main {
                        entry.channel = destination.clone();
                        let mut moved =
                            json!({"event":"moved","channelId":destination,"reason":reason});
                        if change.afk {
                            moved["cause"] = json!("afk");
                        }
                        self.tell(id, moved);
                    } else if entry.channel.take().is_some() {
                        // Voice is on one device for each person.
                        self.tell(
                            id,
                            json!({"event":"voice.elsewhere","channelId":destination}),
                        );
                    }
                }
                // Everyone else who can see where they went (or, taken out
                // of voice, where they were) learns who moved them.
                if let Some(seen) = destination.as_ref().or(from.as_ref()) {
                    let bystanders: Vec<String> = (entries.iter())
                        .filter(|(_, e)| {
                            e.member.is_some() && e.user != target && e.visible.contains(seen)
                        })
                        .map(|(id, _)| id.clone())
                        .collect();
                    if !bystanders.is_empty() {
                        let mut record = json!({"event":"member.moved","userId":target,
                            "channelId":destination,"by":by});
                        if change.afk {
                            record["cause"] = json!("afk");
                        }
                        let _ = self.relay.apply(Command::Deliver {
                            session: None,
                            sessions: bystanders,
                            record,
                            text: false,
                        });
                    }
                }
                self.changed.notify_one();
                self.refresh(&mut entries);
            }
        }
    }

    /// A registered device's voice request. Returns the reply to send, or
    /// a channel password to check first, away from the sessions lock.
    fn voice_op(
        &self,
        entries: &mut HashMap<String, Entry>,
        id: &str,
        record: &Value,
    ) -> Result<Value, Verify> {
        let re = &record["id"];
        let refuse =
            |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
        let now = Instant::now();
        Ok(match record["op"].as_str() {
            Some("channel.join") => return self.join(entries, id, record, None),
            Some("share.watch") => self.watch(entries, id, record),
            Some("voice.priority") => {
                let entry = entries.get_mut(id).expect("current session");
                let before = entry.priority.clone();
                let reply = Self::priority(entry, record);
                if entry.priority != before {
                    self.changed.notify_one();
                }
                reply
            }
            Some(op) if op.starts_with("whisper.") => self.whisper_op(entries, id, record),
            Some(op) if op.starts_with("watch.") => self.watch_together(entries, id, record),
            Some("channel.leave") => {
                let entry = entries.get_mut(id).expect("current session");
                entry.channel = None;
                self.voice.lock().expect("voice").seats.remove(&entry.user);
                self.changed.notify_one();
                self.refresh(entries);
                json!({"re":re,"ok":true})
            }
            _ => {
                let mut voice = self.voice.lock().expect("voice");
                let mut out = Vec::new();
                let result = voice.rooms.handle(id, record, now, &mut out);
                let left = self.apply(entries, &mut voice, out, now);
                drop(voice);
                if left {
                    self.refresh(entries);
                }
                match result {
                    Ok(()) => json!({"re":re,"ok":true}),
                    Err(crate::rooms::Refusal(code, message)) => refuse(code, message),
                }
            }
        })
    }

    /// Put a device in a voice channel, if it may go there now. A channel
    /// password is checked away from the lock and the join tried again with
    /// `verified`, the record it matched; everything else is checked again then.
    fn join(
        &self,
        entries: &mut HashMap<String, Entry>,
        id: &str,
        record: &Value,
        verified: Option<&str>,
    ) -> Result<Value, Verify> {
        let re = &record["id"];
        let refuse =
            |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
        let now = Instant::now();
        let entry = entries.get(id).expect("current session");
        if entry.bot() {
            return Ok(refuse("forbidden", "A bot can't join voice."));
        }
        let Some((channel, rights)) = record["channelId"]
            .as_str()
            .and_then(|channel| entry.voice.get_key_value(channel))
        else {
            return Ok(refuse("not_found", "That channel no longer exists."));
        };
        if !rights.connect {
            return Ok(refuse("forbidden", "You can't join that channel."));
        }
        let (channel, limit, user, manage, lock) = (
            channel.clone(),
            rights.limit as usize,
            entry.user,
            entry.manage,
            rights.password.clone(),
        );
        let mut voice = self.voice.lock().expect("voice");
        if limit != 0 && !manage {
            let mut inside: HashSet<u64> = entries
                .values()
                .filter(|e| e.channel.as_deref() == Some(channel.as_str()))
                .map(|e| e.user)
                .collect();
            inside.extend(
                voice
                    .seats
                    .iter()
                    .filter(|(_, (seat, until))| *seat == channel && *until >= now)
                    .map(|(user, _)| *user),
            );
            if !inside.contains(&user) && inside.len() >= limit {
                return Ok(refuse("full", "This channel is full."));
            }
        }
        let wait = voice.cooldown(&entry.device, now);
        if wait != 0 {
            return Ok(
                json!({"re":re,"ok":false,"error":"busy","retryAfter":wait,"message":
                format!("Voice encryption recently failed on this device. Try again in {wait} s.")}),
            );
        }
        // A password keeps out newcomers. Whoever manages channels, is
        // already inside or is coming back to a kept seat goes in.
        if let Some(lock) = lock
            && verified != Some(lock.as_str())
            && !manage
            && !(entries.values())
                .any(|e| e.user == user && e.channel.as_deref() == Some(channel.as_str()))
            && !(voice.seats.get(&user))
                .is_some_and(|(seat, until)| *seat == channel && *until >= now)
        {
            let recent: Vec<&Instant> = (entry.wrong.iter())
                .filter(|at| now.saturating_duration_since(**at) < WRONG_WINDOW)
                .collect();
            if recent.len() >= WRONG_BURST {
                let wait = recent.iter().map(|at| **at + WRONG_WINDOW).min();
                let wait = wait.map_or(60, |at| at.saturating_duration_since(now).as_secs().max(1));
                return Ok(json!({"re":re,"ok":false,"error":"busy","retryAfter":wait,
                    "message":"Too many attempts. Try again in a minute."}));
            }
            if entry.verifying {
                return Ok(refuse("busy", "A password is still being checked."));
            }
            let given = record["password"].as_str().unwrap_or("");
            if given.is_empty() {
                return Ok(refuse(
                    "password_required",
                    "This channel needs a password.",
                ));
            }
            // Longer than any password can be: wrong, without the work of checking.
            if given.encode_utf16().count() > 128 {
                drop(voice);
                entries.get_mut(id).expect("current session").wrong(now);
                return Ok(refuse("wrong_password", "That password isn't right."));
            }
            return Err(Verify {
                record: lock,
                password: Zeroizing::new(given.to_owned()),
            });
        }
        voice.seats.remove(&user);
        drop(voice);
        // A person is in voice on one device at a time.
        for (other, e) in entries.iter_mut() {
            if other != id && e.user == user && e.channel.take().is_some() {
                self.tell(
                    other,
                    json!({"event":"voice.elsewhere","channelId":channel}),
                );
            }
        }
        let entry = entries.get_mut(id).expect("current session");
        entry.channel = Some(channel.clone());
        // Joining or switching channel counts as activity.
        entry.status.active = Some(now);
        self.changed.notify_one();
        self.refresh(entries);
        Ok(json!({"re":re,"ok":true,"channelId":channel}))
    }

    /// Check a channel password on a worker, then try the join again.
    fn check_password(self: &Arc<Self>, id: &str, record: Value, verify: Verify) {
        if let Some(entry) = self.entries.lock().expect("sessions").get_mut(id) {
            entry.verifying = true;
        }
        let owner = self.clone();
        let id = id.to_owned();
        tokio::spawn(async move {
            let Verify {
                record: stored,
                password,
            } = verify;
            let result = crate::password::verify(password, &stored).await;
            owner.checked(&id, &record, &stored, result);
        });
    }

    /// The answer to a channel password, and the join it was for.
    fn checked(
        self: &Arc<Self>,
        id: &str,
        record: &Value,
        stored: &str,
        result: Result<bool, crate::password::Error>,
    ) {
        let mut entries = self.entries.lock().expect("sessions");
        let Some(entry) = entries.get_mut(id).filter(|e| e.member.is_some()) else {
            return;
        };
        entry.verifying = false;
        let re = &record["id"];
        let refuse =
            |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
        // Whether the channel still has the password that was checked.
        let same = (record["channelId"].as_str())
            .and_then(|channel| entry.voice.get(channel))
            .is_some_and(|rights| rights.password.as_deref() == Some(stored));
        let outcome = match result {
            Ok(true) => self.join(&mut entries, id, record, Some(stored)),
            Ok(false) if same => {
                entry.wrong(Instant::now());
                Ok(refuse("wrong_password", "That password isn't right."))
            }
            // The password changed or went while it was checked: try again.
            Ok(false) => self.join(&mut entries, id, record, None),
            Err(crate::password::Error::Busy) => Ok(refuse(
                "busy",
                "The server is busy checking passwords. Try again in a moment.",
            )),
            Err(_) => Ok(refuse(
                "unavailable",
                "The server could not check that password.",
            )),
        };
        match outcome {
            Ok(reply) => {
                if !self.tell(id, reply) {
                    self.drop_entry(&mut entries, id, true, Gone::Lost);
                }
            }
            Err(verify) => {
                drop(entries);
                self.check_password(id, record.clone(), verify);
            }
        }
    }

    /// Someone starts or stops watching a screen share in their channel.
    fn watch(&self, entries: &mut HashMap<String, Entry>, id: &str, record: &Value) -> Value {
        let re = &record["id"];
        let refuse =
            |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
        let (Some(sharer), Some(watching)) =
            (record["userId"].as_u64(), record["watching"].as_bool())
        else {
            return refuse(
                "invalid",
                "Say whose screen share, and whether you watch it.",
            );
        };
        let entry = entries.get(id).expect("current session");
        if sharer == entry.user {
            return refuse("invalid", "You can't watch your own screen share.");
        }
        let (user, channel) = (entry.user, entry.channel.clone());
        let Some(channel) = channel.filter(|channel| {
            (entries.values()).any(|e| {
                e.user == sharer && e.member.is_some() && e.channel.as_ref() == Some(channel)
            })
        }) else {
            return refuse("not_found", "That person isn't in your channel.");
        };
        let mut voice = self.voice.lock().expect("voice");
        if watching {
            let watch = voice.watches.entry(sharer).or_insert_with(|| Watch {
                channel: channel.clone(),
                sessions: HashMap::new(),
                told: Vec::new(),
            });
            if watch.channel != channel {
                // Left over from a channel the sharer has since left.
                watch.channel = channel;
                watch.sessions.clear();
            }
            watch.sessions.insert(id.to_owned(), user);
        } else if let Some(watch) = voice.watches.get_mut(&sharer)
            && watch.channel == channel
        {
            watch.sessions.remove(id);
        }
        self.viewers(entries, &mut voice);
        json!({"re":re,"ok":true})
    }

    /// A watch together request, for the voice channel the caller is in.
    fn watch_together(
        &self,
        entries: &mut HashMap<String, Entry>,
        id: &str,
        record: &Value,
    ) -> Value {
        let re = &record["id"];
        let entry = entries.get(id).expect("current session");
        let Some(channel) = entry.channel.clone() else {
            return json!({"re":re,"ok":false,"error":"not_found","message":"You aren't in a voice channel."});
        };
        let rights = entry.voice.get(&channel);
        let caller = crate::together::Caller {
            user: entry.user,
            watch: rights.is_some_and(|v| v.watch),
            moderate: rights.is_some_and(|v| v.moderate),
            able: &|user, cap| Self::able(entries, &channel, user, cap),
        };
        let mut voice = self.voice.lock().expect("voice");
        let done = match voice.together.request(&channel, caller, record, now_ms()) {
            Ok(done) => done,
            Err(refused) => return refused.reply(re),
        };
        if done.changed {
            self.together(entries, &mut voice, vec![channel.clone()]);
        }
        drop(voice);
        if let Some(notice) = done.notice {
            // Everyone who can view the channel, as for its messages.
            let sessions: Vec<String> = (entries.iter())
                .filter(|(_, e)| e.member.is_some() && e.visible.contains(&channel))
                .map(|(id, _)| id.clone())
                .collect();
            if !sessions.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record: notice,
                    text: false,
                });
            }
        }
        json!({"re":re,"ok":true})
    }

    /// `client.caps`, `client.info`, `share.keyframe` and `share.report`: what
    /// an app can do, which app it is, and how a screen share it watches arrives.
    fn lag_op(&self, entries: &mut HashMap<String, Entry>, id: &str, record: &Value) -> Value {
        let re = &record["id"];
        let refuse =
            |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
        let now = Instant::now();
        if record["op"] == "client.caps" {
            let Some(list) = record["caps"].as_array().filter(|l| l.len() <= MAX_CAPS) else {
                return refuse("invalid", "Say what this app can do.");
            };
            let mut caps = Vec::new();
            for cap in list {
                let Some(cap) = cap
                    .as_str()
                    .filter(|c| !c.is_empty() && c.chars().count() <= MAX_CAP_LENGTH)
                else {
                    return refuse("invalid", "Say what this app can do.");
                };
                if !caps.iter().any(|c| c == cap) {
                    caps.push(cap.to_owned());
                }
            }
            let entry = entries.get_mut(id).expect("current session");
            let red = caps.iter().any(|c| c == "voice.red");
            if entry.caps != caps {
                entry.caps = caps;
                // Once a connection: declaring it again and again buys nothing.
                if entry.knows_webhooks() && !std::mem::replace(&mut entry.declared, true) {
                    self.webhooks_owed.store(true, Ordering::Release);
                }
                self.changed.notify_one();
                // Someone watching together may have taken back what it needs.
                let mut voice = self.voice.lock().expect("voice");
                self.together(entries, &mut voice, Vec::new());
                drop(voice);
                self.settle(entries);
            }
            let _ = self.relay.apply(Command::Caps {
                session: id.to_owned(),
                red,
            });
            return json!({"re":re,"ok":true});
        }
        if record["op"] == "client.info" {
            return match Client::parse(record) {
                Ok(client) => {
                    entries.get_mut(id).expect("current session").client = Some(client);
                    json!({"re":re,"ok":true})
                }
                Err((code, message)) => refuse(code, &message),
            };
        }
        // share.keyframe and share.report, about `userId`'s share.
        let Some(sharer) = record["userId"].as_u64() else {
            return refuse("invalid", "Say whose screen share.");
        };
        let entry = entries.get(id).expect("current session");
        if sharer == entry.user {
            return refuse("invalid", "That's your own screen share.");
        }
        let (viewer, channel) = (entry.user, entry.channel.clone());
        // The sharer's session in the caller's voice channel.
        let to: Vec<String> = match &channel {
            Some(channel) => (entries.iter())
                .filter(|(_, e)| {
                    e.user == sharer && e.member.is_some() && e.channel.as_ref() == Some(channel)
                })
                .map(|(id, _)| id.clone())
                .collect(),
            None => Vec::new(),
        };
        let (Some(channel), false) = (channel, to.is_empty()) else {
            return refuse("not_found", "That person isn't in your channel.");
        };
        let mut feedback = self.feedback.lock().expect("feedback");
        if record["op"] == "share.keyframe" {
            if let Some(delivery) = feedback.keyframe(id, viewer, sharer, to, now) {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions: delivery.sessions,
                    record: delivery.record,
                    text: false,
                });
            }
        } else {
            let report = crate::feedback::Report::parse(record);
            feedback.report(id, viewer, sharer, &channel, report, now);
        }
        json!({"re":re,"ok":true})
    }

    /// Held keyframe requests, `share.reports` once a second and
    /// `watch.sync` while something plays.
    pub(super) async fn pulse(&self) {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let (mut reported, mut synced) = (Instant::now(), Instant::now());
        let sync_every = watch_sync_every();
        loop {
            tick.tick().await;
            let now = Instant::now();
            let due = self.feedback.lock().expect("feedback").due(now);
            for delivery in due {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions: delivery.sessions,
                    record: delivery.record,
                    text: false,
                });
            }
            if now.duration_since(reported) >= Duration::from_secs(1) {
                reported = now;
                self.report();
            }
            if now.duration_since(synced) >= sync_every {
                synced = now;
                self.sync();
            }
        }
    }

    /// Sends each sharer the reports on their share since last time, with
    /// what the relay could not queue for each viewer.
    fn report(&self) {
        let dropped = self.relay.take_dropped();
        let entries = self.entries.lock().expect("sessions");
        let mut by_user: HashMap<(u64, u64), u32> = HashMap::new();
        for ((session, sharer), count) in dropped {
            if let Some(entry) = entries.get(&session) {
                let total = by_user.entry((entry.user, sharer)).or_default();
                *total = total.saturating_add(count);
            }
        }
        let mut feedback = self.feedback.lock().expect("feedback");
        feedback.forget(|session| entries.contains_key(session));
        for (sharer, channel, record) in feedback.reports(&by_user) {
            let sessions: Vec<String> = (entries.iter())
                .filter(|(_, e)| {
                    e.user == sharer
                        && e.member.is_some()
                        && e.channel.as_deref() == Some(channel.as_str())
                })
                .map(|(id, _)| id.clone())
                .collect();
            if !sessions.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record,
                    text: false,
                });
            }
        }
    }

    /// Tells everyone in each channel where something plays where it is.
    fn sync(&self) {
        let entries = self.entries.lock().expect("sessions");
        let voice = self.voice.lock().expect("voice");
        for (channel, record) in voice.together.syncs(now_ms()) {
            let sessions: Vec<String> = (entries.iter())
                .filter(|(_, e)| e.member.is_some() && e.channel.as_deref() == Some(&channel))
                .map(|(id, _)| id.clone())
                .collect();
            if !sessions.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record,
                    text: false,
                });
            }
        }
    }

    pub(super) async fn monitor(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut polls_checked = Instant::now();
        let mut afk_checked = Instant::now();
        let mut statuses_checked = Instant::now();
        let mut webhooks_checked = Instant::now();
        // Where the last look at the webhooks' channels ended.
        let mut webhooks_after = Value::Null;
        let mut restored = false;
        while !self.invalid.load(Ordering::Acquire) {
            tick.tick().await;
            if self.entries.lock().expect("sessions").is_empty() && !self.security.adopt {
                continue;
            }
            if afk_checked.elapsed() >= crate::afk::every() {
                afk_checked = Instant::now();
                self.afk_sweep().await;
            }
            if statuses_checked.elapsed() >= POLL_CHECK {
                statuses_checked = Instant::now();
                self.expire_statuses();
            }
            // A change seen but not yet read: a write landed in between, or
            // the database was busy.
            let owed = self.security.adopt && self.owed.load(Ordering::Acquire);
            let check = self.security.database.check_policy();
            match tokio::time::timeout(Duration::from_secs(5), check).await {
                Ok(true) if !owed => {}
                Ok(_) if self.security.adopt => self.resync().await,
                _ => {
                    self.invalidate();
                    break;
                }
            }
            // Now and then: attachments nobody sent and threads gone quiet.
            let sweep = {
                let mut swept = self.swept.lock().expect("sweep");
                let due = swept.elapsed() >= sweep_every();
                if due {
                    *swept = Instant::now();
                }
                due
            };
            if sweep {
                let _ = self.internal(None, json!({"op":"sweep"})).await;
                polls_checked = Instant::now();
            } else if polls_checked.elapsed() >= POLL_CHECK {
                polls_checked = Instant::now();
                let _ = self.internal(None, json!({"op":"poll.expire"})).await;
            }
            // The webhook device still lacks a key if nobody answered, or
            // nobody who could was connected: now someone may be.
            let since = webhooks_checked.elapsed();
            let soon = since >= crate::webhook_device::ASK;
            if since >= crate::webhook_device::AGAIN
                || (soon && self.webhooks_owed.load(Ordering::Acquire))
            {
                webhooks_checked = Instant::now();
                self.webhooks_owed.store(false, Ordering::Release);
                let able = (self.entries.lock().expect("sessions").values())
                    .any(|e| e.member.is_some() && e.knows_webhooks());
                if able {
                    let look = json!({"op":"webhook.keys","after":webhooks_after});
                    let mut done = self.internal(None, look).await.unwrap_or_default();
                    webhooks_after = done.remove("next").unwrap_or_default();
                    if !webhooks_after.is_null() {
                        self.webhooks_owed.store(true, Ordering::Release);
                    }
                }
            }
            // Text epochs still owed when the server last stopped.
            if !restored {
                let owed = self.internal(None, json!({"op":"webhook.owed"})).await;
                restored = owed.is_ok();
            }
            self.retell().await;
            // A device asked for a text epoch that stayed silent is passed over.
            let due = {
                let mut voice = self.voice.lock().expect("voice");
                let now = Instant::now();
                let mut due = voice.redispatch || !voice.wanted.is_empty();
                for pending in voice.rekeys.values_mut() {
                    let late = |at: Instant| now.saturating_duration_since(at) >= TEXT_ASK;
                    if pending.since.is_some_and(late) {
                        pending.asked = None;
                        pending.since = None;
                        due = true;
                    }
                }
                due
            };
            if due {
                self.rekey(None).await;
            }
        }
        // A stale service must continue refusing logins until restart.
        std::future::pending::<()>().await;
    }

    /// Reads again what those may see who signed in while a webhook changed,
    /// and tells them what differs.
    async fn retell(&self) {
        let users: HashSet<u64> = (self.entries.lock().expect("sessions").values_mut())
            .filter_map(|e| {
                let owed = e.member.is_some() && std::mem::take(&mut e.outdated);
                owed.then_some(e.user)
            })
            .collect();
        if users.is_empty() {
            return;
        }
        let told = self.internal(None, json!({"op":"webhook.tell","users":users}));
        if told.await.is_err() {
            for entry in self.entries.lock().expect("sessions").values_mut() {
                entry.outdated |= users.contains(&entry.user);
            }
        }
    }

    /// Drops custom statuses whose time has passed, and announces it.
    fn expire_statuses(&self) {
        let now = now_ms() as i64;
        let mut entries = self.entries.lock().expect("sessions");
        let mut ended = false;
        for entry in entries.values_mut() {
            ended |= entry.status.expire(now);
        }
        if ended {
            self.changed.notify_one();
        }
    }

    /// Moves members whose every device has been idle past the AFK channel's
    /// timeout there, as the web panel would, with `AFK timeout` as the actor.
    async fn afk_sweep(&self) {
        let due = {
            let entries = self.entries.lock().expect("sessions");
            let voice = self.voice.lock().expect("voice");
            Self::afk_due(&entries, &voice, Instant::now())
        };
        for (target, afk) in due {
            let request = crate::device::Moderation {
                actor: 0,
                actor_name: crate::afk::ACTOR.to_owned(),
                panel: true,
                target,
                action: crate::device::Action::Move(Some(afk)),
                online: true,
                afk: true,
            };
            let Some(done) = self.security.database.moderate(request) else {
                return;
            };
            // A refusal (they left, or can no longer go there) is left for next time.
            if let Ok(Ok(change)) = done.await {
                self.moderated(change);
            }
        }
    }

    /// Who is due a move to the AFK channel now, and that channel.
    fn afk_due(
        entries: &HashMap<String, Entry>,
        voice: &Voice,
        now: Instant,
    ) -> Vec<(u64, String)> {
        // The AFK channel and its timeout, from any rights that name it.
        let Some((afk, minutes)) = (entries.values())
            .flat_map(|e| e.voice.iter())
            .find_map(|(id, rights)| rights.afk.map(|minutes| (id.clone(), minutes)))
        else {
            return Vec::new();
        };
        let limit = crate::afk::minute().saturating_mul(minutes);
        let mut users: HashMap<u64, Vec<&Entry>> = HashMap::new();
        for e in entries.values().filter(|e| e.member.is_some()) {
            users.entry(e.user).or_default().push(e);
        }
        let mut due = Vec::new();
        for (user, sessions) in users {
            let channel = sessions.iter().find_map(|e| e.channel.as_deref());
            let devices: Vec<crate::afk::Device> = (sessions.iter())
                .map(|e| crate::afk::Device {
                    idle: now.saturating_duration_since(e.status.active.unwrap_or(e.opened)),
                    reports: e.status.reports,
                })
                .collect();
            // Sharing a screen someone watches, or where watch together plays.
            let sharing = channel.is_some_and(|channel| {
                (voice.watches.get(&user))
                    .is_some_and(|w| w.channel == channel && !w.sessions.is_empty())
            });
            let playing = channel.is_some_and(|channel| {
                (voice.together.session(channel)).is_some_and(|s| s.playing)
            });
            let member = crate::afk::Member {
                channel,
                devices: &devices,
                can_join: (sessions.iter())
                    .any(|e| e.voice.get(&afk).is_some_and(|rights| rights.connect)),
                busy: sharing || playing,
            };
            if crate::afk::due(&member, &afk, limit) {
                due.push((user, afk.clone()));
            }
        }
        due.sort_unstable();
        due
    }

    /// Coalesce registration bursts and serialise once for all verified
    /// recipients. Staged sessions are outside all voice rooms.
    /// Everyone online as `presence` describes them, and the sessions told.
    pub(super) fn present(&self) -> (Vec<Value>, Vec<String>) {
        let entries = self.entries.lock().expect("sessions");
        let emojis = self.emojis.read().expect("emojis");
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
                        // Mute and deafen are those of the device in voice,
                        // whatever the others say; in none, the last used.
                        let e = devices
                            .iter()
                            .max_by_key(|d| (d.channel.is_some(), d.status.active))
                            .expect("nonempty");
                        let member = e.member.as_ref().expect("registered");
                        let nickname = member.nickname.as_deref();
                        // From the most recently active device that has one.
                        let status = (devices.iter())
                            .filter_map(|d| Some((d.status.active, d.status.shown(now, &emojis)?)))
                            .max_by_key(|(active, _)| *active)
                            .map(|(_, status)| status);
                        let away=devices.iter().all(|d|d.status.away);
                        let message=if away {devices.iter().find(|d|!d.status.message.is_empty()).map_or("",|d|d.status.message.as_str())} else {""};
                        let channel = devices.iter().find_map(|d| d.channel.as_deref());
                        // What every one of their devices can do.
                        let mut caps: Vec<&String> = (devices[0].caps.iter())
                            .filter(|cap| devices.iter().all(|d| d.caps.contains(cap)))
                            .collect();
                        caps.sort_unstable();
                        let mut member = json!({"id":e.user,"username":e.name,"avatar":e.avatar,"channelId":channel,
                        "muted":e.status.muted,"deafened":e.status.deafened,"serverMuted":member.server_muted,
                        "admin":member.roles.iter().any(|role|role=="admin"),"away":away,
                        "awayMessage":message,"roles":member.roles,"devices":devices.len(),
                        "timeoutUntil":member.timeout_until.filter(|end|*end>now),
                        "recording":devices.iter().any(|d|d.recording.is_some())});
                        if devices.iter().any(|d| d.priority.is_some()) {
                            member["priority"] = true.into();
                        }
                        if !caps.is_empty() {
                            member["caps"] = json!(caps);
                        }
                        if let Some(nickname) = nickname {
                            member["nickname"] = nickname.into();
                        }
                        if e.bot() {
                            member["kind"] = "bot".into();
                        }
                        if let Some(status) = status {
                            member["status"] = status;
                        }
                        member
                    })
                    .collect();
        (members, sessions)
    }

    pub(super) async fn presence(&self) {
        loop {
            self.changed.notified().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (members, sessions) = self.present();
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

    /// Every bot's commands and whether it is connected, for the applications.
    fn command_list(&self, entries: &HashMap<String, Entry>) -> Value {
        let mut bots = self.commands.read().expect("commands").clone();
        for bot in &mut bots {
            let here = |e: &Entry| e.member.is_some() && bot["id"] == e.user;
            bot["connected"] = entries.values().any(here).into();
        }
        json!({"event":"commands","bots":bots})
    }

    /// Tells everyone the bots' commands after a change. One that comes and
    /// goes is told of once a second at most.
    pub(super) async fn follow_commands(&self) {
        loop {
            self.commanded.notified().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            {
                let entries = self.entries.lock().expect("sessions");
                let record = self.command_list(&entries);
                let sessions: Vec<String> = (entries.iter())
                    .filter(|(_, e)| e.member.is_some())
                    .map(|(id, _)| id.clone())
                    .collect();
                if !sessions.is_empty() {
                    let _ = self.relay.apply(Command::Deliver {
                        session: None,
                        sessions,
                        record,
                        text: false,
                    });
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Has everyone told if `user` is a bot with commands.
    fn bot_moved(&self, user: u64) {
        let commands = self.commands.read().expect("commands");
        if commands.iter().any(|bot| bot["id"] == user) {
            self.commanded.notify_one();
        }
    }

    /// How many people are connected. Bots don't count.
    pub(super) fn online(&self) -> usize {
        self.entries
            .lock()
            .expect("sessions")
            .values()
            .filter(|e| e.joined && e.deadline.is_none() && !e.bot())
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
            Err(Error::InviteInvalid) => {
                let body =
                    json!({"ok":false,"error":"invite_invalid","message":crate::invite::INVALID});
                (Code::FORBIDDEN, Bytes::from(body.to_string()))
            }
            Err(Error::WrongBot) => {
                let body =
                    json!({"ok":false,"error":"bad_token","message":"That bot token isn't valid."});
                (Code::UNAUTHORIZED, Bytes::from(body.to_string()))
            }
            Err(Error::SlowDown) => failure(Code::TOO_MANY_REQUESTS, "slow_down"),
            Err(Error::Full) => failure(Code::SERVICE_UNAVAILABLE, "full"),
            Err(Error::Busy | Error::Unavailable | Error::Pass(Refusal::Busy)) => {
                failure(Code::SERVICE_UNAVAILABLE, "unavailable")
            }
            Err(Error::Pass(_)) => failure(Code::UNAUTHORIZED, "bad_pass"),
        }
    }

    /// Asks the database about the invite someone signs in with
    /// (`invite.check`), or counts its use (`invite.use`). Returns the
    /// channel it leads to, null for none.
    async fn invited(&self, op: &str, token: &str, user: u64) -> Result<Value, Error> {
        if !crate::invite::token_like(token) {
            return Err(Error::InviteInvalid);
        }
        let record = json!({"op":op,"token":token,"userId":user});
        match self.internal(None, record).await {
            Ok(mut reply) => Ok(reply.remove("channelId").unwrap_or_default()),
            Err(("invite_invalid", ..)) => Err(Error::InviteInvalid),
            Err(("busy", ..)) => Err(Error::Busy),
            Err(_) => Err(Error::Unavailable),
        }
    }

    /// Asks the database which bot has the token with this hash.
    async fn bot(&self, hash: String) -> Result<Option<crate::pass::Identity>, Error> {
        let record = json!({"op":"bot.check","hash":hash});
        match self.internal(None, record).await {
            Ok(reply) => Ok(crate::bot::identity(&reply["bot"])),
            Err(("busy", ..)) => Err(Error::Busy),
            Err(_) => Err(Error::Unavailable),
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
        let banned = self.security.banned.read().expect("bans").clone();
        let password = self.security.password.read().expect("password").clone();
        let mut keys = self.security.keys.read().expect("keys").clone();
        if let Some(source) = &self.security.source {
            // Old keys still verify; only a pass signed with one not held waits for newer ones.
            #[derive(serde::Deserialize)]
            struct Peek<'a> {
                pass: std::borrow::Cow<'a, str>,
            }
            let peek = serde_json::from_slice::<Peek>(body).ok();
            // Without a pass, as when a bot signs in, no newer key would help.
            let known = |keys: &Keys| peek.as_ref().is_none_or(|peek| keys.knows(&peek.pass));
            keys = source.renew(&self.security.keys, known).await;
        }
        let invites = |token: String,
                       user: u64|
         -> std::pin::Pin<
            Box<dyn Future<Output = Result<bool, Error>> + Send + '_>,
        > {
            Box::pin(async move {
                match self.invited("invite.check", &token, user).await {
                    Ok(_) => Ok(true),
                    Err(Error::InviteInvalid) => Ok(false),
                    Err(error) => Err(error),
                }
            })
        };
        let bots = |hash: String| -> std::pin::Pin<
            Box<dyn Future<Output = Result<Option<crate::pass::Identity>, Error>> + Send + '_>,
        > { Box::pin(self.bot(hash)) };
        let checked = self
            .admission
            .check(
                peer,
                now,
                Policy {
                    keys: &keys,
                    banned: &banned,
                    password_record: password.as_ref().map(|s| s.as_str()),
                    relay_available: self.enabled.load(Ordering::Acquire),
                    invites: Some(&invites),
                    bots: Some(&bots),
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
        let (invite, bot) = (checked.invite.clone(), checked.bot.clone());
        let (session, sender, port, ticket, token) = {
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
            // Bots take nobody's place, and need none.
            if held == 0
                && bot.is_none()
                && entries
                    .values()
                    .filter(|e| !e.bot())
                    .map(|e| e.user)
                    .collect::<HashSet<_>>()
                    .len()
                    >= self.max_users.load(Ordering::Relaxed)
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
            let (session, sender) = (lease.session().to_owned(), lease.sender());
            entries.insert(
                session.clone(),
                Entry {
                    ping: None,
                    token: digest(token.as_bytes()),
                    bot_token: bot.clone(),
                    user,
                    name: name.clone(),
                    avatar,
                    challenge,
                    device,
                    joined: false,
                    saving: false,
                    deadline: Some(at + Duration::from_secs(30)),
                    member: None,
                    status: Default::default(),
                    signing_key: String::new(),
                    channel: None,
                    voice: HashMap::new(),
                    manage: false,
                    overseer: false,
                    seen: HashMap::new(),
                    opened: Instant::now(),
                    visible: HashSet::new(),
                    stats: None,
                    frame_ms: 10,
                    order: 0,
                    lease,
                    wrong: Vec::new(),
                    verifying: false,
                    flight: Arc::new(()),
                    caps: Vec::new(),
                    client: None,
                    recording: None,
                    priority: None,
                    whispers: Default::default(),
                    declared: false,
                    outdated: false,
                },
            );
            (session, sender, port, ticket, token)
        };
        // Counted only now that there is a session, in one step with a last
        // look: of two people arriving for the last use, one is refused.
        let mut channel = Value::Null;
        if let Some(invite) = invite {
            match self.invited("invite.use", &invite, user).await {
                Ok(found) => channel = found,
                Err(error) => {
                    self.entries.lock().expect("sessions").remove(&session);
                    return Err(error);
                }
            }
        }
        // Looked at once more, now that there is a session to end: one with a
        // token replaced or a bot deleted since the first look would live on.
        if let Some(hash) = bot {
            let still = self.bot(hash).await;
            let mut entries = self.entries.lock().expect("sessions");
            let Some(found) = (still.as_ref().ok())
                .and_then(Option::as_ref)
                .filter(|found| found.id == user)
            else {
                entries.remove(&session);
                return Err(still.err().unwrap_or(Error::WrongBot));
            };
            // Renamed before there was a session to rename. One that has another
            // name by now was given it since, by a later change.
            if let Some(entry) = entries.get_mut(&session).filter(|e| e.name == name) {
                entry.name = found.username.clone();
            }
        }
        let payload = Zeroizing::new(
            serde_json::to_vec(&json!({"ok":true,"protocol":2,
            "sender":sender,"port":port,"ticket":ticket.as_str(),"token":token.as_str(),
            "expiresAt":now+120000,"inviteChannel":channel}))
            .map_err(|_| Error::Unavailable)?,
        );
        Ok(Bytes::from_owner(payload))
    }

    /// Once a second: drop sessions that never registered, move stalled
    /// negotiations on and release places nobody came back for.
    pub(super) fn expire(&self) {
        let now = Instant::now();
        self.pictures.sweep();
        let mut entries = self.entries.lock().expect("sessions");
        entries.retain(|_, e| e.deadline.is_none_or(|d| d > now));
        let mut voice = self.voice.lock().expect("voice");
        // Everyone is told how good each other's connection is, when it changes.
        if voice
            .quality
            .0
            .is_none_or(|at| now.saturating_duration_since(at) >= QUALITY)
        {
            let record = Self::quality(&entries);
            let key = record.to_string();
            voice.quality.0 = Some(now);
            let sessions: Vec<String> = (entries.iter())
                .filter(|(_, e)| e.member.is_some())
                .map(|(id, _)| id.clone())
                .collect();
            if key != voice.quality.1 && !sessions.is_empty() {
                voice.quality.1 = key;
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record,
                    text: false,
                });
            }
        }
        voice.seats.retain(|_, (_, until)| *until > now);
        voice
            .strikes
            .retain(|_, (_, until)| *until + STRIKE_MAX > now);
        let mut out = Vec::new();
        let mut told = Vec::new();
        voice.texts.maintain(now, &mut told);
        self.text_tells(told);
        let (stalled, unattributed) = voice.rooms.maintain(now, &mut out);
        let mut left = self.apply(&mut entries, &mut voice, out, now);
        for session in stalled {
            let strike = !unattributed.contains(&session);
            left |= self.eject(&mut entries, &mut voice, &session, strike, now);
        }
        drop(voice);
        if left {
            self.refresh(&mut entries);
        }
    }

    /// What a list of records tells a session, by event name.
    fn sent(events: &[Value]) -> HashMap<String, String> {
        (events.iter())
            .filter_map(|e| Some((e["event"].as_str()?.to_owned(), e.to_string())))
            .collect()
    }

    fn complete(&self, id: &str, re: Value, saved: crate::device::Saved) {
        let seen;
        let mut entries = self.entries.lock().expect("sessions");
        let Some(entry) = entries.get(id) else { return };
        // Why it was refused is told before the connection ends.
        if let Err(Some((code, message))) = &saved {
            let refusal = json!({"re":re,"ok":false,"error":code,"message":message});
            self.tell(id, refusal);
        }
        if let Ok(crate::device::Registered {
            mut events,
            member,
            signing_key,
            voice,
            manage,
            overseer,
            frame_ms,
            devices,
            known,
            visible,
        }) = saved
            && entry.saving
            && {
                seen = Self::sent(&events);
                // Everyone's device keys arrive before the reply, so a client
                // can check a roster as soon as it may join a channel.
                events.push(json!({"event":"devices","devices":devices}));
                events.push(self.command_list(&entries));
                true
            }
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
                // The device reconnected: its place in voice stays for it,
                // and the connection it replaces is told why it ends.
                self.tell(&old, json!({"event":"replaced"}));
                self.drop_entry(&mut entries, &old, true, Gone::Quiet);
            }
            let order = {
                let mut state = self.voice.lock().expect("voice");
                state.registered += 1;
                state.registered
            };
            // Other clients learn the new device's keys before it can appear in a roster.
            let others: Vec<String> = entries
                .iter()
                .filter(|(other, e)| other.as_str() != id && e.member.is_some())
                .map(|(other, _)| other.clone())
                .collect();
            if !others.is_empty() {
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions: others,
                    record: json!({"event":"devices","devices":devices}),
                    text: false,
                });
            }
            if let Some(record) = known {
                // The member list gains them, or shows their new name.
                let sessions: Vec<String> = (entries.iter())
                    .filter(|(other, e)| other.as_str() == id || e.member.is_some())
                    .map(|(other, _)| other.clone())
                    .collect();
                let _ = self.relay.apply(Command::Deliver {
                    session: None,
                    sessions,
                    record,
                    text: false,
                });
            }
            let registered = entries.get_mut(id).expect("current session");
            registered.signing_key = signing_key;
            registered.voice = voice;
            registered.manage = manage;
            registered.frame_ms = frame_ms;
            registered.overseer = overseer;
            registered.visible = visible;
            registered.seen = seen;
            {
                let mut voice = self.voice.lock().expect("voice");
                voice.kicked.remove(&registered.user);
                voice.redispatch = true;
            }
            registered.order = order;
            registered.member = Some(member);
            registered.status.active = Some(Instant::now());
            self.changed.notify_one();
            registered.saving = false;
            registered.deadline = None;
            registered.challenge.clear();
            self.bot_moved(registered.user);
            let quality = Self::quality(&entries);
            self.tell(id, quality);
            // One more reader for the text groups of the channels it can see.
            self.refresh(&mut entries);
            return;
        }
        self.drop_entry(&mut entries, id, false, Gone::Quiet);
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
        // The relay's own measure of the connection, every couple of seconds.
        if event["event"] == "stats" {
            entry.ping = event["record"]["ping"].as_u64();
            if entry.member.is_some() && entry.channel.is_some() {
                let (sent, lost) = (&event["record"]["sent"], &event["record"]["lost"]);
                self.tell(
                    id,
                    json!({"event":"transport.stats","sent":sent,"lost":lost}),
                );
            }
            return;
        }
        if event["event"] == "record"
            && event["text"] == true
            && entry.member.is_some()
            && matches!(
                event["record"]["op"].as_str(),
                Some(
                    "text.prepare"
                        | "text.package"
                        | "text.welcome"
                        | "text.confirm"
                        | "text.reject"
                )
            )
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            let reply = match admitted {
                Ok(()) => self.text_op(&mut entries, id, &event["record"]),
                Err(busy) => busy,
            };
            if !self.tell_text(id, reply) {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        if event["event"] == "record"
            && event["text"] == false
            && entry.member.is_some()
            && matches!(
                event["record"]["op"].as_str(),
                Some(
                    "channel.join"
                        | "channel.leave"
                        | "share.watch"
                        | "watch.add"
                        | "watch.join"
                        | "watch.leave"
                        | "watch.play"
                        | "watch.pause"
                        | "watch.seek"
                        | "watch.skip"
                        | "watch.ended"
                        | "watch.remove"
                        | "watch.move"
                        | "watch.handover"
                        | "watch.take"
                        | "watch.stop"
                        | "voice.package"
                        | "voice.welcome"
                        | "voice.confirm"
                        | "voice.reject"
                        | "voice.priority"
                        | "whisper.targets"
                        | "whisper.open"
                        | "whisper.close"
                )
            )
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            let reply = match admitted.map(|()| self.voice_op(&mut entries, id, &event["record"])) {
                Ok(Ok(reply)) => reply,
                Ok(Err(verify)) => {
                    drop(entries);
                    self.check_password(id, event["record"].clone(), verify);
                    return;
                }
                Err(busy) => busy,
            };
            let opened = event["record"]["op"] == "whisper.open" && reply["ok"] == true;
            if !self.tell(id, reply) {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            } else if opened {
                // Whoever came since the targets were asked for is told of
                // once the app knows the whisper's id.
                self.settle(&mut entries);
            }
            return;
        }
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        if event["event"] == "record"
            && event["text"] == false
            && entry.member.is_some()
            && matches!(
                event["record"]["op"].as_str(),
                Some(
                    "member.kick" | "member.ban" | "member.mute" | "member.timeout" | "member.move"
                )
            )
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            let reply = match admitted {
                Ok(()) => self.moderate(&entries, id, &event["record"]),
                Err(busy) => Some(busy),
            };
            if reply.is_some_and(|reply| !self.tell(id, reply)) {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        if event["event"] == "record"
            && event["text"] == false
            && entry.member.is_some()
            && matches!(
                event["record"]["op"].as_str(),
                Some("client.caps" | "client.info" | "share.keyframe" | "share.report")
            )
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            let reply = match admitted {
                Ok(()) => self.lag_op(&mut entries, id, &event["record"]),
                Err(busy) => busy,
            };
            if !self.tell(id, reply) {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        if event["event"] == "record"
            && event["text"] == false
            && entry.member.is_some()
            && matches!(
                event["record"]["op"].as_str(),
                Some("stats.report" | "member.info")
            )
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            let reply = match admitted {
                Ok(()) => self.inform(&mut entries, id, &event["record"]),
                Err(busy) => busy,
            };
            if !self.tell(id, reply) {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        // Requests named `text.` travel on the text stream, and are answered there.
        let text = event["text"] == true;
        if event["event"] == "record"
            && entry.member.is_some()
            && (event["record"]["op"].as_str())
                .is_some_and(|op| crate::admin::handles(op) && op.starts_with("text.") == text)
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            if admitted.is_ok() && event["record"]["op"] == "text.send" {
                // Sending a message counts as activity.
                entry.status.active = Some(Instant::now());
            }
            let reply = match admitted {
                Ok(()) => self.administer(&entries, id, &event["record"]),
                Err(busy) => Some(busy),
            };
            let told = |reply| match text {
                true => self.tell_text(id, reply),
                false => self.tell(id, reply),
            };
            if reply.is_some_and(|reply| !told(reply)) {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        // Whether a voice.state asks to record, and what stands in its way.
        let wanted = (event["record"]["op"] == "voice.state")
            .then(|| event["record"]["recording"].as_bool())
            .flatten();
        let veto = (wanted == Some(true))
            .then(|| self.may_record(&entries, id, &event["record"]["id"]))
            .flatten();
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
        if event["event"] == "record"
            && event["text"] == false
            && entry.member.is_some()
            && let timeout = entry.member.as_ref().and_then(|m| m.timeout_until)
            && let Some(reply) = entry.status.handle(&event["record"], veto, timeout)
        {
            let state = reply["ok"] == true && event["record"]["op"] == "voice.state";
            if state {
                match wanted {
                    Some(true) => self.start_recording(entry),
                    Some(false) => self.stop_recording(entry, ""),
                    _ => {}
                }
                self.changed.notify_one();
            }
            let sent = self.tell(id, reply);
            if state {
                // Mute and deafen close the microphone at the relay too.
                self.refresh(&mut entries);
            }
            if !sent {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        let Some(entry) = entries.get_mut(id) else {
            return;
        };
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
                token: entry.bot_token.clone(),
            };
            let reserved: HashSet<_> = entries
                .values()
                .filter(|e| e.user == user && (e.deadline.is_none() || e.saving))
                .map(|e| e.device.as_str())
                .collect();
            if valid_id
                && record["op"] == "device.register"
                && (reserved.contains(device.as_str()) || reserved.len() < 5)
            {
                let Some(done) = self.security.database.submit(request) else {
                    // A full queue is answered, and the app may try again
                    // before its deadline, within the request budget.
                    let entry = entries.get_mut(id).expect("current session");
                    let busy = json!({"re":record["id"],"ok":false,"error":"busy",
                        "message":"The server is busy. Try again.","retryAfter":1});
                    if matches!(entry.status.admitted(record), Some(Ok(())))
                        && self
                            .relay
                            .apply(Command::Deliver {
                                session: Some(id.to_owned()),
                                sessions: vec![],
                                record: busy,
                                text: false,
                            })
                            .is_ok()
                    {
                        return;
                    }
                    entries.remove(id);
                    return;
                };
                entries.get_mut(id).expect("current session").saving = true;
                let owner = self.clone();
                let id = id.to_owned();
                let re = record["id"].clone();
                tokio::spawn(async move {
                    owner.complete(&id, re, done.await.unwrap_or(Err(None)));
                });
                return;
            }
            // A sixth device at once is told why before it is closed.
            if valid_id
                && record["op"] == "device.register"
                && !reserved.contains(device.as_str())
                && reserved.len() >= 5
            {
                let message =
                    "You can be connected from up to 5 devices at once. Disconnect one first.";
                for record in [
                    json!({"event":"too_many_devices","max":5,"message":message}),
                    json!({"re":record["id"],"ok":false,"error":"too_many_devices","message":message}),
                ] {
                    let _ = self.relay.apply(Command::Deliver {
                        session: Some(id.to_owned()),
                        sessions: vec![],
                        record,
                        text: false,
                    });
                }
            }
            entries.remove(id);
            return;
        }
        // A well-formed request this server doesn't handle, or on the wrong
        // stream, is answered and the connection kept; it still spends the
        // request budget. One without a usable id still ends it below.
        if event["event"] == "record"
            && entry.member.is_some()
            && event["record"]["op"].is_string()
            && let Some(admitted) = entry.status.admitted(&event["record"])
        {
            let text = event["text"] == true;
            let re = &event["record"]["id"];
            let reply = match admitted {
                Ok(()) => json!({"re":re,"ok":false,"error":"unknown_op",
                    "message":"This server doesn't know that request."}),
                Err(busy) => busy,
            };
            let told = match text {
                true => self.tell_text(id, reply),
                false => self.tell(id, reply),
            };
            if !told {
                self.drop_entry(&mut entries, id, true, Gone::Lost);
            }
            return;
        }
        match event["event"].as_str() {
            Some("joined") if !entry.joined => {
                // The 1.0 client enumerates these protocol 2 lists before proof.
                // Only registration may populate them.
                let mut hello = json!({"event":"hello","protocol":2,"challenge":entry.challenge,
                    "server":*self.server.read().expect("server"),"features":crate::discovery::FEATURES,
                    "channels":[],"members":[],"devices":[],
                    "me":{"id":entry.user,"username":entry.name,"avatar":entry.avatar}});
                if entry.bot() {
                    hello["me"]["kind"] = "bot".into();
                }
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
        // The connection ended or broke the protocol. Its place in a
        // channel is kept for a while in case it dropped.
        let gone = match (event["event"].as_str(), event["cause"].as_str()) {
            (Some("left"), Some("closed")) => Gone::Closed,
            _ => Gone::Lost,
        };
        self.drop_entry(&mut entries, id, true, gone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_epoch_wanted_is_kept_until_the_database_has_looked() {
        let some = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        let mut wanted = Wanted::default();
        wanted.add(None);
        assert!(wanted.is_empty() && wanted.requested().is_none());
        // A look that comes to nothing settles nothing.
        wanted.add(Some(Some(some(&["a"]))));
        let first = wanted.asked;
        assert_eq!(wanted.requested(), Some(Some(some(&["a"]))));
        assert_eq!(wanted.requested(), Some(Some(some(&["a"]))));
        // Asked for while the database looks: still wanted afterwards.
        wanted.add(Some(Some(some(&["b"]))));
        assert_eq!(wanted.settle(first, some(&["a"])), ["a"]);
        assert_eq!(wanted.requested(), Some(Some(some(&["b"]))));
        // A second look at the same finds nothing left to do.
        assert!(wanted.settle(first, some(&["a"])).is_empty());
        // Every channel, after a ban, takes the named ones along.
        wanted.add(Some(None));
        assert_eq!(wanted.requested(), Some(None));
        let all = wanted.asked;
        assert_eq!(wanted.settle(all, some(&["a", "b", "c"])).len(), 3);
        assert!(wanted.is_empty());
    }

    #[test]
    fn the_address_for_invites_is_told_only_when_there_is_one() {
        let mut server = json!({"name":"The Den"});
        set_address(&mut server, &Value::Null, 9987);
        assert_eq!(server, json!({"name":"The Den"}));
        set_address(
            &mut server,
            &json!({"host":"voice.example.org","port":null}),
            9987,
        );
        assert_eq!(
            server,
            json!({"name":"The Den","address":{"host":"voice.example.org","port":9987}})
        );
        // A port forwarded from another one outside.
        set_address(
            &mut server,
            &json!({"host":"203.0.113.7","port":9000}),
            9987,
        );
        assert_eq!(server["address"], json!({"host":"203.0.113.7","port":9000}));
        set_address(&mut server, &Value::Null, 9987);
        assert_eq!(server, json!({"name":"The Den"}));
    }

    #[tokio::test]
    async fn a_change_whose_reading_broke_off_is_read_later() {
        let (dir, db) = crate::admin::tests::server();
        let (info, security) = super::super::discovery::snapshot(
            &dir.join("voice.db"),
            Some(crate::pass::Keys::none()),
        )
        .unwrap();
        let mut security = security.unwrap();
        security.adopt = true;
        let (cert, key) = crate::certificate::make_self_signed(&[]).unwrap();
        let bind = "127.0.0.1:0".parse().unwrap();
        let (relay, _events) = Relay::bind(invid_relay::Setup { bind, cert, key }).unwrap();
        let sessions = Sessions::new(security, &info, Arc::new(relay));
        let mut port = sessions.integrations.subscribe();
        db.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES ('integrationsPort','9443')",
            [],
        )
        .unwrap();
        // Whoever made the server read it hangs up once it is adopted, and
        // from then on the database looks unchanged. Someone writing keeps it
        // from being read before that, however fast the database's thread is.
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        {
            let mut read = std::pin::pin!(sessions.resync());
            let begun = std::future::poll_fn(|cx| {
                let _ = read.as_mut().poll(cx);
                std::task::Poll::Ready(())
            });
            begun.await;
        }
        db.execute_batch("ROLLBACK").unwrap();
        assert!(sessions.security.database.check_policy().await);
        assert_eq!(*port.borrow(), 0);
        let read = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::select! {
                () = sessions.monitor() => panic!("the sessions ended"),
                moved = port.wait_for(|port| *port == 9443) => { moved.unwrap(); }
            }
        });
        read.await.expect("the port as it was set");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_app_says_its_version_and_system_or_is_refused() {
        let parse = |version: Value, os: Value| {
            Client::parse(&json!({"op":"client.info","version":version,"os":os}))
                .map(|c| (c.version, c.os))
                .map_err(|(code, _)| code)
        };
        let good = |version: &str, os: &str| Ok((version.to_owned(), os.to_owned()));
        assert_eq!(
            parse(json!("1.13.0"), json!("Windows 11 24H2")),
            good("1.13.0", "Windows 11 24H2")
        );
        let (version, os) = ("1".repeat(32), "x".repeat(64));
        assert_eq!(parse(json!(version), json!(os)), good(&version, &os));
        // Cleaned as a name is.
        assert_eq!(
            parse(json!(" 1.13\n.0\u{202e}"), json!("Deb\u{0}ian\t13 ")),
            good("1.13.0", "Debian13")
        );
        for bad in [
            Value::Null,
            json!(""),
            json!("  "),
            json!("\n\u{200b}"),
            json!(1.13),
            json!(true),
            json!(["1"]),
            json!({"a":"1"}),
            json!("x".repeat(65)),
        ] {
            assert_eq!(parse(bad.clone(), json!("Linux")), Err("invalid"), "{bad}");
            assert_eq!(parse(json!("1.13.0"), bad.clone()), Err("invalid"), "{bad}");
        }
        assert_eq!(parse(json!("1".repeat(33)), json!("Linux")), Err("invalid"));
        assert!(Client::parse(&json!({"version":"1.13.0"})).is_err());
        assert!(Client::parse(&json!({"os":"Linux"})).is_err());
    }

    #[test]
    fn a_session_has_at_most_sixteen_hub_requests_waiting() {
        let flight = Arc::new(());
        let mut held: Vec<_> = (0..IN_FLIGHT).map(|_| hold(&flight).unwrap()).collect();
        assert_eq!(IN_FLIGHT, 16);
        assert!(hold(&flight).is_none());
        let refused = too_many(&json!(7));
        assert_eq!(
            (refused["re"].clone(), refused["error"].clone()),
            (json!(7), json!("busy"))
        );
        assert_eq!(refused["retryAfter"], 1);
        // An answer frees its place.
        held.pop();
        let again = hold(&flight);
        assert!(again.is_some() && hold(&flight).is_none());
    }

    #[test]
    fn the_wait_for_another_start_counts_from_the_oldest_in_the_window() {
        let (start, second) = (Instant::now(), Duration::from_secs(1));
        let mut recent = Vec::new();
        for n in 0..RECORD_BURST as u32 {
            let now = start + n * second;
            assert_eq!(
                too_soon(&mut recent, RECORD_BURST, RECORD_WINDOW, now),
                None
            );
            recent.push(now);
        }
        let mut wait = |after| too_soon(&mut recent, RECORD_BURST, RECORD_WINDOW, start + after);
        assert_eq!(wait(10 * second), Some(50_000));
        assert_eq!(wait(RECORD_WINDOW), None);
        // One is past the window; the next to go is a second behind it.
        recent.push(start + RECORD_WINDOW);
        let now = start + RECORD_WINDOW;
        assert_eq!(
            too_soon(&mut recent, RECORD_BURST, RECORD_WINDOW, now),
            Some(1000)
        );
    }
}
