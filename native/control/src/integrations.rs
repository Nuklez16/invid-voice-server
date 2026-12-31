//! The integrations port: where programs outside post to webhooks. It is off
//! until the operator gives it a port, and listens apart from the port apps
//! connect on, because it takes the ordinary TLS 1.3 those programs speak. It
//! answers `POST /api/webhooks/{id}/{token}` and nothing else.
use crate::{
    log,
    sessions::Sessions,
    webhook_device::{Post, Unposted},
    webhook_payload::Payload,
};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Body, Bytes, Incoming},
    header,
    http::request::Parts,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// Connections open at once, and how many of them from one address; more are
/// closed as they come.
const CONNECTIONS: usize = 64;
const EACH: usize = 8;
/// How many of those the database works for at once. Its queue is short and
/// everyone's, so what comes in here must not fill it.
const WORKING: usize = 4;
/// The largest body read.
const BODY: usize = 65_536;
/// How much of a body that is refused is read away, so that the answer
/// arrives: closing on unread data can destroy it.
const DRAIN: usize = 1 << 20;
/// For a TLS handshake or a request's headers, for a body, and for all of it.
const STEP: Duration = Duration::from_secs(5);
const READ: Duration = Duration::from_secs(10);
const WHOLE: Duration = Duration::from_secs(30);
/// Different wrong ids and tokens from one address in ten minutes, and how many
/// addresses they are remembered for.
const FAILURES: usize = 20;
const REMEMBERED: Duration = Duration::from_secs(600);
const SOURCES: usize = 4096;
/// Posts to one webhook in each window.
const BURST: u32 = 5;
const WINDOW: Duration = Duration::from_secs(2);
/// Webhooks whose windows are kept; a server has at most 500.
const BUCKETS: usize = 1024;
/// How soon a port that could not be opened is tried again.
const RETRY: Duration = Duration::from_secs(30);

type Reply = Response<Full<Bytes>>;

/// The port posts are taken on, 0 while that is off.
pub(super) fn port(db: &Connection) -> rusqlite::Result<u16> {
    Ok(crate::store::setting(db, "integrationsPort")?
        .parse()
        .unwrap_or(0))
}

/// The port as it is set, which can change while the server runs, and what
/// kept it from being opened, empty when nothing did.
#[derive(Default)]
pub(super) struct Door {
    port: watch::Sender<u16>,
    problem: Mutex<String>,
}

impl Door {
    pub fn move_to(&self, port: u16) {
        self.port
            .send_if_modified(|now| std::mem::replace(now, port) != port);
    }

    pub fn problem(&self) -> String {
        self.problem.lock().expect("integrations").clone()
    }

    /// Follows the port as it changes.
    pub fn subscribe(&self) -> watch::Receiver<u16> {
        self.port.subscribe()
    }

    /// Whether posts are taken on `port` now.
    fn is_at(&self, port: u16) -> bool {
        *self.port.borrow() == port
    }

    fn set_problem(&self, problem: String) {
        *self.problem.lock().expect("integrations") = problem;
    }
}

/// Listens on whichever port is set, and moves when it changes. Never ends.
pub(super) async fn run(
    sessions: Arc<Sessions>,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    listen: impl Fn(u16) -> io::Result<TcpListener>,
) {
    let desk = Arc::new(Desk::new(sessions.clone()));
    let door = &sessions.integrations;
    let mut wanted = door.subscribe();
    loop {
        let port = *wanted.borrow_and_update();
        if port == 0 {
            door.set_problem(String::new());
            let _ = wanted.changed().await;
            continue;
        }
        match listen(port) {
            Ok(listener) => {
                door.set_problem(String::new());
                log::info("server", format!("Webhooks are taken on port {port} (TLS)"));
                tokio::select! {
                    () = serve(&desk, &acceptor, &listener, port) => {}
                    _ = wanted.changed() => {}
                }
                log::info("server", format!("Port {port} is closed to webhooks"));
            }
            Err(problem) => {
                let problem = format!("The webhook port {port} could not be opened: {problem}");
                if door.problem() != problem {
                    log::error("server", problem.clone());
                    door.set_problem(problem);
                }
                let _ = timeout(RETRY, wanted.changed()).await;
            }
        }
    }
}

async fn serve(
    desk: &Arc<Desk>,
    acceptor: &RwLock<TlsAcceptor>,
    listener: &TcpListener,
    port: u16,
) {
    loop {
        // A connection that fails before it is accepted is the peer's problem.
        let Ok((socket, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        // Refused before the handshake, which costs more than all the rest.
        let came = Came {
            from: source(peer.ip()),
            to: port,
            at: socket.local_addr().ok().map(|at| at.ip()),
        };
        let Some(place) = desk.place(came.from) else {
            continue;
        };
        let tls = acceptor.read().expect("tls").clone();
        let desk = desk.clone();
        tokio::spawn(async move {
            let _place = place;
            let Ok(Ok(stream)) = timeout(STEP, tls.accept(socket)).await else {
                return;
            };
            let conn = http1::Builder::new()
                .keep_alive(false)
                .max_headers(64)
                .max_buf_size(16384)
                .timer(TokioTimer::new())
                .header_read_timeout(STEP)
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |request| {
                        let desk = desk.clone();
                        async move { Ok::<_, Infallible>(desk.answer(request, came).await) }
                    }),
                );
            let _ = timeout(WHOLE, conn).await;
        });
    }
}

/// The address a connection came from, as `source` has it, and the port and
/// address it came to.
#[derive(Clone, Copy)]
struct Came {
    from: IpAddr,
    to: u16,
    at: Option<IpAddr>,
}

/// The address in a request's `Host`, when that isn't a name.
fn named(headers: &HeaderMap) -> Option<IpAddr> {
    let host = headers.get(header::HOST)?.to_str().ok()?.trim();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let at = host.parse::<SocketAddr>().map(|at| at.ip());
    at.or_else(|_| bare.parse()).ok()
}

/// Whom failures and connections are counted for: an IPv4 address, or the network of an IPv6
/// one (/64), whose every address its owner has.
pub(crate) fn source(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        ip => ip,
    }
}

/// An id and token that were wrong.
struct Wrong {
    at: Instant,
    webhook: u64,
    hash: String,
}

impl Wrong {
    fn fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < REMEMBERED
    }
}

/// What was wrong lately, by the address it came from, the oldest first. Apart
/// from sign-in's count, so that a program with an old address can't lock out
/// people signing in from the same network.
#[derive(Default)]
struct Wrongs(HashMap<IpAddr, Vec<Wrong>>);

/// The addresses whose shutting out the log has, and until when that lasts.
#[derive(Default)]
struct Noted(HashMap<IpAddr, Instant>);

impl Noted {
    /// Whether to write down that `from` is shut out for `wait` more: once
    /// each time it is, however many connections it tries.
    fn first(&mut self, from: IpAddr, wait: Duration, now: Instant) -> bool {
        if self.0.get(&from).is_some_and(|until| *until > now) {
            return false;
        }
        self.0.retain(|_, until| *until > now);
        if self.0.len() >= SOURCES {
            return false;
        }
        self.0.insert(from, now + wait);
        true
    }
}

impl Wrongs {
    /// How long an address that is shut out has to wait.
    fn wait(&self, from: IpAddr, now: Instant) -> Option<Duration> {
        let mut fresh = (self.0.get(&from)?.iter()).filter(|wrong| wrong.fresh(now));
        let oldest = fresh.next()?;
        (fresh.count() + 1 >= FAILURES)
            .then(|| (oldest.at + REMEMBERED).saturating_duration_since(now))
    }

    /// Whether this address was told already that these are wrong. They stay
    /// wrong: ids are never used again, and tokens are random.
    fn has(&self, from: IpAddr, webhook: u64, hash: &str, now: Instant) -> bool {
        (self.0.get(&from).into_iter().flatten())
            .any(|wrong| wrong.fresh(now) && wrong.webhook == webhook && wrong.hash == hash)
    }

    /// Counts these once, however often they come: a program left with an old
    /// address must not shut out the others on its network.
    fn note(&mut self, from: IpAddr, webhook: u64, hash: &str, now: Instant) {
        if self.0.len() >= SOURCES && !self.0.contains_key(&from) {
            self.0
                .retain(|_, wrongs| wrongs.iter().any(|wrong| wrong.fresh(now)));
            // Someone with many addresses filled it: whoever did least is forgotten.
            if self.0.len() >= SOURCES {
                let least = (self.0.iter())
                    .min_by_key(|(_, wrongs)| (wrongs.len(), wrongs.last().map(|wrong| wrong.at)))
                    .map(|(from, _)| *from);
                least.map(|from| self.0.remove(&from));
            }
        }
        if self.has(from, webhook, hash, now) {
            return;
        }
        let wrongs = self.0.entry(from).or_default();
        wrongs.retain(|wrong| wrong.fresh(now));
        if wrongs.len() < FAILURES {
            wrongs.push(Wrong {
                at: now,
                webhook,
                hash: hash.to_owned(),
            });
        }
    }
}

/// How far a webhook is through its window.
struct Window {
    began: Instant,
    used: u32,
}

/// What a post left of its webhook's window.
#[derive(Debug, PartialEq, Clone, Copy)]
struct Pace {
    /// Whether this one still fits.
    fits: bool,
    left: u32,
    /// Until the window is over.
    reset: Duration,
}

#[derive(Default)]
struct Buckets(HashMap<u64, Window>);

impl Buckets {
    fn take(&mut self, webhook: u64, now: Instant) -> Pace {
        let past = |window: &Window| now.saturating_duration_since(window.began) >= WINDOW;
        if self.0.len() >= BUCKETS && !self.0.contains_key(&webhook) {
            self.0.retain(|_, window| !past(window));
            if self.0.len() >= BUCKETS {
                return Pace {
                    fits: false,
                    left: 0,
                    reset: WINDOW,
                };
            }
        }
        let fresh = || Window {
            began: now,
            used: 0,
        };
        let window = self.0.entry(webhook).or_insert_with(fresh);
        if past(window) {
            *window = fresh();
        }
        let fits = window.used < BURST;
        window.used += u32::from(fits);
        Pace {
            fits,
            left: BURST - window.used,
            reset: (window.began + WINDOW).saturating_duration_since(now),
        }
    }
}

impl Pace {
    /// Seconds until the window is over, to the millisecond and never 0.
    fn seconds(self) -> f64 {
        self.reset.as_millis().max(1) as f64 / 1000.0
    }

    /// Discord's headers, which its libraries pace themselves by.
    fn note(self, reply: &mut Reply) {
        let headers = reply.headers_mut();
        headers.insert("X-RateLimit-Limit", BURST.into());
        headers.insert("X-RateLimit-Remaining", self.left.into());
        let after = format!("{:.3}", self.seconds());
        headers.insert(
            "X-RateLimit-Reset-After",
            after.parse().expect("a number is a header"),
        );
    }
}

fn send(status: StatusCode, body: &Value) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("fixed valid headers")
}

/// A refusal as Discord words one, which programs made for it can show.
fn refuse(status: StatusCode, code: u32, message: &str) -> Reply {
    send(status, &json!({"message":message,"code":code}))
}

/// `reply`, with the whole seconds to wait before another try.
fn later(mut reply: Reply, seconds: u64) -> Reply {
    (reply.headers_mut()).insert(header::RETRY_AFTER, seconds.max(1).into());
    reply
}

fn limited(wait: f64) -> Reply {
    let body = json!({"message":"You are being rate limited.","retry_after":wait,"global":false});
    later(
        send(StatusCode::TOO_MANY_REQUESTS, &body),
        wait.ceil() as u64,
    )
}

/// The same for an id that is nobody's, so ids can't be tried out.
fn wrong_token() -> Reply {
    refuse(StatusCode::UNAUTHORIZED, 50027, "Invalid Webhook Token")
}

/// Why no post that came to `port` is taken now, if none is.
fn closed(sessions: &Sessions, port: u16) -> Option<Reply> {
    let message = if !sessions.enabled() {
        "This server is stopped."
    } else if !sessions.integrations.is_at(port) {
        "This server no longer takes webhooks on this port."
    } else {
        return None;
    };
    let reply = refuse(StatusCode::SERVICE_UNAVAILABLE, 0, message);
    Some(later(reply, 30))
}

/// What a step that broke off is answered with.
fn broken() -> Unposted {
    Unposted::Unavailable("The server ran into a problem.".into())
}

fn unposted(why: Unposted) -> Reply {
    use StatusCode as Is;
    match why {
        Unposted::NoKey => {
            let message = "This channel's key hasn't reached the server yet. Someone who can see the channel has to connect with an up-to-date app first. Try again later.";
            later(refuse(Is::SERVICE_UNAVAILABLE, 0, message), 30)
        }
        // Discord answers 400 for what is too long; 413 is for the body.
        Unposted::TooLarge => refuse(
            Is::BAD_REQUEST,
            50035,
            "That message is too long: with its embeds it must fit in 12 KB.",
        ),
        Unposted::WrongToken => wrong_token(),
        Unposted::Gone => refuse(Is::NOT_FOUND, 10015, "Unknown Webhook"),
        Unposted::Invalid(message) => refuse(Is::BAD_REQUEST, 50035, &message),
        Unposted::Unavailable(message) => later(refuse(Is::SERVICE_UNAVAILABLE, 0, &message), 5),
    }
}

/// The message as `?wait=true` answers it: the least of Discord's message
/// object. Nothing that is sealed goes back to who posted it.
fn posted(message: &Value) -> Value {
    let id = |value: &Value| match value {
        Value::Number(id) => id.to_string(),
        other => other.as_str().unwrap_or("").to_owned(),
    };
    json!({
        "id":id(&message["id"]),
        "type":0,
        "channel_id":id(&message["channelId"]),
        "webhook_id":id(&message["author"]["id"]),
        "timestamp":log::stamp(message["createdAt"].as_u64().unwrap_or(0)),
    })
}

/// The id and token in a webhook's address. An id that is not a number is
/// nobody's, and is refused like any wrong one. So is one not written as this
/// server writes them, so that a webhook has one address only.
fn address(path: &str) -> Option<(u64, &str)> {
    let (id, token) = path.strip_prefix("/api/webhooks/")?.split_once('/')?;
    let whole = !id.is_empty() && !token.is_empty() && !token.contains('/');
    let number = |id: &str| id.parse().ok().filter(|n: &u64| n.to_string() == id);
    whole.then(|| (number(id).unwrap_or(0), token))
}

/// Whether the query asks for the message (`wait=true`).
fn waits(query: Option<&str>) -> bool {
    (query.unwrap_or("").split('&'))
        .any(|part| matches!(part, "wait=true" | "wait=True" | "wait=1"))
}

/// Whether the query names a thread to post in.
fn threaded(query: Option<&str>) -> bool {
    (query.unwrap_or("").split('&'))
        .any(|part| (part.strip_prefix("thread_id=")).is_some_and(|id| !id.is_empty()))
}

/// The media type of the body, without its parameters.
fn kind(headers: &HeaderMap) -> String {
    let kind = headers.get(header::CONTENT_TYPE);
    let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or("");
    (kind.split(';').next().unwrap_or("").trim()).to_ascii_lowercase()
}

fn too_large() -> Reply {
    refuse(
        StatusCode::PAYLOAD_TOO_LARGE,
        40005,
        "Request entity too large: a post can be up to 64 KB.",
    )
}

/// A request's body, and whether anything of it is on its way. Who waits to be
/// told to go on (`Expect`) sends nothing before it is first read.
struct Sent {
    body: Incoming,
    coming: bool,
}

async fn read(Sent { body, coming }: &mut Sent) -> Result<Vec<u8>, Reply> {
    *coming = true;
    let all = async {
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame =
                frame.map_err(|_| refuse(StatusCode::BAD_REQUEST, 0, "The body was cut short."))?;
            let data = frame.into_data().unwrap_or_default();
            if data.len() > BODY - bytes.len() {
                return Err(too_large());
            }
            bytes.extend_from_slice(&data);
        }
        Ok(bytes)
    };
    timeout(READ, all).await.unwrap_or_else(|_| {
        Err(refuse(
            StatusCode::REQUEST_TIMEOUT,
            0,
            "The body took too long to arrive.",
        ))
    })
}

async fn drain(body: &mut Incoming) {
    let rest = async {
        let mut read = 0;
        while let Some(Ok(frame)) = body.frame().await {
            read += frame.data_ref().map_or(0, Bytes::len);
            if read > DRAIN {
                break;
            }
        }
    };
    let _ = timeout(Duration::from_secs(2), rest).await;
}

/// What answers on the integrations port, and what it remembers of who asked.
struct Desk {
    sessions: Arc<Sessions>,
    /// How many connections are open from each address.
    connections: Mutex<HashMap<IpAddr, usize>>,
    working: Arc<Semaphore>,
    wrongs: Mutex<Wrongs>,
    noted: Mutex<Noted>,
    buckets: Mutex<Buckets>,
}

/// One of the connections that may be open, for as long as it is held.
struct Place {
    desk: Arc<Desk>,
    from: IpAddr,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.desk.connections.lock().expect("connections");
        if let Some(count) = open.get_mut(&self.from) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.from);
            }
        }
    }
}

impl Desk {
    fn new(sessions: Arc<Sessions>) -> Self {
        Self {
            sessions,
            connections: Mutex::default(),
            working: Arc::new(Semaphore::new(WORKING)),
            wrongs: Mutex::default(),
            noted: Mutex::default(),
            buckets: Mutex::default(),
        }
    }

    /// Room for a connection from `from`, unless it is shut out or there is none.
    fn place(self: &Arc<Self>, from: IpAddr) -> Option<Place> {
        let now = Instant::now();
        let wait = (self.wrongs.lock().expect("wrongs")).wait(from, now);
        if let Some(wait) = wait {
            if (self.noted.lock().expect("noted")).first(from, wait, now) {
                let minutes = wait.as_secs().div_ceil(60);
                log::warn(
                    "server",
                    format!(
                        "{from} is shut out of the webhook port for up to {minutes} min after {FAILURES} wrong webhook addresses: its connections are closed"
                    ),
                );
            }
            return None;
        }
        let mut open = self.connections.lock().expect("connections");
        let mine = open.get(&from).copied().unwrap_or(0);
        if mine >= EACH || open.values().sum::<usize>() >= CONNECTIONS {
            return None;
        }
        open.insert(from, mine + 1);
        Some(Place {
            desk: self.clone(),
            from,
        })
    }

    async fn answer(self: &Arc<Self>, request: Request<Incoming>, came: Came) -> Reply {
        let (parts, body) = request.into_parts();
        let coming = !parts.headers.contains_key(header::EXPECT);
        let mut sent = Sent { body, coming };
        let reply = self.route(&parts, &mut sent, came).await;
        if sent.coming && !sent.body.is_end_stream() {
            drain(&mut sent.body).await;
        }
        reply
    }

    async fn route(self: &Arc<Self>, parts: &Parts, sent: &mut Sent, came: Came) -> Reply {
        let Some((id, token)) = address(parts.uri.path()) else {
            return refuse(StatusCode::NOT_FOUND, 0, "404: Not Found");
        };
        if parts.method != Method::POST {
            let message = "405: Method Not Allowed";
            let mut reply = refuse(StatusCode::METHOD_NOT_ALLOWED, 0, message);
            let allowed = header::HeaderValue::from_static("POST");
            reply.headers_mut().insert(header::ALLOW, allowed);
            return reply;
        }
        if let Some(refused) = closed(&self.sessions, came.to) {
            return refused;
        }
        let hash = crate::webhook::hashed(token);
        if let Err(refused) = self.admit(id, &hash, came.from).await {
            return refused;
        }
        let pace = (self.buckets.lock().expect("buckets")).take(id, Instant::now());
        let mut reply = match pace.fits {
            true => self.take((id, &hash), parts, sent, came).await,
            false => limited(pace.seconds()),
        };
        if reply.status() == StatusCode::UNAUTHORIZED {
            // Replaced after it was checked: as if it had been wrong at once.
            (self.wrongs.lock().expect("wrongs")).note(came.from, id, &hash, Instant::now());
            return reply;
        }
        pace.note(&mut reply);
        reply
    }

    /// Checks the token. Wrong ones count against the address they come from.
    async fn admit(self: &Arc<Self>, id: u64, hash: &str, from: IpAddr) -> Result<(), Reply> {
        {
            let (wrongs, now) = (self.wrongs.lock().expect("wrongs"), Instant::now());
            if let Some(wait) = wrongs.wait(from, now) {
                return Err(limited(wait.as_secs_f64().ceil().max(1.0)));
            }
            if wrongs.has(from, id, hash, now) {
                return Err(wrong_token());
            }
        }
        let turn = self.working.clone().acquire_owned().await;
        // Once begun it is counted, even if whoever asked hangs up.
        let (desk, hash) = (self.clone(), hash.to_owned());
        let check = async move {
            let _turn = turn;
            let known = desk.sessions.webhook_known(id, &hash).await;
            if known == Ok(false) {
                (desk.wrongs.lock().expect("wrongs")).note(from, id, &hash, Instant::now());
            }
            known
        };
        match tokio::spawn(check).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(wrong_token()),
            Ok(Err(why)) => Err(unposted(why)),
            Err(_) => Err(unposted(broken())),
        }
    }

    /// Reads a post whose token was right, and makes it.
    async fn take(
        &self,
        webhook: (u64, &str),
        parts: &Parts,
        sent: &mut Sent,
        came: Came,
    ) -> Reply {
        if threaded(parts.uri.query()) {
            let message = "This server doesn't post in threads. Leave thread_id out of the address to post in the channel.";
            return refuse(StatusCode::BAD_REQUEST, 0, message);
        }
        match kind(&parts.headers).as_str() {
            "application/json" => {}
            "multipart/form-data" => {
                let message =
                    "This server doesn't take files. Send the message as application/json.";
                return refuse(StatusCode::BAD_REQUEST, 0, message);
            }
            _ => {
                let message = "Send application/json.";
                return refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, 0, message);
            }
        }
        if sent.body.size_hint().lower() > BODY as u64 {
            return too_large();
        }
        let bytes = match read(sent).await {
            Ok(bytes) => bytes,
            Err(refused) => return refused,
        };
        let payload = match crate::webhook_payload::read(&bytes) {
            Ok(payload) => payload,
            Err((code, message)) => return refuse(StatusCode::BAD_REQUEST, code, &message),
        };
        let reached = came.at.into_iter().chain(named(&parts.headers)).collect();
        match self.post(webhook, payload, came.to, reached).await {
            Ok(message) if waits(parts.uri.query()) => send(StatusCode::OK, &posted(&message)),
            Ok(_) => {
                let mut reply = Response::new(Full::default());
                *reply.status_mut() = StatusCode::NO_CONTENT;
                reply
            }
            Err(refused) => refused,
        }
    }

    /// Makes the post. Once begun it runs to its end even if the program hangs
    /// up, or a message already stored would never be sent to anyone.
    async fn post(
        &self,
        (webhook, hash): (u64, &str),
        mut payload: Payload,
        port: u16,
        reached: Vec<IpAddr>,
    ) -> Result<Value, Reply> {
        let (sessions, working) = (self.sessions.clone(), self.working.clone());
        let hash = hash.to_owned();
        let work = async move {
            // The body may have taken a while: the operator may have stopped
            // the server or closed this port since.
            let open = || closed(&sessions, port).map_or(Ok(()), Err);
            let mut post = Post {
                webhook,
                hash,
                body: std::mem::take(&mut payload.body),
                name: payload.name.take(),
                embeds: payload.embeds.clone(),
                ..Post::default()
            };
            let gallery = sessions.pictures.clone();
            // Nothing is fetched for a post that is then refused.
            if gallery.is_on() && !payload.pictures.is_empty() {
                let _turn = working.acquire().await;
                open()?;
                let tried = sessions.webhook_try(post.clone()).await;
                tried.map_err(unposted)?;
            }
            let hung = (gallery.hang(&sessions, webhook, &reached, &mut payload)).await;
            let _turn = working.acquire().await;
            open()?;
            post.avatar = hung.avatar;
            post.embeds = payload.embeds;
            post.pictures = hung.pictures;
            let message = sessions.webhook_post(post).await.map_err(unposted)?;
            if let Some(files) = hung.files {
                files.taken();
            }
            Ok(message)
        };
        (tokio::spawn(work).await).unwrap_or_else(|_| Err(unposted(broken())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_a_post_was_sent_to_is_read_from_its_host() {
        for (host, wanted) in [
            ("198.41.0.4", Some("198.41.0.4")),
            ("198.41.0.4:9989", Some("198.41.0.4")),
            ("[2a00::1]", Some("2a00::1")),
            ("[2a00::1]:9989", Some("2a00::1")),
            ("voice.example.org:9989", None),
            ("", None),
        ] {
            let headers = HeaderMap::from_iter([(header::HOST, host.parse().unwrap())]);
            let wanted = wanted.map(|ip| ip.parse::<IpAddr>().unwrap());
            assert_eq!(named(&headers), wanted, "{host}");
        }
        assert_eq!(named(&HeaderMap::new()), None);
    }

    #[test]
    fn five_posts_fit_in_two_seconds() {
        let (mut buckets, start) = (Buckets::default(), Instant::now());
        let at = |ms: u64| start + Duration::from_millis(ms);
        for n in 0..5 {
            let wanted = Pace {
                fits: true,
                left: 4 - n as u32,
                reset: Duration::from_millis(2000 - n * 100),
            };
            assert_eq!(buckets.take(7, at(n * 100)), wanted);
        }
        let sixth = buckets.take(7, at(1500));
        assert_eq!((sixth.fits, sixth.left, sixth.seconds()), (false, 0, 0.5));
        // Another webhook has a window of its own.
        assert!(buckets.take(8, at(1500)).fits);
        assert!(!buckets.take(7, at(1999)).fits);
        let again = buckets.take(7, at(2000));
        assert_eq!((again.fits, again.left), (true, 4));
    }

    #[test]
    fn what_is_kept_of_webhooks_is_bounded() {
        let (mut buckets, now) = (Buckets::default(), Instant::now());
        for id in 0..BUCKETS as u64 {
            assert!(buckets.take(id, now).fits);
        }
        assert!(!buckets.take(5000, now).fits);
        assert!(buckets.take(0, now).fits);
        assert!(buckets.take(5000, now + WINDOW).fits);
        assert_eq!(buckets.0.len(), 1);
    }

    #[test]
    fn only_a_webhooks_address_is_one() {
        assert_eq!(address("/api/webhooks/12/abc"), Some((12, "abc")));
        // Neither a number too large nor one written another way is an id.
        for id in [
            "x",
            "+12",
            "0012",
            "-12",
            "12.0",
            " 12",
            "%31%32",
            "18446744073709551616",
            "99999999999999999999999",
        ] {
            let path = format!("/api/webhooks/{id}/abc");
            assert_eq!(address(&path), Some((0, "abc")), "{id}");
        }
        let largest = "/api/webhooks/18446744073709551615/abc";
        assert_eq!(address(largest), Some((u64::MAX, "abc")));
        for path in [
            "/",
            "/api/info",
            "/api/webhooks",
            "/api/webhooks/",
            "/api/webhooks/12",
            "/api/webhooks/12/",
            "/api/webhooks//abc",
            "/api/webhooks/12/abc/",
            "/api/webhooks/12/abc/github",
            "/api//webhooks/12/abc",
        ] {
            assert_eq!(address(path), None, "{path}");
        }
        assert!(waits(Some("thread_id=1&wait=true")) && waits(Some("wait=1")));
        assert!(!waits(None) && !waits(Some("wait=false")) && !waits(Some("await=true")));
        assert!(threaded(Some("wait=true&thread_id=1")));
        assert!(!threaded(None) && !threaded(Some("thread_id=&wait=true")));
    }

    #[test]
    fn failures_count_for_an_address_or_an_ipv6_network() {
        let of = |ip: &str| source(ip.parse().unwrap()).to_string();
        assert_eq!(of("192.0.2.7"), "192.0.2.7");
        assert_eq!(of("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
    }

    #[test]
    fn a_wrong_address_counts_once_however_often_it_comes() {
        let (mut wrongs, start) = (Wrongs::default(), Instant::now());
        let from = "192.0.2.1".parse().unwrap();
        for n in 0..100 {
            wrongs.note(from, 7, "stale", start + Duration::from_secs(n));
        }
        assert!(wrongs.has(from, 7, "stale", start));
        assert!(!wrongs.has(from, 8, "stale", start) && !wrongs.has(from, 7, "good", start));
        for n in 1..FAILURES {
            assert_eq!(wrongs.wait(from, start), None);
            wrongs.note(from, 7, &n.to_string(), start + Duration::from_secs(60));
        }
        let now = start + Duration::from_secs(100);
        assert_eq!(wrongs.wait(from, now), Some(Duration::from_secs(500)));
        assert_eq!(wrongs.wait("192.0.2.2".parse().unwrap(), now), None);
        // Over once the oldest is ten minutes old.
        assert_eq!(wrongs.wait(from, start + REMEMBERED), None);
        assert!(!wrongs.has(from, 7, "stale", start + REMEMBERED));
    }

    #[test]
    fn shutting_an_address_out_is_written_down_once_each_time() {
        let (mut noted, start) = (Noted::default(), Instant::now());
        let (one, two) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let (wait, at) = (Duration::from_secs(60), |s| start + Duration::from_secs(s));
        assert!(noted.first(one, wait, at(0)) && !noted.first(one, wait, at(59)));
        assert!(noted.first(two, wait, at(1)));
        assert!(noted.first(one, wait, at(60)) && !noted.first(one, wait, at(61)));
        // Nothing is kept of those let in again.
        assert!(noted.first(two, wait, at(200)));
        assert_eq!(noted.0.len(), 1);
    }

    #[test]
    fn a_full_table_shuts_out_nobody_else() {
        let (mut wrongs, now) = (Wrongs::default(), Instant::now());
        let shut = "192.0.2.1".parse().unwrap();
        for n in 0..FAILURES {
            wrongs.note(shut, 7, &n.to_string(), now);
        }
        let network = |n: usize| IpAddr::from(Ipv6Addr::from_bits((n as u128) << 64));
        for n in 0..SOURCES * 2 {
            wrongs.note(network(n), 7, "x", now + Duration::from_millis(n as u64));
        }
        assert_eq!(wrongs.0.len(), SOURCES);
        let now = now + Duration::from_secs(60);
        // Someone new is let in and still counted, and who is shut out stays so.
        let new = "192.0.2.2".parse().unwrap();
        assert_eq!(wrongs.wait(new, now), None);
        wrongs.note(new, 7, "x", now);
        assert!(wrongs.has(new, 7, "x", now) && wrongs.wait(shut, now).is_some());
        // The oldest of those who did least went first.
        assert!(!wrongs.0.contains_key(&network(0)));
        assert!(wrongs.0.contains_key(&network(SOURCES * 2 - 1)));
    }

    #[test]
    fn a_door_that_stays_where_it_is_tells_nobody() {
        let door = Door::default();
        let mut wanted = door.subscribe();
        door.move_to(0);
        assert!(!wanted.has_changed().unwrap());
        door.move_to(9443);
        assert_eq!(*wanted.borrow_and_update(), 9443);
    }

    #[test]
    fn a_message_is_answered_without_what_is_sealed() {
        let message = json!({"id":42,"channelId":"ch_a","author":{"id":1_u64 << 52,"username":"CI"},
            "createdAt":1_765_500_000_000_u64,"sealed":{"ct":"secret"}});
        assert_eq!(
            posted(&message),
            json!({"id":"42","type":0,"channel_id":"ch_a","webhook_id":"4503599627370496",
                "timestamp":log::stamp(1_765_500_000_000)})
        );
    }
}
