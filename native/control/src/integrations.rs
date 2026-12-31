//! The integrations port: where programs outside post to webhooks. It is off
//! until the operator gives it a port, and listens apart from the port apps
//! connect on, because it takes the ordinary TLS 1.3 those programs speak. It
//! answers `POST /api/webhooks/{id}/{token}` and nothing else.
use crate::{
    admission::{Attempt, Error, Limits},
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
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// Connections open at once; more are closed as they come.
const CONNECTIONS: usize = 64;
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
/// Wrong ids and tokens from one address in ten minutes.
const FAILURES: usize = 20;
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
    let mut wanted = door.port.subscribe();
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
                    () = serve(&desk, &acceptor, &listener) => {}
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

async fn serve(desk: &Arc<Desk>, acceptor: &RwLock<TlsAcceptor>, listener: &TcpListener) {
    loop {
        // A connection that fails before it is accepted is the peer's problem.
        let Ok((socket, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = desk.connections.clone().try_acquire_owned() else {
            continue;
        };
        let tls = acceptor.read().expect("tls").clone();
        let (desk, peer) = (desk.clone(), source(peer.ip()));
        tokio::spawn(async move {
            let _permit = permit;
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
                        async move { Ok::<_, Infallible>(desk.answer(request, peer).await) }
                    }),
                );
            let _ = timeout(WHOLE, conn).await;
        });
    }
}

/// Whom failures are counted for: an IPv4 address, or the network of an IPv6
/// one (/64), whose every address its owner has.
fn source(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        ip => ip,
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
/// nobody's, and is refused like any wrong one.
fn address(path: &str) -> Option<(u64, &str)> {
    let (id, token) = path.strip_prefix("/api/webhooks/")?.split_once('/')?;
    let whole = !id.is_empty() && !token.is_empty() && !token.contains('/');
    whole.then(|| (id.parse().unwrap_or(0), token))
}

/// Whether the query asks for the message (`wait=true`).
fn waits(query: Option<&str>) -> bool {
    (query.unwrap_or("").split('&'))
        .any(|part| matches!(part, "wait=true" | "wait=True" | "wait=1"))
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

async fn read(body: &mut Incoming) -> Result<Vec<u8>, Reply> {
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

/// Fetches the pictures a payload names and puts each in its place: answers
/// the id of the message's avatar, and the pictures stored. This server
/// fetches none yet, so their addresses stay in the embeds, where apps never
/// load them.
async fn pictures(_payload: &mut Payload) -> (Option<String>, Vec<Value>) {
    (None, Vec::new())
}

/// What answers on the integrations port, and what it remembers of who asked.
struct Desk {
    sessions: Arc<Sessions>,
    connections: Arc<Semaphore>,
    working: Arc<Semaphore>,
    /// Wrong ids and tokens. Apart from sign-in's, so that a program with an
    /// old address can't lock out people signing in from the same network.
    failures: Mutex<Limits>,
    buckets: Mutex<Buckets>,
}

impl Desk {
    fn new(sessions: Arc<Sessions>) -> Self {
        Self {
            sessions,
            connections: Arc::new(Semaphore::new(CONNECTIONS)),
            working: Arc::new(Semaphore::new(WORKING)),
            failures: Mutex::new(Limits::new(FAILURES, FAILURES + CONNECTIONS)),
            buckets: Mutex::default(),
        }
    }

    async fn answer(&self, request: Request<Incoming>, peer: IpAddr) -> Reply {
        let (parts, mut body) = request.into_parts();
        let reply = self.route(&parts, &mut body, peer).await;
        // Who waits to be told to go on (`Expect`) has sent nothing to read.
        if !body.is_end_stream() && !parts.headers.contains_key(header::EXPECT) {
            drain(&mut body).await;
        }
        reply
    }

    async fn route(&self, parts: &Parts, body: &mut Incoming, peer: IpAddr) -> Reply {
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
        if !self.sessions.enabled() {
            let message = "This server is stopped.";
            return later(refuse(StatusCode::SERVICE_UNAVAILABLE, 0, message), 30);
        }
        let hash = match self.admit(id, token, peer).await {
            Ok(hash) => hash,
            Err(refused) => return refused,
        };
        let pace = (self.buckets.lock().expect("buckets")).take(id, Instant::now());
        let mut reply = match pace.fits {
            true => self.take((id, hash), parts, body).await,
            false => limited(pace.seconds()),
        };
        if reply.status() == StatusCode::UNAUTHORIZED {
            // Replaced after it was checked: as if it had been wrong at once.
            if let Ok(mut attempt) = Attempt::begin(&self.failures, peer) {
                attempt.failed = true;
            }
            return reply;
        }
        pace.note(&mut reply);
        reply
    }

    /// Checks the token, and answers its hash for the post to come with. Wrong
    /// ones count against the address they come from.
    async fn admit(&self, id: u64, token: &str, peer: IpAddr) -> Result<String, Reply> {
        let mut attempt = Attempt::begin(&self.failures, peer).map_err(|why| match why {
            Error::SlowDown => {
                let wait = (self.failures.lock().expect("limits")).wait(peer, Instant::now());
                limited(wait.as_secs_f64().ceil().max(1.0))
            }
            _ => unposted(Unposted::Unavailable(
                "The server is busy. Try again.".into(),
            )),
        })?;
        // Whoever hangs up before the answer doesn't get it for free.
        attempt.failed = true;
        let hash = crate::webhook::hashed(token);
        let known = {
            let _turn = self.working.acquire().await;
            self.sessions.webhook_known(id, &hash).await
        };
        attempt.failed = known == Ok(false);
        match known {
            Ok(true) => Ok(hash),
            Ok(false) => Err(wrong_token()),
            Err(why) => Err(unposted(why)),
        }
    }

    /// Reads a post whose token was right, and makes it.
    async fn take(&self, webhook: (u64, String), parts: &Parts, body: &mut Incoming) -> Reply {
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
        if body.size_hint().lower() > BODY as u64 {
            return too_large();
        }
        let bytes = match read(body).await {
            Ok(bytes) => bytes,
            Err(refused) => return refused,
        };
        let payload = match crate::webhook_payload::read(&bytes) {
            Ok(payload) => payload,
            Err((code, message)) => return refuse(StatusCode::BAD_REQUEST, code, &message),
        };
        match self.post(webhook, payload).await {
            Ok(message) if waits(parts.uri.query()) => send(StatusCode::OK, &posted(&message)),
            Ok(_) => {
                let mut reply = Response::new(Full::default());
                *reply.status_mut() = StatusCode::NO_CONTENT;
                reply
            }
            Err(why) => unposted(why),
        }
    }

    /// Makes the post. Once begun it runs to its end even if the program hangs
    /// up, or a message already stored would never be sent to anyone.
    async fn post(
        &self,
        (webhook, hash): (u64, String),
        mut payload: Payload,
    ) -> Result<Value, Unposted> {
        let (sessions, working) = (self.sessions.clone(), self.working.clone());
        let work = async move {
            let (avatar, pictures) = pictures(&mut payload).await;
            let _turn = working.acquire_owned().await;
            let post = Post {
                webhook,
                hash,
                body: payload.body,
                name: payload.name,
                avatar,
                embeds: payload.embeds,
                pictures,
            };
            sessions.webhook_post(post).await
        };
        (tokio::spawn(work).await).unwrap_or_else(|_| {
            let message = "The server ran into a problem.";
            Err(Unposted::Unavailable(message.into()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(address("/api/webhooks/x/abc"), Some((0, "abc")));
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
    }

    #[test]
    fn failures_count_for_an_address_or_an_ipv6_network() {
        let of = |ip: &str| source(ip.parse().unwrap()).to_string();
        assert_eq!(of("192.0.2.7"), "192.0.2.7");
        assert_eq!(of("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
    }

    #[test]
    fn a_door_that_stays_where_it_is_tells_nobody() {
        let door = Door::default();
        let mut wanted = door.port.subscribe();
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
