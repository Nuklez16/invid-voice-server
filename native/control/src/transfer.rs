//! File transfer over HTTPS: channel files and chat attachments in, and
//! those, emoji and icons out, and the server's icon in. A session token names who asks;
//! the database decides what they may send or fetch (`files.rs`). Uploads
//! are written as they arrive and kept only if they are exactly as long as
//! they said.
use crate::sessions::Sessions;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
};
use serde_json::{Map, Value, json};
use std::{
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWriteExt, ReadBuf};

pub(super) type Reply = Response<BoxBody<Bytes, io::Error>>;
/// A refusal: its code, message and any fields beside them.
pub(super) type Refusal = (&'static str, String, Map<String, Value>);

const META_HEADER_MAX: usize = 4096;
const CHUNK: usize = 64 * 1024;

/// When a connection last moved data, so one that stalls can be closed
/// without cutting off a long transfer that is still going.
#[derive(Clone)]
pub(super) struct Pulse(Arc<(Instant, AtomicU64)>);

impl Pulse {
    pub fn new() -> Self {
        Self(Arc::new((Instant::now(), AtomicU64::new(0))))
    }
    fn beat(&self) {
        let elapsed = self.0.0.elapsed().as_millis() as u64;
        self.0.1.store(elapsed, Ordering::Relaxed);
    }
    /// Milliseconds since data last moved.
    pub fn idle(&self) -> u64 {
        let elapsed = self.0.0.elapsed().as_millis() as u64;
        elapsed.saturating_sub(self.0.1.load(Ordering::Relaxed))
    }
}

/// A stored file's bytes, read as the connection takes them.
struct FileBody {
    file: tokio::fs::File,
    left: u64,
    pulse: Pulse,
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let mut chunk = vec![0u8; self.left.min(CHUNK as u64) as usize];
        let mut buffer = ReadBuf::new(&mut chunk);
        match Pin::new(&mut self.file).poll_read(cx, &mut buffer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Ready(Ok(())) => {
                let read = buffer.filled().len();
                if read == 0 {
                    return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
                }
                chunk.truncate(read);
                self.left -= read as u64;
                self.pulse.beat();
                Poll::Ready(Some(Ok(Frame::data(chunk.into()))))
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

fn full(data: impl Into<Bytes>) -> BoxBody<Bytes, io::Error> {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

/// The headers every reply carries, so the application may call from any origin.
pub(super) fn cors(builder: hyper::http::response::Builder) -> hyper::http::response::Builder {
    builder
        .header("Access-Control-Allow-Origin", "*")
        .header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, Range, X-Invid-Meta",
        )
        .header(
            "Access-Control-Allow-Methods",
            "GET, POST, PUT, DELETE, OPTIONS",
        )
        .header(
            "Access-Control-Expose-Headers",
            "Content-Disposition, Content-Length, Content-Range, Accept-Ranges",
        )
        .header("Access-Control-Max-Age", "600")
}

pub(super) fn json_reply(status: StatusCode, body: &Value) -> Reply {
    cors(Response::builder())
        .status(status)
        .header("Cache-Control", "no-store")
        .header("Content-Type", "application/json; charset=utf-8")
        .body(full(body.to_string()))
        .expect("fixed valid headers")
}

fn status(code: &str) -> StatusCode {
    match code {
        "forbidden" | "banned" | "timed_out" | "files_off" => StatusCode::FORBIDDEN,
        "not_found" => StatusCode::NOT_FOUND,
        "full" | "busy" | "unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        "slow_down" | "slow_mode" => StatusCode::TOO_MANY_REQUESTS,
        "signed_out" => StatusCode::UNAUTHORIZED,
        "too_large" => StatusCode::PAYLOAD_TOO_LARGE,
        "stale" => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    }
}

struct Failure(StatusCode, Refusal, bool);

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Self(status(refusal.0), refusal, false)
    }
}

fn failure(status: StatusCode, code: &'static str, message: &str) -> Failure {
    Failure(status, (code, message.to_owned(), Map::new()), false)
}

/// A value of the query string, percent-decoded.
fn query(request: &Request<Incoming>, name: &str) -> Option<String> {
    let query = request.uri().query()?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(key, true).as_deref() == Some(name)).then(|| decode(value, true))?
    })
}

/// Percent-decoding; in a query, `+` is a space. None for what is not UTF-8.
fn decode(text: &str, form: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |i: usize| (bytes.get(i).copied()).and_then(|b| (b as char).to_digit(16));
        match bytes[at] {
            b'%' => match (hex(at + 1), hex(at + 2)) {
                (Some(high), Some(low)) => {
                    out.push((high * 16 + low) as u8);
                    at += 2;
                }
                _ => return None,
            },
            b'+' if form => out.push(b' '),
            other => out.push(other),
        }
        at += 1;
    }
    String::from_utf8(out).ok()
}

/// A name for a download's Content-Disposition, as encodeURIComponent writes it.
fn encode(name: &str) -> String {
    let mut out = String::new();
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(byte as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn header<'a>(request: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    request.headers().get(name)?.to_str().ok()
}

/// The session token: `Authorization: Bearer`, or in the query so a plain link can download.
fn session(request: &Request<Incoming>, owner: &Sessions) -> Result<String, Failure> {
    let bearer = header(request, "authorization").and_then(|value| {
        let (scheme, token) = value.split_once(char::is_whitespace)?;
        let token = token.trim_start();
        let plain = !token.is_empty() && !token.contains(char::is_whitespace);
        (scheme.eq_ignore_ascii_case("bearer") && plain).then(|| token.to_owned())
    });
    let token = bearer.or_else(|| query(request, "token"));
    (token.and_then(|token| owner.caller(&token))).ok_or_else(|| {
        Failure::from((
            "signed_out",
            "Connect to the server first.".to_owned(),
            Map::new(),
        ))
    })
}

/// Bytes counted against the storage limit while they arrive.
struct Arriving<'a>(&'a Sessions, i64);

impl Drop for Arriving<'_> {
    fn drop(&mut self) {
        self.0.incoming.fetch_sub(self.1, Ordering::AcqRel);
    }
}

/// An upload's file, removed again unless it is kept.
struct Partial(PathBuf, bool);

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.1 {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

async fn create(path: &Path) -> io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).await
}

async fn upload(
    request: Request<Incoming>,
    owner: &Sessions,
    attachment: bool,
    pulse: &Pulse,
) -> Result<Value, Failure> {
    // Refused before the body was read: the connection closes rather than swallow it.
    let early = |mut failure: Failure| {
        failure.2 = true;
        failure
    };
    let caller = session(&request, owner).map_err(early)?;
    let size = header(&request, "content-length").and_then(|value| value.parse::<u64>().ok());
    let mut begin = json!({"op":"upload.begin","channelId":query(&request, "channel"),"size":size,
        "kind":if attachment { "attachment" } else { "file" }});
    if attachment {
        let kind = header(&request, "content-type").unwrap_or("");
        let kind = kind.split(';').next().unwrap_or("").trim();
        // Anything else is an app that would upload a readable file.
        if !kind.eq_ignore_ascii_case("application/octet-stream") {
            let message = "Attachments are sent encrypted, as application/octet-stream.";
            return Err(early(failure(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid",
                message,
            )));
        }
        begin["media"] = query(&request, "kind").into();
    } else {
        begin["name"] = query(&request, "name").into();
        // The sealed record with the file's real name, if any.
        if let Some(meta) = request.headers().get("x-invid-meta") {
            let bad = |message| early(failure(StatusCode::BAD_REQUEST, "invalid", message));
            let text = (meta.to_str().ok()).filter(|text| text.len() <= META_HEADER_MAX);
            let text = text.ok_or_else(|| bad("The file record is too large."))?;
            let parsed =
                (B64.decode(text).ok()).and_then(|bytes| serde_json::from_slice(&bytes).ok());
            begin["meta"] = parsed.ok_or_else(|| bad("The file record is not valid."))?;
        }
    }
    let Some(dir) = owner.storage() else {
        let message = "File transfer is switched off on this server.".to_owned();
        return Err(early(("files_off", message, Map::new()).into()));
    };
    let expected = size.unwrap_or(0);
    let counted = i64::try_from(expected).unwrap_or(i64::MAX);
    let arriving = Arriving(owner, counted);
    let incoming = owner
        .incoming
        .fetch_add(counted, Ordering::AcqRel)
        .saturating_add(counted);
    begin["incoming"] = incoming.into();
    let mut accepted = owner
        .internal(Some(&caller), begin.clone())
        .await
        .map_err(|r| early(r.into()))?;
    let id = accepted["id"].as_str().unwrap_or("").to_owned();
    let cut = || {
        Failure::from((
            "invalid",
            "The upload was cut short.".to_owned(),
            Map::new(),
        ))
    };
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|_| early(cut()))?;
    let mut partial = Partial(dir.join(&id), false);
    let mut file = create(&partial.0).await.map_err(|_| early(cut()))?;
    let mut body = request.into_body();
    let mut received = 0u64;
    while let Some(frame) = body.frame().await {
        let Some(data) = frame.map_err(|_| cut())?.into_data().ok() else {
            continue;
        };
        received += data.len() as u64;
        if received > expected {
            let message = "The upload was larger than it said.".to_owned();
            return Err(early(("invalid", message, Map::new()).into()));
        }
        file.write_all(&data).await.map_err(|_| cut())?;
        pulse.beat();
    }
    file.flush().await.map_err(|_| cut())?;
    drop(file);
    if received != expected {
        return Err(cut());
    }
    // The record is made only now; until then the bytes belong to nobody.
    accepted.insert("op".into(), "upload.end".into());
    accepted.insert("size".into(), expected.into());
    accepted.insert("kind".into(), begin["kind"].take());
    accepted.insert("media".into(), begin["media"].take());
    partial.1 = true;
    let stored = owner.internal(Some(&caller), Value::Object(accepted)).await;
    drop(arriving);
    let mut reply = stored.inspect_err(|_| partial.1 = false)?;
    reply.insert("ok".into(), true.into());
    Ok(Value::Object(reply))
}

/// How much of a picture that is too large is read and dropped, so whoever
/// sends it gets the answer and not a broken connection.
const ICON_READ: usize = 1024 * 1024;

/// Sets the server's icon to the body of the request, or takes it away.
async fn icon(
    request: Request<Incoming>,
    owner: &Arc<Sessions>,
    pulse: &Pulse,
) -> Result<Value, Failure> {
    let caller = session(&request, owner).map_err(|mut failure| {
        failure.2 = true;
        failure
    })?;
    if request.method() == Method::DELETE {
        owner.set_icon(Some(caller), None).await?;
        return Ok(json!({"ok": true}));
    }
    let mut body = request.into_body();
    let (mut data, mut received) = (Vec::new(), 0);
    while let Some(frame) = body.frame().await {
        let cut = |_| {
            failure(
                StatusCode::BAD_REQUEST,
                "invalid",
                "The upload was cut short.",
            )
        };
        let Ok(part) = frame.map_err(cut)?.into_data() else {
            continue;
        };
        received += part.len();
        // One part past the limit is enough to be refused for it.
        if data.len() <= crate::files::IMAGE_MAX {
            data.extend_from_slice(&part);
        }
        pulse.beat();
        if received > ICON_READ {
            break;
        }
    }
    let icon = owner.set_icon(Some(caller), Some(data)).await;
    let icon = icon.map_err(|refusal| {
        let mut failure = Failure::from(refusal);
        failure.2 = received > ICON_READ;
        failure
    })?;
    Ok(json!({"ok": true, "icon": icon}))
}

/// Sends a stored file with `typed` (its type, disposition and caching):
/// never as anything a browser would run, and in ranges when asked.
async fn send(
    request: &Request<Incoming>,
    path: PathBuf,
    size: u64,
    typed: [(&'static str, String); 3],
    ranges: bool,
    pulse: &Pulse,
    gone: Refusal,
) -> Result<Reply, Failure> {
    // What is on disk must be what was recorded.
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(file)
            if file
                .metadata()
                .await
                .is_ok_and(|meta| meta.is_file() && meta.len() == size) =>
        {
            file
        }
        _ => return Err(gone.into()),
    };
    let mut builder = cors(Response::builder()).header("X-Content-Type-Options", "nosniff");
    for (name, value) in typed {
        builder = builder.header(name, value);
    }
    let (mut start, mut end) = (0u64, size.saturating_sub(1));
    let mut code = StatusCode::OK;
    if ranges {
        builder = builder
            .header("Content-Security-Policy", "default-src 'none'; sandbox")
            .header("Accept-Ranges", "bytes");
        let asked = header(request, "range")
            .and_then(|value| value.strip_prefix("bytes="))
            .and_then(|range| range.split_once('-'))
            .filter(|(from, to)| {
                let digits = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
                digits(from) && digits(to) && !(from.is_empty() && to.is_empty())
            });
        if let Some((from, to)) = asked {
            let number = |text: &str| text.parse::<u64>().unwrap_or(u64::MAX);
            if from.is_empty() {
                start = size.saturating_sub(number(to));
            } else {
                start = number(from);
                if !to.is_empty() {
                    end = end.min(number(to));
                }
            }
            if start > end || start >= size {
                return Ok(builder
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header("Content-Range", format!("bytes */{size}"))
                    .body(full(Bytes::new()))
                    .expect("valid headers"));
            }
            code = StatusCode::PARTIAL_CONTENT;
            builder = builder.header("Content-Range", format!("bytes {start}-{end}/{size}"));
        }
    }
    let length = if size == 0 { 0 } else { end - start + 1 };
    builder = builder.status(code).header("Content-Length", length);
    if request.method() == Method::HEAD {
        return Ok(builder.body(full(Bytes::new())).expect("valid headers"));
    }
    if start > 0 {
        let moved = file.seek(io::SeekFrom::Start(start)).await;
        moved.map_err(|_| Failure::from(gone))?;
    }
    let body = FileBody {
        file,
        left: length,
        pulse: pulse.clone(),
    };
    Ok(builder.body(body.boxed()).expect("valid headers"))
}

async fn download(
    request: &Request<Incoming>,
    owner: &Sessions,
    kind: &str,
    id: &str,
    pulse: &Pulse,
) -> Result<Reply, Failure> {
    let caller = session(request, owner)?;
    let ask = json!({"op":"download","kind":kind,"id":id});
    let found = owner.internal(Some(&caller), ask).await?;
    let text = |field: &str| found[field].as_str().unwrap_or("").to_owned();
    let what = match kind {
        "files" => "That file no longer exists.",
        "attachments" => "That attachment no longer exists.",
        "emojis" => "That emoji no longer exists.",
        "server-icon" => crate::icon::NONE,
        _ => "That category has no icon.",
    };
    let gone: Refusal = ("not_found", what.to_owned(), Map::new());
    // Ids this server made; nothing else names a stored file.
    let name = text("file");
    let plain = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let Some(dir) = owner.storage().filter(|_| plain) else {
        return Err(gone.into());
    };
    let size = found["size"].as_u64().unwrap_or(0);
    let saved = format!("attachment; filename*=UTF-8''{}", encode(&text("name")));
    // Emoji and icons are server assets, shown as the image their
    // bytes proved. Files and attachments are only ever handed over to be saved.
    let typed = match kind {
        "files" | "attachments" => [
            ("Content-Type", "application/octet-stream".to_owned()),
            ("Content-Disposition", saved),
            ("Cache-Control", "no-store".to_owned()),
        ],
        "emojis" => [
            ("Content-Type", text("type")),
            (
                "Content-Disposition",
                format!("inline; filename*=UTF-8''{}", encode(&text("name"))),
            ),
            (
                "Cache-Control",
                "private, max-age=86400, immutable".to_owned(),
            ),
        ],
        _ => [
            ("Content-Type", text("type")),
            ("Content-Disposition", "inline".to_owned()),
            (
                "Cache-Control",
                "private, max-age=86400, immutable".to_owned(),
            ),
        ],
    };
    send(
        request,
        dir.join(name),
        size,
        typed,
        kind != "files",
        pulse,
        gone,
    )
    .await
}

/// Answers a file transfer request, or None for a path that is not one.
pub(super) async fn route(
    request: Request<Incoming>,
    owner: &Arc<Sessions>,
    pulse: &Pulse,
) -> Result<Reply, Box<Request<Incoming>>> {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    let result = if method == Method::POST && (path == "/api/files" || path == "/api/attachments") {
        let done = upload(request, owner, path == "/api/attachments", pulse).await;
        done.map(|body| json_reply(StatusCode::OK, &body))
    } else if path == "/api/server-icon" {
        match method {
            Method::GET | Method::HEAD => download(&request, owner, "server-icon", "", pulse).await,
            Method::PUT | Method::DELETE => {
                let done = icon(request, owner, pulse).await;
                done.map(|body| json_reply(StatusCode::OK, &body))
            }
            _ => return Err(Box::new(request)),
        }
    } else if let Some(id) = path
        .strip_prefix("/api/files/")
        .filter(|_| method == Method::GET)
    {
        match decode(id, false) {
            Some(id) => download(&request, owner, "files", &id, pulse).await,
            None => Err(failure(
                StatusCode::NOT_FOUND,
                "not_found",
                "That file no longer exists.",
            )),
        }
    } else {
        let media = (path.strip_prefix("/api/"))
            .and_then(|rest| rest.split_once('/'))
            .filter(|(kind, id)| {
                matches!(*kind, "attachments" | "emojis" | "category-icons")
                    && (method == Method::GET || method == Method::HEAD)
                    && !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            });
        match media {
            Some((kind, id)) => download(&request, owner, kind, id, pulse).await,
            None => return Err(Box::new(request)),
        }
    };
    Ok(
        result.unwrap_or_else(|Failure(status, (code, message, mut extra), close)| {
            extra.insert("ok".into(), false.into());
            extra.insert("error".into(), code.into());
            extra.insert("message".into(), message.into());
            let mut reply = json_reply(status, &Value::Object(extra));
            if close {
                let value = hyper::header::HeaderValue::from_static("close");
                reply.headers_mut().insert("Connection", value);
            }
            reply
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_queries_are_decoded_and_encoded_as_the_applications_expect() {
        assert_eq!(
            decode("a%20b+c%F0%9F%98%80", true).as_deref(),
            Some("a b c\u{1f600}")
        );
        assert_eq!(decode("a+b", false).as_deref(), Some("a+b"));
        assert_eq!(decode("%zz", true), None);
        assert_eq!(decode("%ff", true), None);
        assert_eq!(encode("notes (1) \u{e9}.txt"), "notes%20(1)%20%C3%A9.txt");
    }
}
