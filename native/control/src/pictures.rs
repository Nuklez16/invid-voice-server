//! The pictures a webhook post names by address. Apps never load them: that
//! would show every reader's address to whoever chose the picture. So the
//! server fetches each once, encrypts it as an app encrypts an attachment and
//! puts its key in the message it seals (docs/e2ee.md, "Webhook messages").
//!
//! Where it may fetch from is up to `address_guard`. Here is how much: a post
//! waits for its pictures up to `DEADLINE`, and one that isn't there by then,
//! or was refused, is too large or no picture at all, is left out. The post
//! goes out without it.
use crate::{
    address_guard::{Found, Own, Refusal, Target},
    admin::failed,
    device::Refused,
    history::{random, seal},
    log,
    sessions::Sessions,
    structure::random_id,
    webhook_payload::{Payload, Spot, Wanted},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use rusqlite::Transaction;
use rustls::{ClientConfig, pki_types::ServerName};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{timeout, timeout_at},
};

/// Different pictures fetched for one post; the others are left out.
const EACH: usize = 6;
/// The largest picture, in bytes.
const LARGEST: usize = 2 << 20;
/// How long a post waits for all its pictures, and one address for an answer.
const DEADLINE: Duration = Duration::from_secs(5);
const CONNECT: Duration = Duration::from_secs(2);
/// Fetches at once: all together, and for one webhook, so that a few slow
/// addresses don't keep out the pictures of others.
const FETCHES: usize = 12;
const TURNS: usize = 4;
/// Names looked up at once. A lookup goes on after its post stopped waiting.
const LOOKUPS: usize = 24;
/// What one webhook may have fetched, how often, and stored, in an hour.
const HOUR: Duration = Duration::from_secs(3600);
const FETCHED: usize = 20 << 20;
const ASKED: u32 = 300;
const STORED: usize = 60 << 20;
/// Pictures remembered, so that one that comes with every post is fetched
/// once an hour, and what could not be fetched is not asked for each time.
const REMEMBERED: Duration = HOUR;
const FAILED: Duration = Duration::from_secs(60);
const SHELF: usize = 32 << 20;
const ENTRIES: usize = 512;
/// Lookups of one webhook's that have not ended. A name server that says
/// nothing holds them for longer than the post they were for takes.
const UNENDED: usize = 2;
/// The least time for a fetch that says something of the host when it runs
/// out. With less left, waiting for the server's own turns took the rest.
const FAIR: Duration = Duration::from_secs(3);
/// Webhooks whose hours are kept; a server has at most 500.
const ACCOUNTS: usize = 1024;
/// Says what asks, but not which program or version.
const AGENT: &str = "Mozilla/5.0 (compatible; webhook picture fetcher)";
/// What encryption adds to a file, in bytes.
pub(super) const TAG: i64 = 16;

/// Whether pictures are fetched, and what the server is itself reached at,
/// for `follow`. Where people may attach no pictures, none are fetched.
pub(super) fn outbound(tx: &Transaction<'_>) -> Result<Value, Refused> {
    let setting = |key: &str| crate::store::setting(tx, key).map_err(failed);
    let on = setting("webhookPictures")? == "1" && crate::files::largest_picture(tx)? > 0.0;
    let public = crate::store::public_address(&setting("publicIp")?).map(|at| at.host);
    let names: Vec<String> = [Some(setting("domain")?), public]
        .into_iter()
        .flatten()
        .filter(|name| !name.is_empty())
        .collect();
    Ok(json!({"on": on, "names": names}))
}

#[derive(Clone, Debug, PartialEq)]
struct Picture {
    data: Bytes,
    kind: &'static str,
}

/// Why there is no picture. Said in the log, never to whoever posted.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Why {
    /// The guard refused its address, or its name has none.
    Address,
    /// Its host has no address of a family the server knows its own in.
    Family,
    /// The server could not tell which addresses are its own.
    Own,
    /// Nothing says what the server's public address is.
    Unplaced,
    Connection,
    Status,
    Type,
    Size,
    Slow,
    /// Its turn never came.
    Busy,
    /// The webhook used up its hour.
    Spent,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Self::Address => {
                "its address is not one on the public internet, uses a port other than 80 and 443, or could not be looked up"
            }
            Self::Family => {
                "its host has only IPv4 or only IPv6 addresses, and the server knows no public address of its own of that kind"
            }
            Self::Own => "the server could not look up its own domain or public address",
            Self::Unplaced => {
                "no public address of this server is known. Set its public address (publicIp), or a domain that leads to one"
            }
            Self::Connection => "its host could not be reached, or broke off",
            Self::Status => "its host answered with a redirect or an error",
            Self::Type => "it is not a PNG, JPEG, GIF or WebP picture",
            Self::Size => "it is larger than 2 MB",
            Self::Slow => "its host took too long",
            Self::Busy => "too many others were being fetched",
            Self::Spent => "this webhook had too many pictures within an hour",
        }
    }
}

/// What a webhook used of its hour.
struct Account {
    began: Instant,
    asked: u32,
    fetched: usize,
    stored: usize,
    /// Whether the log says already that it lacks pictures.
    told: bool,
    turns: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
}

/// A picture remembered, or that there was none.
struct Kept {
    at: Instant,
    used: Instant,
    picture: Option<Picture>,
}

impl Kept {
    fn fresh(&self, now: Instant) -> bool {
        let long = if self.picture.is_some() {
            REMEMBERED
        } else {
            FAILED
        };
        now.saturating_duration_since(self.at) < long
    }

    fn size(&self) -> usize {
        self.picture
            .as_ref()
            .map_or(0, |picture| picture.data.len())
    }
}

/// In memory only: a stored picture belongs to one message and goes with it,
/// so each message gets a copy, under a key of its own.
#[derive(Default)]
struct Memory {
    /// Whether pictures are fetched, and what the server is reached at.
    on: bool,
    names: Vec<String>,
    /// Why no webhook gets any pictures, once it is in the log.
    said: Vec<Why>,
    accounts: HashMap<u64, Account>,
    shelf: HashMap<(u64, String), Kept>,
}

impl Memory {
    fn account(&mut self, webhook: u64, now: Instant) -> &mut Account {
        let over = |account: &Account| now.saturating_duration_since(account.began) >= HOUR;
        if self.accounts.len() >= ACCOUNTS && !self.accounts.contains_key(&webhook) {
            self.accounts.retain(|_, account| !over(account));
        }
        let account = self.accounts.entry(webhook).or_insert_with(|| Account {
            began: now,
            asked: 0,
            fetched: 0,
            stored: 0,
            told: false,
            turns: Arc::new(Semaphore::new(TURNS)),
            lookups: Arc::new(Semaphore::new(UNENDED)),
        });
        if over(account) {
            *account = Account {
                began: now,
                asked: 0,
                fetched: 0,
                stored: 0,
                told: false,
                turns: account.turns.clone(),
                lookups: account.lookups.clone(),
            };
        }
        account
    }

    /// Takes the settings. Turned off, nothing fetched before is kept.
    fn follow(&mut self, on: bool, names: Vec<String>) {
        if (on, &names) != (self.on, &self.names) {
            self.said.clear();
        }
        if !on {
            self.shelf.clear();
        }
        (self.on, self.names) = (on, names);
    }

    /// Forgets the pictures whose time is over.
    fn sweep(&mut self, now: Instant) {
        self.shelf.retain(|_, kept| kept.fresh(now));
    }

    /// Counts one more request, if the hour has room for it.
    fn asks(&mut self, webhook: u64, now: Instant) -> bool {
        let account = self.account(webhook, now);
        let fits = account.asked < ASKED && account.fetched < FETCHED;
        account.asked += u32::from(fits);
        fits
    }

    /// Counts what came, also of a picture that is not kept in the end.
    fn fetched(&mut self, webhook: u64, bytes: usize, now: Instant) -> bool {
        let account = self.account(webhook, now);
        account.fetched = account.fetched.saturating_add(bytes);
        account.fetched <= FETCHED
    }

    fn stores(&mut self, webhook: u64, bytes: usize, now: Instant) -> bool {
        let account = self.account(webhook, now);
        let fits = account.stored + bytes <= STORED;
        account.stored += if fits { bytes } else { 0 };
        fits
    }

    /// What is known of a picture: outside None is nothing, inside that it
    /// could not be had.
    fn recall(&mut self, webhook: u64, url: &str, now: Instant) -> Option<Option<Picture>> {
        let kept = self.shelf.get_mut(&(webhook, url.to_owned()))?;
        if !kept.fresh(now) {
            return None;
        }
        kept.used = now;
        Some(kept.picture.clone())
    }

    fn remember(&mut self, webhook: u64, url: &str, picture: Option<Picture>, now: Instant) {
        // Turned off while it was fetched.
        if !self.on {
            return;
        }
        self.sweep(now);
        let kept = Kept {
            at: now,
            used: now,
            picture,
        };
        self.shelf.insert((webhook, url.to_owned()), kept);
        // The one unused longest makes room.
        while self.shelf.len() > ENTRIES
            || self.shelf.values().map(Kept::size).sum::<usize>() > SHELF
        {
            let oldest = (self.shelf.iter())
                .min_by_key(|(_, kept)| kept.used)
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else { return };
            self.shelf.remove(&oldest);
        }
    }
}

/// What fetches the pictures, for the server's whole life.
pub(super) struct Gallery {
    tls: OnceLock<Option<Arc<ClientConfig>>>,
    fetches: Semaphore,
    lookups: Arc<Semaphore>,
    /// Lookups of the server's own names, which nobody else's hold up.
    own: Arc<Semaphore>,
    /// What those lookups found last.
    found: Found,
    memory: Mutex<Memory>,
}

impl Default for Gallery {
    /// Fetches nothing until `follow` has the settings.
    fn default() -> Self {
        Self {
            tls: OnceLock::new(),
            fetches: Semaphore::new(FETCHES),
            lookups: Arc::new(Semaphore::new(LOOKUPS)),
            own: Arc::new(Semaphore::new(TURNS)),
            found: Found::default(),
            memory: Mutex::default(),
        }
    }
}

/// The pictures of a post, stored but not yet in any message.
#[derive(Default)]
pub(super) struct Hung {
    /// The id of the message's avatar.
    pub avatar: Option<String>,
    /// Each `{ id, key, iv, type, size }`.
    pub pictures: Vec<Value>,
    pub files: Option<Files>,
}

/// Files that are deleted again unless a message took them, and that count as
/// arriving uploads until then.
pub(super) struct Files {
    sessions: Arc<Sessions>,
    paths: Vec<PathBuf>,
    bytes: i64,
}

impl Files {
    fn add(&mut self, path: PathBuf, bytes: i64) {
        self.sessions.incoming.fetch_add(bytes, Ordering::AcqRel);
        self.bytes += bytes;
        self.paths.push(path);
    }

    /// The message is stored, and with it which of them it has.
    pub fn taken(mut self) {
        self.paths.clear();
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        self.sessions
            .incoming
            .fetch_sub(self.bytes, Ordering::AcqRel);
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The different addresses named, the first few, each once.
fn addresses(wanted: &[Wanted]) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for Wanted { url, .. } in wanted {
        if urls.len() < EACH && !urls.contains(url) {
            urls.push(url.clone());
        }
    }
    urls
}

/// Names picture `id` where `spot` says: in an embed, or as the avatar.
fn hang(embeds: &mut [Value], avatar: &mut Option<String>, spot: Spot, id: &str) {
    let (index, part, name) = match spot {
        Spot::Avatar => return *avatar = Some(id.to_owned()),
        Spot::Image(index) => (index, "image", "picture"),
        Spot::Thumbnail(index) => (index, "thumbnail", "picture"),
        Spot::AuthorIcon(index) => (index, "author", "icon_picture"),
        Spot::FooterIcon(index) => (index, "footer", "icon_picture"),
    };
    let part = (embeds.get_mut(index))
        .and_then(|embed| embed.get_mut(part))
        .and_then(Value::as_object_mut);
    if let Some(part) = part {
        part.insert(name.into(), id.into());
    }
}

/// Encrypts a picture as apps do an attachment, and stores it.
fn store(dir: &std::path::Path, picture: &Picture, files: &mut Files) -> Option<Value> {
    let id = random_id("", 20).ok()?;
    let (key, iv) = (random::<32>().ok()?, random::<12>().ok()?);
    let sealed = seal(&key, iv, b"", &picture.data).ok()?;
    let path = dir.join(&id);
    // Before it is written, so that half a file goes too.
    files.add(path.clone(), sealed.len() as i64);
    if let Err(problem) = crate::certificate::write_private(&path, &sealed) {
        log::error(
            "files",
            format!("A webhook's picture could not be kept: {problem}"),
        );
        return None;
    }
    Some(
        json!({"id":id,"key":B64.encode(key),"iv":B64.encode(iv),"type":picture.kind,"size":picture.data.len()}),
    )
}

impl Gallery {
    /// Takes the settings as they are now (`outbound`).
    pub fn follow(&self, now: &Value) {
        let names = (now["names"].as_array().into_iter().flatten())
            .filter_map(|name| name.as_str().map(str::to_owned));
        self.memory().follow(now["on"] == true, names.collect());
    }

    /// Whether a post's pictures would be fetched.
    pub fn is_on(&self) -> bool {
        self.memory().on
    }

    /// Called once a second, so that nothing is held for longer than it is used.
    pub fn sweep(&self) {
        self.memory().sweep(Instant::now());
    }

    /// Which public address of the server's own has to be set for pictures to
    /// be fetched, for the panel (`Own::lacks`).
    pub async fn lacks(&self) -> &'static str {
        let (on, names) = {
            let memory = self.memory();
            (memory.on, memory.names.clone())
        };
        if !on {
            return "";
        }
        let own = Own::find(&names, &self.own, &self.found).await;
        own.map_or("any", |own| own.lacks())
    }

    fn memory(&self) -> std::sync::MutexGuard<'_, Memory> {
        self.memory.lock().expect("pictures")
    }

    /// Fetches and stores the pictures a payload names, and puts their ids in
    /// its embeds. Takes little longer than `DEADLINE`, whatever their hosts do.
    /// `reached` are the addresses the post came to, which are the server's own.
    pub async fn hang(
        self: &Arc<Self>,
        sessions: &Arc<Sessions>,
        webhook: u64,
        reached: &[IpAddr],
        payload: &mut Payload,
    ) -> Hung {
        let mut hung = Hung::default();
        let wanted = std::mem::take(&mut payload.pictures);
        let Some(dir) = (sessions.storage()).filter(|_| self.is_on() && !wanted.is_empty()) else {
            return hung;
        };
        let urls = addresses(&wanted);
        let mut found = self.fetch(webhook, &urls, reached).await;
        for picture in &mut found {
            let size = picture.as_ref().map_or(0, |picture| picture.data.len());
            if size > 0 && !self.memory().stores(webhook, size, Instant::now()) {
                *picture = None;
                self.tell(webhook, Why::Spent);
            }
        }
        if found.iter().all(Option::is_none) {
            return hung;
        }
        let (dir, mut files) = (
            dir.to_owned(),
            Files {
                sessions: sessions.clone(),
                paths: Vec::new(),
                bytes: 0,
            },
        );
        let stored = tokio::task::spawn_blocking(move || {
            let stored: Vec<Option<Value>> = (found.iter())
                .map(|picture| store(&dir, picture.as_ref()?, &mut files))
                .collect();
            (stored, files)
        });
        let Ok((stored, files)) = stored.await else {
            return hung;
        };
        for (url, picture) in urls.iter().zip(stored) {
            let Some(picture) = picture else { continue };
            let id = picture["id"].as_str().unwrap_or("");
            for wanted in wanted.iter().filter(|wanted| wanted.url == *url) {
                hang(&mut payload.embeds, &mut hung.avatar, wanted.spot, id);
            }
            hung.pictures.push(picture);
        }
        hung.files = Some(files);
        hung
    }

    /// The picture at each address, all at once, or None.
    async fn fetch(
        self: &Arc<Self>,
        webhook: u64,
        urls: &[String],
        reached: &[IpAddr],
    ) -> Vec<Option<Picture>> {
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let known: Vec<Option<Option<Picture>>> = {
            let (mut memory, now) = (self.memory(), Instant::now());
            (urls.iter())
                .map(|url| memory.recall(webhook, url, now))
                .collect()
        };
        let mut found: Vec<Option<Picture>> = known.iter().cloned().map(Option::flatten).collect();
        if known.iter().all(Option::is_some) {
            return found;
        }
        let names = self.memory().names.clone();
        let own = Own::find(&names, &self.own, &self.found);
        let Ok(Some(mut own)) = timeout_at(deadline, own).await else {
            self.tell(webhook, Why::Own);
            return found;
        };
        // Before `reached` is added: who posts must not be able to say it.
        if !own.is_placed() {
            self.tell(webhook, Why::Unplaced);
            return found;
        }
        for ip in reached {
            own.add(*ip);
        }
        let (own, mut fetches) = (Arc::new(own), JoinSet::new());
        for (n, url) in urls.iter().enumerate().filter(|(n, _)| known[*n].is_none()) {
            let (gallery, own, url) = (self.clone(), own.clone(), url.clone());
            fetches.spawn(async move { (n, gallery.one(webhook, &url, &own, deadline).await) });
        }
        // Each ends by the deadline by itself.
        while let Some(done) = fetches.join_next().await {
            if let Ok((n, picture)) = done {
                found[n] = picture;
            }
        }
        found
    }

    /// One picture, once it is this webhook's turn.
    async fn one(
        &self,
        webhook: u64,
        url: &str,
        own: &Own,
        deadline: tokio::time::Instant,
    ) -> Option<Picture> {
        let Some(target) = Target::parse(url) else {
            (self.memory()).remember(webhook, url, None, Instant::now());
            self.tell(webhook, Why::Address);
            return None;
        };
        let (turns, lookups) = {
            let mut memory = self.memory();
            let account = memory.account(webhook, Instant::now());
            (account.turns.clone(), account.lookups.clone())
        };
        // Its own first, so that whoever waits for them holds nobody else up.
        let turn = async {
            let turn = turns.acquire().await;
            let mut places = Vec::new();
            if target.is_named() {
                for lookups in [lookups, self.lookups.clone()] {
                    places.extend(lookups.acquire_owned().await.ok());
                }
            }
            ((turn, self.fetches.acquire().await), places)
        };
        // Its host has nothing to do with that, so it isn't remembered as failed.
        let Ok((_turn, places)) = timeout_at(deadline, turn).await else {
            self.tell(webhook, Why::Busy);
            return None;
        };
        let fair = deadline.duration_since(tokio::time::Instant::now()) >= FAIR;
        let got = self.get(webhook, &target, own, places);
        let got = (timeout_at(deadline, got).await).unwrap_or(Err(Why::Slow));
        if got != Err(Why::Spent) && (fair || got != Err(Why::Slow)) {
            (self.memory()).remember(webhook, url, got.clone().ok(), Instant::now());
        }
        got.map_err(|why| self.tell(webhook, why)).ok()
    }

    async fn get(
        &self,
        webhook: u64,
        target: &Target,
        own: &Own,
        places: Vec<OwnedSemaphorePermit>,
    ) -> Result<Picture, Why> {
        // Counted before its name is looked up, which is a request too.
        if !self.memory().asks(webhook, Instant::now()) {
            return Err(Why::Spent);
        }
        let at = target.resolve(own, places).await;
        let at = at.map_err(|why| match why {
            Refusal::Address => Why::Address,
            Refusal::Family => Why::Family,
        })?;
        let tls = self.tls.get_or_init(|| {
            let made = crate::fetch::web_tls(None);
            made.ok().map(Arc::new)
        });
        let tls = tls.clone().ok_or(Why::Connection)?;
        let count = |bytes| self.memory().fetched(webhook, bytes, Instant::now());
        let data = from(&at, target, tls, count).await?;
        let kind = crate::files::picture_type(&data).ok_or(Why::Type)?;
        Ok(Picture { data, kind })
    }

    /// Notes in the log that a webhook's messages lack pictures, and why the
    /// first did, once an hour. The address is not said: it may hold secrets.
    /// What keeps every webhook's away is said once, until the settings change.
    fn tell(&self, webhook: u64, why: Why) {
        if matches!(why, Why::Own | Why::Unplaced) {
            let mut memory = self.memory();
            if !memory.said.contains(&why) {
                memory.said.push(why);
                let why = why.text();
                log::warn(
                    "server",
                    format!("Pictures in webhook messages are left out: {why}"),
                );
            }
            return;
        }
        let told = {
            let mut memory = self.memory();
            std::mem::replace(&mut memory.account(webhook, Instant::now()).told, true)
        };
        if !told {
            let why = why.text();
            log::info(
                "server",
                format!("A picture posted to webhook {webhook} was left out: {why}"),
            );
        }
    }
}

/// Fetches `target` from the first of the addresses `at` that answers. They
/// are the ones that were checked: its name is only told to the host.
async fn from(
    at: &[SocketAddr],
    target: &Target,
    tls: Arc<ClientConfig>,
    count: impl Fn(usize) -> bool,
) -> Result<Bytes, Why> {
    let mut open = None;
    for at in at {
        if let Ok(Ok(stream)) = timeout(CONNECT, TcpStream::connect(at)).await {
            open = Some(stream);
            break;
        }
    }
    let stream = open.ok_or(Why::Connection)?;
    if !target.secure {
        return ask(stream, target, count).await;
    }
    let name = ServerName::try_from(target.host.clone()).map_err(|_| Why::Address)?;
    let stream = tokio_rustls::TlsConnector::from(tls).connect(name, stream);
    ask(stream.await.map_err(|_| Why::Connection)?, target, count).await
}

/// One plain GET, and its answer of at most `LARGEST` bytes. `count` is told
/// of what comes and may stop it.
async fn ask(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    target: &Target,
    count: impl Fn(usize) -> bool,
) -> Result<Bytes, Why> {
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(65_536)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Why::Connection)?;
    // Closed with this function, however it ends.
    let mut open = JoinSet::new();
    open.spawn(connection);
    let request = Request::get(&target.path)
        .header(header::HOST, target.authority())
        .header(header::USER_AGENT, AGENT)
        .header(
            header::ACCEPT,
            "image/webp, image/png, image/jpeg, image/gif",
        )
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| Why::Address)?;
    let reply = sender.send_request(request).await;
    let reply = reply.map_err(|_| Why::Connection)?;
    // A redirect could lead anywhere, so none is followed.
    if reply.status() != StatusCode::OK {
        return Err(Why::Status);
    }
    let mut body = reply.into_body();
    if hyper::body::Body::size_hint(&body).lower() > LARGEST as u64 {
        return Err(Why::Size);
    }
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(part) = frame.map_err(|_| Why::Connection)?.into_data() else {
            continue;
        };
        if !count(part.len()) {
            return Err(Why::Spent);
        }
        if part.len() > LARGEST - data.len() {
            return Err(Why::Size);
        }
        data.extend_from_slice(&part);
    }
    // Without the room it had to grow in: what is remembered is counted by length.
    Ok(data.into_boxed_slice().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

    fn picture(size: usize) -> Picture {
        Picture {
            data: vec![0; size].into(),
            kind: "image/png",
        }
    }

    /// Answers one connection with `answer`, and says what it was asked.
    async fn host(
        answer: Vec<u8>,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> (SocketAddr, tokio::task::JoinHandle<String>) {
        async fn serve(mut stream: impl AsyncRead + AsyncWrite + Unpin, answer: Vec<u8>) -> String {
            let mut asked = Vec::new();
            while !asked.ends_with(b"\r\n\r\n") {
                match stream.read_u8().await {
                    Ok(byte) => asked.push(byte),
                    Err(_) => break,
                }
            }
            let _ = stream.write_all(&answer).await;
            let _ = stream.shutdown().await;
            String::from_utf8(asked).unwrap()
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            match tls {
                None => serve(stream, answer).await,
                Some(tls) => match tls.accept(stream).await {
                    Ok(stream) => serve(stream, answer).await,
                    Err(_) => "no handshake".into(),
                },
            }
        });
        (at, served)
    }

    fn answer(head: &str, body: &[u8]) -> Vec<u8> {
        [format!("HTTP/1.1 {head}\r\n\r\n").as_bytes(), body].concat()
    }

    fn trusting(cert: Option<&str>) -> Arc<ClientConfig> {
        Arc::new(crate::fetch::web_tls(cert).unwrap())
    }

    #[tokio::test]
    async fn a_picture_is_asked_for_at_the_checked_address_under_its_own_name() {
        // Never looked up here: it is only told to the host.
        let target = Target::parse("http://pictures.example.org/a%20b.png?x=1#y").unwrap();
        let (at, asked) = host(answer("200 OK\r\nContent-Length: 12", PNG), None).await;
        let got = from(&[at], &target, trusting(None), |_| true).await;
        let got = got.unwrap();
        assert_eq!(got, PNG);
        // It takes no more room than it is counted for.
        assert_eq!(got.try_into_mut().unwrap().capacity(), PNG.len());
        let asked = asked.await.unwrap().to_ascii_lowercase();
        let mut lines: Vec<&str> = asked.trim_end().lines().collect();
        assert_eq!(lines.remove(0), "get /a%20b.png?x=1 http/1.1");
        lines.sort();
        // Nothing else is told: no cookie, no referrer and no version.
        assert_eq!(
            lines,
            [
                "accept: image/webp, image/png, image/jpeg, image/gif",
                "connection: close",
                "host: pictures.example.org",
                "user-agent: mozilla/5.0 (compatible; webhook picture fetcher)",
            ]
        );
        // One that doesn't answer is passed over for the next.
        let (at, _) = host(answer("200 OK", PNG), None).await;
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gone = closed.local_addr().unwrap();
        drop(closed);
        let got = from(&[gone, at], &target, trusting(None), |_| true).await;
        assert_eq!(got.unwrap(), PNG);
        let none = from(&[gone], &target, trusting(None), |_| true).await;
        assert_eq!(none, Err(Why::Connection));
    }

    #[tokio::test]
    async fn over_https_the_certificate_must_be_the_names() {
        let names = ["pictures.example.org".to_owned()];
        let (cert, key) = crate::certificate::make_self_signed(&names).unwrap();
        let acceptor = || {
            use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
            let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
            crate::discovery::ordinary_acceptor(certs, key).unwrap()
        };
        for (url, trusted, wanted) in [
            ("https://pictures.example.org/", Some(cert.as_str()), true),
            ("https://pictures.example.org/", None, false),
            ("https://other.example.org/", Some(cert.as_str()), false),
        ] {
            let target = Target::parse(url).unwrap();
            let (at, asked) = host(answer("200 OK", PNG), Some(acceptor())).await;
            let got = from(&[at], &target, trusting(trusted), |_| true).await;
            assert_eq!(got.is_ok(), wanted, "{url}: {got:?}");
            let asked = asked.await.unwrap();
            assert_eq!(asked.starts_with("GET / "), wanted, "{url}: {asked}");
        }
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_whole_picture_is_refused() {
        let large = vec![7; LARGEST + 1];
        for (answer, wanted) in [
            (
                answer("302 Found\r\nLocation: http://127.0.0.1/", b""),
                Err(Why::Status),
            ),
            (answer("404 Not Found", PNG), Err(Why::Status)),
            (answer("206 Partial Content", PNG), Err(Why::Status)),
            // Refused for what it says, before any of it is read.
            (
                answer("200 OK\r\nContent-Length: 2097153", b""),
                Err(Why::Size),
            ),
            (answer("200 OK", &large), Err(Why::Size)),
            (
                answer("200 OK\r\nContent-Length: 50", PNG),
                Err(Why::Connection),
            ),
            (answer("200 OK", &large[1..]), Ok(LARGEST)),
            (b"nonsense\r\n\r\n".to_vec(), Err(Why::Connection)),
        ] {
            let target = Target::parse("http://pictures.example.org/").unwrap();
            let (at, _) = host(answer, None).await;
            let got = from(&[at], &target, trusting(None), |_| true).await;
            assert_eq!(got.map(|data| data.len()), wanted);
        }
        // Nor more than the webhook may have.
        let target = Target::parse("http://pictures.example.org/").unwrap();
        let (at, _) = host(answer("200 OK", &large), None).await;
        let got = from(&[at], &target, trusting(None), |_| false).await;
        assert_eq!(got, Err(Why::Spent));
    }

    #[test]
    fn a_webhooks_hour_is_its_own_and_ends() {
        let (mut memory, start) = (Memory::default(), Instant::now());
        for _ in 0..ASKED {
            assert!(memory.asks(7, start));
        }
        assert!(!memory.asks(7, start) && memory.asks(8, start));
        assert!(memory.fetched(8, FETCHED, start) && !memory.asks(8, start));
        assert!(!memory.fetched(8, 1, start));
        assert!(memory.stores(7, STORED - 1, start) && !memory.stores(7, 2, start));
        assert!(memory.stores(7, 1, start) && memory.stores(8, 1, start));
        let later = start + HOUR;
        assert!(memory.asks(7, later) && memory.asks(8, later) && memory.stores(7, 2, later));
        for webhook in 0..ACCOUNTS as u64 * 2 {
            memory.asks(webhook, later + HOUR * (webhook as u32 / 1000));
        }
        assert!(memory.accounts.len() <= ACCOUNTS + 1);
    }

    #[test]
    fn what_is_remembered_is_a_webhooks_own_and_bounded() {
        let memory = || Memory {
            on: true,
            ..Memory::default()
        };
        let (mut kept, start) = (memory(), Instant::now());
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        kept.remember(7, "a", Some(picture(5)), start);
        kept.remember(7, "b", None, start);
        assert_eq!(kept.recall(7, "a", at(1)), Some(Some(picture(5))));
        assert_eq!(kept.recall(7, "b", at(1)), Some(None));
        assert_eq!(kept.recall(8, "a", at(1)), None);
        // What failed is tried again soon, what worked after an hour.
        assert_eq!(kept.recall(7, "b", at(60)), None);
        assert_eq!(kept.recall(7, "a", at(3599)), Some(Some(picture(5))));
        assert_eq!(kept.recall(7, "a", at(3600)), None);

        // And by itself, without another picture coming.
        kept.sweep(at(3599));
        assert_eq!(kept.shelf.len(), 1);
        kept.sweep(at(3600));
        assert!(kept.shelf.is_empty());
        // Turned off, all of it goes, and what was on its way isn't kept.
        kept.remember(7, "a", Some(picture(5)), start);
        kept.follow(true, vec!["a.example.org".into()]);
        assert_eq!(kept.shelf.len(), 1);
        kept.follow(false, Vec::new());
        kept.remember(7, "b", Some(picture(5)), start);
        assert!(kept.shelf.is_empty());

        let mut memory = memory();
        for n in 0..16 {
            memory.remember(7, &n.to_string(), Some(picture(LARGEST)), at(n));
        }
        assert!(memory.recall(7, "0", at(20)).is_some());
        memory.remember(7, "more", Some(picture(1)), at(21));
        // The one unused longest went, not the first.
        assert!(memory.recall(7, "0", at(22)).is_some());
        assert!(memory.recall(7, "1", at(22)).is_none() && memory.recall(7, "2", at(22)).is_some());
        for n in 0..ENTRIES * 2 {
            memory.remember(9, &format!("x{n}"), None, at(23));
        }
        assert!(memory.shelf.len() <= ENTRIES);
    }

    #[tokio::test]
    async fn what_waits_for_the_servers_own_turns_is_not_taken_for_failed() {
        let gallery = Gallery::default();
        gallery.follow(&json!({"on":true,"names":[]}));
        let one = async |webhook: u64, url: &str| {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(30);
            (gallery.one(webhook, url, &Own::default(), deadline)).await
        };
        let known = |webhook, url: &str| gallery.memory().recall(webhook, url, Instant::now());
        let (named, plain) = ("http://pictures.example.org/", "http://127.0.0.1/");
        // Its lookups from before have not ended: no other webhook's wait for them.
        let own = (gallery.memory().account(7, Instant::now()).lookups).clone();
        let held = own.try_acquire_many_owned(UNENDED as u32).unwrap();
        assert_eq!(one(7, named).await, None);
        assert_eq!(known(7, named), None);
        assert_eq!(gallery.lookups.available_permits(), LOOKUPS);
        assert_eq!(gallery.fetches.available_permits(), FETCHES);
        // An address needs no lookup, and this one is refused for good reason.
        assert_eq!(one(7, plain).await, None);
        assert_eq!(known(7, plain), Some(None));
        drop(held);
        // Everyone's lookups, then everyone's fetches.
        let held = gallery.lookups.acquire_many(LOOKUPS as u32).await.unwrap();
        assert_eq!(one(8, named).await, None);
        drop(held);
        let held = gallery.fetches.acquire_many(FETCHES as u32).await.unwrap();
        assert_eq!(one(8, plain).await, None);
        drop(held);
        assert_eq!((known(8, named), known(8, plain)), (None, None));
        assert_eq!(gallery.memory().accounts[&8].asked, 0);
        assert_eq!(gallery.memory().accounts[&7].asked, 1);
    }

    #[tokio::test]
    async fn without_knowing_its_own_address_the_server_asks_no_one() {
        let gallery = Arc::new(Gallery::default());
        gallery.follow(&json!({"on":true,"names":["voice.invalid"]}));
        let urls = ["http://8.8.8.8/".to_owned()];
        for webhook in [7, 8] {
            let found = gallery.fetch(webhook, &urls, &[]);
            assert_eq!(found.await, [None]);
        }
        let memory = gallery.memory();
        assert!(memory.accounts.is_empty() && memory.shelf.is_empty());
        assert_eq!(memory.said, [Why::Own]);
    }

    #[test]
    fn pictures_go_where_they_were_named() {
        let wanted = |url: &str, spot| Wanted {
            url: url.into(),
            spot,
        };
        let many: Vec<Wanted> = (0..9)
            .map(|n| wanted(&format!("u{}", n / 2 * 2), Spot::Image(n)))
            .chain((0..5).map(|n| wanted(&format!("v{n}"), Spot::Avatar)))
            .collect();
        assert_eq!(addresses(&many), ["u0", "u2", "u4", "u6", "u8", "v0"]);
        let mut embeds = [
            json!({"author":{"name":"a","icon_url":"x"},"footer":{"text":"f"},"title":"t"}),
            json!({"image":{"url":"x"},"thumbnail":{"url":"y"}}),
        ];
        let mut avatar = None;
        for (spot, id) in [
            (Spot::Avatar, "p0"),
            (Spot::AuthorIcon(0), "p1"),
            (Spot::FooterIcon(0), "p2"),
            (Spot::Image(1), "p3"),
            (Spot::Thumbnail(1), "p4"),
            // None of these is there.
            (Spot::Image(0), "p5"),
            (Spot::Image(2), "p5"),
        ] {
            hang(&mut embeds, &mut avatar, spot, id);
        }
        assert_eq!(avatar.as_deref(), Some("p0"));
        assert_eq!(
            embeds,
            [
                json!({"author":{"name":"a","icon_url":"x","icon_picture":"p1"},"footer":{"text":"f","icon_picture":"p2"},"title":"t"}),
                json!({"image":{"url":"x","picture":"p3"},"thumbnail":{"url":"y","picture":"p4"}}),
            ]
        );
    }
}
