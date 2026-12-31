//! Protocol 2 encrypted relay shared by the pipe adapter and native control plane.
//! Only the trusted session owner may supply identity, room and permissions.
#![forbid(unsafe_code)]
// Never write ticket material, credentials or media to logs.
use bytes::Bytes;
use quinn::{Connection, Endpoint, crypto::rustls::QuicServerConfig};
use rustls::{
    crypto::aws_lc_rs as aws,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::timeout,
};

#[cfg(debug_assertions)]
mod rig;

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
type State = Arc<Mutex<Rooms>>;
const MAX_REQUEST: usize = 1024 * 1024;
// A history page includes both archived and live ciphertext, and quoted replies.
const MAX_RESPONSE: usize = 16 * MAX_REQUEST;
const HANDSHAKE: Duration = Duration::from_secs(5);
// Bytes waiting on one stream. Bounded by size rather than count, so a burst
// of small events never closes a healthy client while a history page drains.
const MAX_QUEUED: usize = MAX_RESPONSE + 4 * MAX_REQUEST;
// Connections from accept until their ticket is checked. Retry has already
// validated the source address, so a spoofed address cannot use a quota.
const PENDING_PER_ADDRESS: usize = 16;
const PENDING_TOTAL: usize = 1024;

/// Counts unauthenticated connections per source (an IPv6 /64 counts as one).
#[derive(Default)]
struct Admission {
    by_source: HashMap<IpAddr, usize>,
    total: usize,
}
type Gate = Arc<Mutex<Admission>>;

fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// Held while a connection is unauthenticated; dropping it on any path frees the slot.
struct Pass {
    gate: Gate,
    source: IpAddr,
}
impl Pass {
    fn take(gate: &Gate, ip: IpAddr) -> Option<Self> {
        let source = source(ip);
        let mut admission = gate.lock().unwrap();
        let used = admission.by_source.get(&source).copied().unwrap_or(0);
        if used >= PENDING_PER_ADDRESS || admission.total >= PENDING_TOTAL {
            return None;
        }
        admission.total += 1;
        *admission.by_source.entry(source).or_default() += 1;
        Some(Self {
            gate: gate.clone(),
            source,
        })
    }
}
impl Drop for Pass {
    fn drop(&mut self) {
        let mut admission = self.gate.lock().unwrap();
        admission.total -= 1;
        if let Some(used) = admission.by_source.get_mut(&self.source) {
            *used -= 1;
            if *used == 0 {
                admission.by_source.remove(&self.source);
            }
        }
    }
}

#[derive(Clone)]
struct Queue {
    tx: mpsc::UnboundedSender<Bytes>,
    queued: Arc<AtomicUsize>,
}
impl Queue {
    fn new() -> (Self, mpsc::UnboundedReceiver<Bytes>, Arc<AtomicUsize>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        (
            Self {
                tx,
                queued: queued.clone(),
            },
            rx,
            queued,
        )
    }
    fn push(&self, bytes: Bytes) -> bool {
        let n = bytes.len();
        if self.queued.load(Ordering::Relaxed) + n > MAX_QUEUED {
            return false;
        }
        self.queued.fetch_add(n, Ordering::Relaxed);
        self.tx.send(bytes).is_ok()
    }
}

#[derive(Deserialize)]
pub struct Setup {
    pub bind: SocketAddr,
    pub cert: String,
    pub key: String,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    session: String,
    device: String,
    user: u64,
    sender: u64,
    room: String,
    epoch: u32,
    microphone: bool,
    screenshare: bool,
    bitrate: u32,
    frame_ms: u32,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Command {
    Issue {
        ticket: String,
        grant: Grant,
    },
    Revoke {
        session: String,
    },
    // One record for one session, or one copy shared by many (a broadcast).
    Deliver {
        #[serde(default)]
        session: Option<String>,
        #[serde(default)]
        sessions: Vec<String>,
        record: Value,
        text: bool,
    },
    Update {
        grant: Grant,
    },
    /// What a session's app said it can do (`client.caps`) that the relay
    /// acts on: `red` admits voice datagrams carrying two frames.
    Caps {
        session: String,
        red: bool,
    },
    /// Who receives a session's whispers under `media_epoch`, by session;
    /// nobody closes it. Each session has its own media epochs, from
    /// `WHISPER_EPOCHS` up.
    Whisper {
        session: String,
        media_epoch: u32,
        to: Vec<String>,
    },
    // A renewed certificate for new connections; existing ones continue.
    Renew {
        cert: String,
        key: String,
    },
}

/// Whispers' media epochs start here. A room's epoch is only ever 0 or 1
/// (`Grant::media`), so the two never meet.
pub const WHISPER_EPOCHS: u32 = 0x8000_0000;

struct Budget {
    credit: f64,
    at: Instant,
}
impl Budget {
    fn new() -> Self {
        Self {
            credit: 1152.,
            at: Instant::now(),
        }
    }
    /// `window` is the burst allowed, in seconds of the rate.
    fn admit(&mut self, size: usize, rate: u32, window: f64) -> bool {
        let now = Instant::now();
        let bytes = f64::from(rate) / 8.;
        self.credit = (self.credit + now.duration_since(self.at).as_secs_f64() * bytes)
            .min(bytes * window + 1152.);
        self.at = now;
        if self.credit < size as f64 {
            return false;
        }
        self.credit -= size as f64;
        true
    }
}
struct Peer {
    grant: Grant,
    conn: Connection,
    reliable: [Queue; 2],
    budgets: [Budget; 3],
    /// Declared `voice.red`: its voice datagrams may carry the previous
    /// frame too.
    red: bool,
    /// Its open whispers: the sessions each media epoch is sent to.
    whispers: HashMap<u32, Vec<String>>,
}
#[derive(Default)]
struct Rooms {
    pending: HashMap<String, (Instant, Grant)>,
    peers: HashMap<String, Peer>,
    /// Sessions by granted room, so forwarding visits one room, not every peer.
    members: HashMap<String, HashSet<String>>,
    /// Screen-share video datagrams not queued for a receiver because its
    /// send queue was full, by receiving session and sending user, since
    /// last taken.
    dropped: HashMap<(String, u64), u32>,
    #[cfg(debug_assertions)]
    rig: Option<rig::Rig>,
}

/// The most bytes one voice datagram may hold: the header, SFrame header
/// and tag, and one constant bitrate Opus frame of `duration` ms; with
/// `red`, two frames and a 4-byte redundancy header.
fn voice_limit(rate: u32, duration: u32, red: bool) -> usize {
    let frame = (rate * duration).div_ceil(8000) as usize;
    match red {
        true => 32 + 17 + 16 + 2 * frame + 4,
        false => 32 + 17 + 16 + frame,
    }
}

/// The voice rate a sender's budget is filled at, in bits per second,
/// before per-datagram overhead: twice the frames' rate and the redundancy
/// header with `red`.
fn voice_rate(rate: u32, duration: u32, red: bool) -> u32 {
    match red {
        true => 2 * rate + 4 * 8 * (1000 / duration),
        false => rate,
    }
}
impl Rooms {
    fn join_room(&mut self, id: &str, room: &str) {
        if !room.is_empty() {
            self.members
                .entry(room.to_owned())
                .or_default()
                .insert(id.to_owned());
        }
    }
    fn leave_room(&mut self, id: &str, room: &str) {
        if let Some(set) = self.members.get_mut(room) {
            set.remove(id);
            if set.is_empty() {
                self.members.remove(room);
            }
        }
    }
    fn insert(&mut self, id: String, peer: Peer) {
        let room = peer.grant.room.clone();
        if let Some(old) = self.peers.insert(id.clone(), peer) {
            self.leave_room(&id, &old.grant.room);
        }
        self.join_room(&id, &room);
    }
    fn remove(&mut self, id: &str) -> Option<Peer> {
        let peer = self.peers.remove(id)?;
        self.leave_room(id, &peer.grant.room);
        Some(peer)
    }
    fn revoke(&mut self, id: &str) {
        self.pending.retain(|_, (_, g)| g.session != id);
        // Removing the peer stops its media and new records at once. Records
        // already queued (a kick's reason) drain and finish their streams;
        // the connection closes when they are done or after a short wait.
        if let Some(p) = self.remove(id) {
            let conn = p.conn;
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                conn.close(1u32.into(), b"revoked");
                return;
            };
            runtime.spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                conn.close(1u32.into(), b"revoked");
            });
        }
    }
    fn command(&mut self, cmd: Command) -> Result<()> {
        match cmd {
            Command::Issue { ticket, grant } => {
                if ticket.len() != 64
                    || !ticket.bytes().all(|b| b.is_ascii_hexdigit())
                    || self.pending.contains_key(&ticket)
                {
                    return Err("invalid grant".into());
                }
                if self.pending.len() >= 4096 {
                    return Err("relay ticket capacity reached".into());
                }
                self.revoke(&grant.session);
                self.pending
                    .insert(ticket, (Instant::now() + Duration::from_secs(30), grant));
            }
            Command::Revoke { session } => self.revoke(&session),
            Command::Deliver {
                session,
                sessions,
                record,
                text,
            } => {
                let bytes = Bytes::from(serde_json::to_vec(&record)?);
                for id in session.iter().chain(&sessions) {
                    if let Some(p) = self.peers.get(id)
                        && (bytes.len() > MAX_RESPONSE
                            || !p.reliable[usize::from(text)].push(bytes.clone()))
                    {
                        p.conn.close(2u32.into(), b"slow consumer");
                    }
                }
            }
            Command::Update { grant } => {
                let id = &grant.session.clone();
                for (_, g) in self.pending.values_mut().filter(|(_, g)| g.session == *id) {
                    if (g.user, &g.device, g.sender) != (grant.user, &grant.device, grant.sender) {
                        self.revoke(id);
                        return Err("identity changed before admission".into());
                    }
                    *g = grant.clone();
                }
                if let Some(p) = self.peers.get_mut(id) {
                    if p.grant.user != grant.user
                        || p.grant.device != grant.device
                        || p.grant.sender != grant.sender
                    {
                        let id = id.clone();
                        self.revoke(&id);
                        return Err("identity changed during session".into());
                    }
                    let old = std::mem::replace(&mut p.grant, grant);
                    let room = p.grant.room.clone();
                    if old.room != room {
                        let id = id.clone();
                        self.leave_room(&id, &old.room);
                        self.join_room(&id, &room);
                    }
                }
            }
            Command::Caps { session, red } => {
                if let Some(p) = self.peers.get_mut(&session) {
                    p.red = red;
                }
            }
            Command::Whisper {
                session,
                media_epoch,
                to,
            } => {
                if media_epoch < WHISPER_EPOCHS {
                    return Err("not a whisper's media epoch".into());
                }
                if let Some(p) = self.peers.get_mut(&session) {
                    if to.is_empty() {
                        p.whispers.remove(&media_epoch);
                    } else {
                        p.whispers.insert(media_epoch, to);
                    }
                }
            }
            // Handled by the accept loop, which owns the endpoint.
            Command::Renew { .. } => {}
        }
        Ok(())
    }
    /// `kind` comes from `header`, checked before the lock was taken.
    fn forward(&mut self, id: &str, connection: usize, kind: u8, data: Bytes) {
        let Some(source) = self.peers.get_mut(id) else {
            return;
        };
        let g = &source.grant;
        if source.conn.stable_id() != connection || data[8..16] != g.sender.to_be_bytes() {
            return;
        }
        let epoch = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let whisper = kind == 4;
        // A whisper goes by its own epoch and needs only the microphone
        // right: while a room changes generation, a held grant keeps it.
        let open = match whisper {
            true => source.whispers.contains_key(&epoch),
            false => !g.room.is_empty() && g.epoch != 0 && epoch == g.epoch,
        };
        if !open {
            return;
        }
        // Whispered speech is microphone audio: the same limits and budget.
        let kind = if whisper { 1 } else { kind };
        let rate = match kind {
            1 if g.microphone => g.bitrate.clamp(16000, 128000),
            2 if g.screenshare => 128000,
            3 if g.screenshare => 6_000_000,
            _ => return,
        };
        // Include space for packet headers and authentication tags.
        // The sender uses constant bitrate Opus. Bound the encrypted
        // payload per frame too, allowing the SFrame header and AEAD tag.
        let duration = if kind == 1 && g.frame_ms == 5 { 5 } else { 10 };
        let red = kind == 1 && source.red;
        if kind == 1 && data.len() > voice_limit(rate, duration, red) {
            return;
        }
        let overhead = if kind == 3 {
            rate / 25
        } else {
            65 * 8 * (1000 / duration)
        };
        let rate = if kind == 1 {
            voice_rate(rate, duration, red)
        } else {
            rate
        };
        // A screen-share keyframe arrives as one burst: allow a second of
        // its rate. Speech and its budget are separate, and receivers keep
        // send-buffer room for speech below.
        let window = if kind == 3 { 1.0 } else { 0.5 };
        if !source.budgets[kind as usize - 1].admit(data.len(), rate + overhead, window) {
            return;
        }
        let Rooms {
            peers,
            members,
            dropped,
            #[cfg(debug_assertions)]
            rig,
            ..
        } = self;
        let source = &peers[id].grant;
        // Never both: a whisper is not heard in the room.
        let room = (members.get(&source.room)).filter(|_| !whisper);
        let chosen = peers[id].whispers.get(&epoch).filter(|_| whisper);
        for (member, peer) in (room.into_iter().flatten())
            .chain(chosen.into_iter().flatten())
            .filter_map(|member| Some((member, peers.get(member)?)))
        {
            if peer.grant.user == source.user
                || (!whisper
                    && (peer.grant.room != source.room || peer.grant.epoch != source.epoch))
            {
                continue;
            }
            if peer.conn.datagram_send_buffer_space() < data.len() + reserve(kind) {
                if kind == 3 {
                    let count = dropped.entry((member.clone(), source.user)).or_default();
                    *count = count.saturating_add(1);
                }
                continue;
            }
            #[cfg(debug_assertions)]
            if let Some(rig) = rig.as_mut() {
                if rig.drops(kind) {
                    continue;
                }
                let Some(wait) = rig.wait(member, data.len(), kind, VIDEO_QUEUED, Instant::now())
                else {
                    let count = dropped.entry((member.clone(), source.user)).or_default();
                    *count = count.saturating_add(1);
                    continue;
                };
                if !wait.is_zero()
                    && let Ok(runtime) = tokio::runtime::Handle::try_current()
                {
                    let (conn, data) = (peer.conn.clone(), data.clone());
                    runtime.spawn(async move {
                        tokio::time::sleep(wait).await;
                        let _ = conn.send_datagram(data);
                    });
                    continue;
                }
            }
            let _ = peer.conn.send_datagram(data.clone());
        }
    }
}

/// Each receiver's queue of datagrams waiting to be sent, in bytes.
const SEND_BUFFER: usize = 1024 * 1024;
/// The most screen-share video may fill of a receiver's queue. Speech waits
/// behind whatever is queued, so this bounds how late it can be.
const VIDEO_QUEUED: usize = 256 * 1024;
/// Screen-share audio may go a little further than video, so a share's
/// sound does not stop whenever its picture fills the queue.
const SHARE_AUDIO_QUEUED: usize = VIDEO_QUEUED + 64 * 1024;

/// Room a receiver's queue must still have, beyond the datagram itself, for
/// a datagram of `kind` to be queued. Speech is never held back.
fn reserve(kind: u8) -> usize {
    match kind {
        3 => SEND_BUFFER - VIDEO_QUEUED,
        2 => SEND_BUFFER - SHARE_AUDIO_QUEUED,
        _ => 0,
    }
}

/// The datagram header's shape, checked without any shared state. Returns the kind.
fn header(data: &[u8]) -> Option<u8> {
    if !(33..=1152).contains(&data.len()) {
        return None;
    }
    let kind = data[0];
    let part = u16::from_be_bytes([data[2], data[3]]);
    let count = u16::from_be_bytes([data[4], data[5]]);
    if !(1..=4).contains(&kind)
        || part >= count
        || count > 2048
        || (part + 1 < count && data.len() != 1152)
        || data[6..8] != [0, 0]
        || data[1] > 1
        || (kind != 3 && (count != 1 || data[1] != 0))
    {
        return None;
    }
    Some(kind)
}

fn server_config(cert: &str, key: &str) -> Result<quinn::ServerConfig> {
    let mut provider = aws::default_provider();
    // rustls refuses to start a QUIC connection unless the provider lists
    // TLS13_AES_128_GCM_SHA256, which RFC 9001 uses for Initial packets.
    // It is listed last and the server's order wins, so any client offering
    // AES-256 or ChaCha20 (the Invid app offers only AES-256 first) gets those.
    provider.cipher_suites = vec![
        aws::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![aws::kx_group::X25519MLKEM768];
    let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes())?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![b"invid/2".to_vec()];
    tls.max_early_data_size = 0;
    tls.ignore_client_order = true;
    // QUIC Initial packets use AES-128 independently of the TLS handshake.
    let initial = aws::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .quic_suite()
        .unwrap();
    let crypto = QuicServerConfig::with_initial(Arc::new(tls), initial)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(2u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(SEND_BUFFER);
    server.transport_config(Arc::new(transport));
    Ok(server)
}

fn listen(setup: Setup) -> Result<Endpoint> {
    let server = server_config(&setup.cert, &setup.key)?;
    if setup.bind.ip().is_unspecified() {
        use socket2::{Domain, Protocol, Socket, Type};
        if let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
            && socket.set_only_v6(false).is_ok()
        {
            socket.set_nonblocking(true)?;
            socket.bind(&SocketAddr::from(([0u16; 8], setup.bind.port())).into())?;
            return Ok(Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server),
                socket.into(),
                std::sync::Arc::new(quinn::TokioRuntime),
            )?);
        }
    }
    Ok(Endpoint::server(server, setup.bind)?)
}

async fn records(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut rx: mpsc::UnboundedReceiver<Bytes>,
    queued: Arc<AtomicUsize>,
    events: &mpsc::Sender<Value>,
    id: &str,
    text: bool,
) -> Result<()> {
    let read = async {
        loop {
            let n = recv.read_u32().await? as usize;
            if n == 0 || n > MAX_REQUEST {
                return Err("invalid record".into());
            }
            let mut buf = vec![0; n];
            recv.read_exact(&mut buf).await?;
            let record: Value = serde_json::from_slice(&buf)?;
            events
                .send(json!({"event":"record","session":id,"record":record,"text":text}))
                .await?;
        }
    };
    let write = async {
        while let Some(bytes) = rx.recv().await {
            send.write_u32(bytes.len() as u32).await?;
            send.write_all(&bytes).await?;
            queued.fetch_sub(bytes.len(), Ordering::Relaxed);
        }
        // Revoked: let the last records arrive before the connection closes.
        send.finish()?;
        let _ = timeout(Duration::from_secs(2), send.stopped()).await;
        Ok(())
    };
    tokio::select! {r=read=>r,r=write=>r}
}

async fn serve(
    conn: Connection,
    state: State,
    events: mpsc::Sender<Value>,
    pass: Pass,
) -> Result<()> {
    let (mut send, mut recv) = timeout(HANDSHAKE, conn.accept_bi()).await??;
    let mut token = [0; 64];
    timeout(HANDSHAKE, recv.read_exact(&mut token)).await??;
    let (tx, rx, queued) = Queue::new();
    let (text_tx, text_rx, text_queued) = Queue::new();
    let id = {
        let mut rooms = state.lock().unwrap();
        let (expiry, g) = rooms
            .pending
            .remove(std::str::from_utf8(&token)?)
            .ok_or("unknown ticket")?;
        if expiry <= Instant::now() {
            return Err("expired ticket".into());
        }
        let id = g.session.clone();
        rooms.insert(
            id.clone(),
            Peer {
                grant: g,
                conn: conn.clone(),
                reliable: [tx, text_tx],
                budgets: std::array::from_fn(|_| Budget::new()),
                red: false,
                whispers: HashMap::new(),
            },
        );
        id
    };
    // Authenticated: no longer counts against its source's pending limit.
    drop(pass);
    let datagrams = async {
        loop {
            let data = conn.read_datagram().await?;
            // Junk is dropped before it can contend for the shared lock.
            if let Some(kind) = header(&data) {
                state
                    .lock()
                    .unwrap()
                    .forward(&id, conn.stable_id(), kind, data);
            }
        }
    };
    let result: Result<()> = async {
        send.write_all(&[2]).await?;
        let (mut ts,mut tr)=timeout(HANDSHAKE,conn.accept_bi()).await??;
        if timeout(HANDSHAKE,tr.read_u8()).await??!=b'T'{return Err("missing text stream".into())}
        ts.write_all(&[2]).await?;
        events.send(json!({"event":"joined","session":id})).await?;
        let report = async {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let stats = conn.stats().path;
                events.send(json!({"event":"stats","session":id,"record":{
                    "ping":conn.rtt().as_millis(),"sent":stats.sent_packets,"lost":stats.lost_packets
                }})).await?;
            }
        };
        // A stream ends cleanly only once revoked and drained: wait for both,
        // so the control stream's last records (a kick) are not cut off.
        let streams = async {
            tokio::try_join!(
                records(send, recv, rx, queued, &events, &id, false),
                records(ts, tr, text_rx, text_queued, &events, &id, true)
            )
            .map(|_| ())
        };
        tokio::select! {r=report=>r,r=streams=>r,r=datagrams=>r}
    }
    .await;
    // How it ended, read before closing here makes it "locally closed". A
    // peer that closes right after ending a stream is given a moment.
    let mut reason = conn.close_reason();
    if reason.is_none() && result.is_err() {
        reason = timeout(Duration::from_millis(250), conn.closed())
            .await
            .ok();
    }
    let cause = cause(reason.as_ref());
    conn.close(0u32.into(), b"closed");
    let removed = {
        let mut rooms = state.lock().unwrap();
        if rooms
            .peers
            .get(&id)
            .is_some_and(|p| p.conn.stable_id() == conn.stable_id())
        {
            rooms.remove(&id);
            true
        } else {
            false
        }
    };
    if removed {
        events
            .send(json!({"event":"left","session":id,"cause":cause}))
            .await?;
    }
    result
}

/// Why a connection ended, as others are told: `closed` when the app hung up
/// (application close code 0), otherwise `lost` (a time-out, a reset, a
/// transport or protocol error, or this side closing it as a slow consumer).
fn cause(reason: Option<&quinn::ConnectionError>) -> &'static str {
    match reason {
        Some(quinn::ConnectionError::ApplicationClosed(close))
            if close.error_code == quinn::VarInt::from_u32(0) =>
        {
            "closed"
        }
        _ => "lost",
    }
}

impl Grant {
    /// A new ticket never conveys channel membership or media rights.
    pub fn initial(session: String, device: String, user: u64, sender: u64) -> Self {
        Self {
            session,
            device,
            user,
            sender,
            room: String::new(),
            epoch: 0,
            microphone: false,
            screenshare: false,
            bitrate: 64000,
            frame_ms: 10,
        }
    }

    /// The same session's grant for a confirmed room, or closed again with
    /// no room. Identity is fixed at admission and cannot be set here; the
    /// relay revokes a session whose update disagrees with it.
    pub fn media(
        mut self,
        room: Option<String>,
        microphone: bool,
        screenshare: bool,
        bitrate: u32,
        frame_ms: u32,
    ) -> Self {
        let open = room.as_ref().is_some_and(|room| !room.is_empty());
        self.room = room.filter(|_| open).unwrap_or_default();
        self.epoch = u32::from(open);
        self.microphone = open && microphone;
        self.screenshare = open && screenshare;
        self.bitrate = bitrate;
        self.frame_ms = frame_ms;
        self
    }
}

/// Owns a Quinn endpoint. Dropping the owner closes all active connections.
/// Poll accept independently of the control plane and drain events promptly.
pub struct Relay {
    endpoint: Endpoint,
    state: State,
    gate: Gate,
    events: mpsc::Sender<Value>,
}

impl Relay {
    pub fn bind(setup: Setup) -> Result<(Self, mpsc::Receiver<Value>)> {
        let endpoint = listen(setup)?;
        let (events, outgoing) = mpsc::channel(64);
        #[allow(unused_mut)]
        let mut rooms = Rooms::default();
        #[cfg(debug_assertions)]
        {
            rooms.rig = rig::Rig::from_env();
            if let Some(rig) = &rooms.rig {
                eprintln!("{}", rig.describe());
            }
        }
        Ok((
            Self {
                endpoint,
                state: Arc::new(Mutex::new(rooms)),
                gate: Gate::default(),
                events,
            },
            outgoing,
        ))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Apply a command synchronously, including removal from forwarding maps.
    pub fn apply(&self, command: Command) -> Result<()> {
        if let Command::Renew { cert, key } = command {
            self.endpoint
                .set_server_config(Some(server_config(&cert, &key)?));
            return Ok(());
        }
        self.state
            .lock()
            .map_err(|_| "relay state unavailable")?
            .command(command)
    }

    /// Screen-share video datagrams the relay did not queue for a receiver
    /// because its send queue was full, since last asked: by receiving
    /// session and sending user. Test conditions' losses are not counted.
    pub fn take_dropped(&self) -> HashMap<(String, u64), u32> {
        std::mem::take(&mut self.state.lock().unwrap().dropped)
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        self.state
            .lock()
            .unwrap()
            .pending
            .retain(|_, (end, _)| *end > now);
    }

    /// Poll one incoming connection. The handshake runs under the existing
    /// per-source and global limits. False indicates endpoint shutdown.
    pub async fn accept(&self) -> bool {
        let Some(incoming) = self.endpoint.accept().await else {
            return false;
        };
        if !incoming.remote_address_validated() && incoming.may_retry() {
            let _ = incoming.retry();
            return true;
        }
        let Some(pass) = Pass::take(&self.gate, incoming.remote_address().ip()) else {
            incoming.refuse();
            return true;
        };
        let state = self.state.clone();
        let events = self.events.clone();
        tokio::spawn(async move {
            if let Ok(Ok(conn)) = timeout(HANDSHAKE, incoming).await {
                let _ = serve(conn, state, events, pass).await;
            }
        });
        true
    }

    /// Queue adapter acknowledgements in the same order as peer events.
    pub async fn acknowledge(&self, value: Value) -> Result<()> {
        self.events
            .send(value)
            .await
            .map_err(|_| "event receiver closed".into())
    }

    /// Poll alongside native control tasks. Drop the owner to shut down.
    pub async fn run(&self) {
        let mut sweep = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = sweep.tick() => self.sweep(),
                _ = self.events.closed() => break,
                open = self.accept() => if !open { break; },
            }
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"shutdown");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_never_fills_more_than_a_quarter_of_a_receivers_queue() {
        // Queued when the space left after it is at least the reserve.
        let queued_after = |kind| SEND_BUFFER - reserve(kind);
        assert_eq!(reserve(1), 0);
        assert_eq!(queued_after(3), 256 * 1024);
        assert!(queued_after(2) > queued_after(3) && queued_after(2) <= 320 * 1024);
        assert!(reserve(3) >= 3 * SEND_BUFFER / 4);
    }

    #[test]
    fn pending_ticket_cannot_change_identity() {
        let mut rooms = Rooms::default();
        let mut grant = Grant::initial("s".into(), "d".into(), 7, 8);
        assert!(grant.room.is_empty() && !grant.microphone && !grant.screenshare);
        rooms
            .command(Command::Issue {
                ticket: "aa".repeat(32),
                grant: grant.clone(),
            })
            .unwrap();
        grant.user = 9;
        assert!(rooms.command(Command::Update { grant }).is_err());
        assert!(rooms.pending.is_empty());
    }

    #[test]
    fn pending_connections_are_limited_per_source_and_freed_on_drop() {
        let gate = Gate::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let held: Vec<_> = (0..PENDING_PER_ADDRESS)
            .map(|_| Pass::take(&gate, ip).unwrap())
            .collect();
        assert!(Pass::take(&gate, ip).is_none());
        // An IPv4-mapped address is the same source.
        assert!(Pass::take(&gate, "::ffff:203.0.113.7".parse().unwrap()).is_none());
        assert!(Pass::take(&gate, "203.0.113.8".parse().unwrap()).is_some());
        drop(held);
        assert!(Pass::take(&gate, ip).is_some());
        assert_eq!(gate.lock().unwrap().total, 0);
        assert!(gate.lock().unwrap().by_source.is_empty());
    }

    #[test]
    fn an_ipv6_64_is_one_source_and_the_total_is_capped() {
        let gate = Gate::default();
        let held: Vec<_> = (0..PENDING_PER_ADDRESS)
            .map(|i| {
                Pass::take(&gate, format!("2001:db8:1:2::{:x}", i + 1).parse().unwrap()).unwrap()
            })
            .collect();
        assert!(Pass::take(&gate, "2001:db8:1:2:ffff::1".parse().unwrap()).is_none());
        assert!(Pass::take(&gate, "2001:db8:1:3::1".parse().unwrap()).is_some());
        drop(held);
        let many: Vec<_> = (0..PENDING_TOTAL)
            .filter_map(|i| {
                Pass::take(
                    &gate,
                    IpAddr::from([10, (i >> 16) as u8, (i >> 8) as u8, i as u8]),
                )
            })
            .collect();
        assert_eq!(many.len(), PENDING_TOTAL);
        assert!(Pass::take(&gate, "198.51.100.1".parse().unwrap()).is_none());
    }

    #[test]
    fn only_a_clean_hang_up_counts_as_closed() {
        use quinn::{
            ApplicationClose, ConnectionClose, ConnectionError, TransportErrorCode, VarInt,
        };
        let app = |code: u32| {
            ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt::from_u32(code),
                reason: Bytes::from_static(b"session ended"),
            })
        };
        assert_eq!(cause(Some(&app(0))), "closed");
        assert_eq!(cause(Some(&app(1))), "lost");
        assert_eq!(cause(Some(&ConnectionError::TimedOut)), "lost");
        assert_eq!(cause(Some(&ConnectionError::Reset)), "lost");
        assert_eq!(cause(Some(&ConnectionError::LocallyClosed)), "lost");
        let transport = ConnectionError::ConnectionClosed(ConnectionClose {
            error_code: TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type: None,
            reason: Bytes::new(),
        });
        assert_eq!(cause(Some(&transport)), "lost");
        assert_eq!(cause(None), "lost");
    }

    #[test]
    fn headers_are_checked_without_state() {
        let mut data = vec![0u8; 64];
        data[0] = 1;
        data[5] = 1;
        assert_eq!(header(&data), Some(1));
        // Whispered audio has the microphone's shape: one part, no flags.
        data[0] = 4;
        assert_eq!(header(&data), Some(4));
        data[1] = 1;
        assert_eq!(header(&data), None);
        data[1] = 0;
        data[5] = 2;
        assert_eq!(header(&data), None);
        data[5] = 1;
        for kind in [0, 5] {
            data[0] = kind;
            assert_eq!(header(&data), None);
        }
        assert_eq!(header(&[1u8; 20]), None);
    }

    #[test]
    fn a_red_sender_may_carry_two_frames_and_a_header() {
        // 64 kbit/s in 10 ms frames: 80 bytes of Opus a frame.
        assert_eq!(voice_limit(64000, 10, false), 65 + 80);
        assert_eq!(voice_limit(64000, 10, true), 65 + 160 + 4);
        assert_eq!(voice_limit(128000, 5, false), 65 + 80);
        assert_eq!(voice_limit(128000, 5, true), 65 + 164);
        assert_eq!(voice_rate(64000, 10, false), 64000);
        assert_eq!(voice_rate(64000, 10, true), 128000 + 3200);
        // A second of redundant speech fits the budget the relay fills.
        let mut budget = Budget::new();
        let size = voice_limit(64000, 10, true);
        let rate = voice_rate(64000, 10, true) + 65 * 8 * 100;
        budget.at = Instant::now() - Duration::from_millis(500);
        budget.credit = 0.;
        // Half a second of 10 ms datagrams arrives within the half second.
        let sent = (0..50).filter(|_| budget.admit(size, rate, 0.5)).count();
        assert_eq!(sent, 50);
        let mut plain = Budget::new();
        plain.at = Instant::now() - Duration::from_millis(500);
        plain.credit = 0.;
        let sent = (0..50)
            .filter(|_| plain.admit(size, 64000 + 65 * 8 * 100, 0.5))
            .count();
        assert!(sent < 40, "{sent}");
    }

    #[test]
    fn caps_for_an_unknown_session_change_nothing() {
        let mut rooms = Rooms::default();
        rooms
            .command(Command::Caps {
                session: "nobody".into(),
                red: true,
            })
            .unwrap();
        let caps: Command =
            serde_json::from_value(json!({"op":"caps","session":"s","red":true})).unwrap();
        assert!(matches!(caps, Command::Caps { red: true, .. }));
        assert!(rooms.dropped.is_empty());
    }

    #[test]
    fn a_whisper_never_shares_a_rooms_epoch() {
        let grant = Grant::initial("s".into(), "d".into(), 7, 8);
        for room in [None, Some(String::new()), Some("g".to_owned())] {
            let epoch = grant.clone().media(room, true, true, 64000, 10).epoch;
            assert!(epoch <= 1);
            assert!(epoch < WHISPER_EPOCHS);
        }
        let mut rooms = Rooms::default();
        let mut whisper = |media_epoch| {
            rooms.command(Command::Whisper {
                session: "nobody".into(),
                media_epoch,
                to: vec!["t".into()],
            })
        };
        assert!(whisper(1).is_err() && whisper(WHISPER_EPOCHS - 1).is_err());
        assert!(whisper(WHISPER_EPOCHS).is_ok());
    }

    #[test]
    fn a_keyframe_may_burst_a_second_of_its_rate() {
        let mut budget = Budget::new();
        budget.at -= Duration::from_secs(10);
        let rate = 6_000_000;
        let second = rate as usize / 8;
        assert!(budget.admit(second, rate, 1.0));
        let mut half = Budget::new();
        half.at -= Duration::from_secs(10);
        assert!(!half.admit(second, rate, 0.5));
    }
}
