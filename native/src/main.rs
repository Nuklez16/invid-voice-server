// The parent process is the sole source of identity, room and permissions.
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
    collections::HashMap,
    error::Error,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::mpsc,
    time::timeout,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
type State = Arc<Mutex<Rooms>>;
const MAX_REQUEST: usize = 1024 * 1024;
// A history page includes both archived and live ciphertext, and quoted replies.
const MAX_RESPONSE: usize = 16 * MAX_REQUEST;
const HANDSHAKE: Duration = Duration::from_secs(5);
// Bytes waiting on one stream. Bounded by size rather than count, so a burst
// of small events never closes a healthy client while a history page drains.
const MAX_QUEUED: usize = MAX_RESPONSE + 4 * MAX_REQUEST;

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
struct Setup {
    bind: SocketAddr,
    cert: String,
    key: String,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Grant {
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
enum Command {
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
}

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
    fn admit(&mut self, size: usize, rate: u32) -> bool {
        let now = Instant::now();
        let bytes = f64::from(rate) / 8.;
        self.credit = (self.credit + now.duration_since(self.at).as_secs_f64() * bytes)
            .min(bytes * 0.5 + 1152.);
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
}
#[derive(Default)]
struct Rooms {
    pending: HashMap<String, (Instant, Grant)>,
    peers: HashMap<String, Peer>,
}
impl Rooms {
    fn revoke(&mut self, id: &str) {
        self.pending.retain(|_, (_, g)| g.session != id);
        // Removing the peer stops its media and new records at once. Records
        // already queued (a kick's reason) drain and finish their streams;
        // the connection closes when they are done or after a short wait.
        if let Some(p) = self.peers.remove(id) {
            let conn = p.conn;
            tokio::spawn(async move {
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
                let id = &grant.session;
                for (_, g) in self.pending.values_mut().filter(|(_, g)| g.session == *id) {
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
                    p.grant = grant;
                }
            }
        }
        Ok(())
    }
    fn forward(&mut self, id: &str, connection: usize, data: Bytes) {
        if !(33..=1152).contains(&data.len()) {
            return;
        }
        let kind = data[0];
        let part = u16::from_be_bytes([data[2], data[3]]);
        let count = u16::from_be_bytes([data[4], data[5]]);
        if !(1..=3).contains(&kind)
            || part >= count
            || count > 2048
            || (part + 1 < count && data.len() != 1152)
            || data[6..8] != [0, 0]
            || data[1] > 1
            || (kind != 3 && (count != 1 || data[1] != 0))
        {
            return;
        }
        let Some(source) = self.peers.get_mut(id) else {
            return;
        };
        let g = &source.grant;
        if source.conn.stable_id() != connection
            || g.room.is_empty()
            || g.epoch == 0
            || data[8..16] != g.sender.to_be_bytes()
            || data[16..20] != g.epoch.to_be_bytes()
        {
            return;
        }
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
        if kind == 1 && data.len() > 32 + 17 + 16 + (rate * duration).div_ceil(8000) as usize {
            return;
        }
        let overhead = if kind == 3 {
            rate / 25
        } else {
            65 * 8 * (1000 / duration)
        };
        if !source.budgets[kind as usize - 1].admit(data.len(), rate + overhead) {
            return;
        }
        let source = &self.peers[id].grant;
        for peer in self.peers.values() {
            if peer.grant.user == source.user
                || peer.grant.room != source.room
                || peer.grant.epoch != source.epoch
            {
                continue;
            }
            // Leave room for speech when a large keyframe is queued.
            let reserve = match kind {
                3 => 65536,
                2 => 16384,
                _ => 0,
            };
            if peer.conn.datagram_send_buffer_space() >= data.len() + reserve {
                let _ = peer.conn.send_datagram(data.clone());
            }
        }
    }
}

fn listen(setup: Setup) -> Result<Endpoint> {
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
    let certs = CertificateDer::pem_slice_iter(setup.cert.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(setup.key.as_bytes())?;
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
        .datagram_send_buffer_size(1024 * 1024);
    server.transport_config(Arc::new(transport));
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

async fn serve(conn: Connection, state: State, events: mpsc::Sender<Value>) -> Result<()> {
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
        rooms.peers.insert(
            id.clone(),
            Peer {
                grant: g,
                conn: conn.clone(),
                reliable: [tx, text_tx],
                budgets: std::array::from_fn(|_| Budget::new()),
            },
        );
        id
    };
    let datagrams = async {
        loop {
            let data = conn.read_datagram().await?;
            state.lock().unwrap().forward(&id, conn.stable_id(), data);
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
    conn.close(0u32.into(), b"closed");
    let removed = {
        let mut rooms = state.lock().unwrap();
        if rooms
            .peers
            .get(&id)
            .is_some_and(|p| p.conn.stable_id() == conn.stable_id())
        {
            rooms.peers.remove(&id);
            true
        } else {
            false
        }
    };
    if removed {
        events.send(json!({"event":"left","session":id})).await?;
    }
    result
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let setup = serde_json::from_str(&lines.next_line().await?.ok_or("missing configuration")?)?;
    let endpoint = listen(setup)?;
    let state = State::default();
    let (events, mut outgoing) = mpsc::channel::<Value>(64);
    events
        .send(json!({"event":"ready","port":endpoint.local_addr()?.port()}))
        .await?;
    let mut writer = tokio::spawn(async move {
        let mut output = tokio::io::stdout();
        while let Some(value) = outgoing.recv().await {
            let mut line = serde_json::to_vec(&value)?;
            line.push(b'\n');
            output.write_all(&line).await?;
            output.flush().await?;
        }
        std::io::Result::Ok(())
    });
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _=&mut writer=>break,
            _=sweep.tick()=>state.lock().unwrap().pending.retain(|_,(end,_)| *end>Instant::now()),
            line=lines.next_line()=>{
                let Some(line)=line? else {break};
                // One bad command must never take every session down with
                // the process. Log only the position: lines carry tickets.
                match serde_json::from_str::<Command>(&line) {
                    Ok(command) => if let Err(error) = state.lock().unwrap().command(command) {
                        eprintln!("relay: command refused: {error}");
                    },
                    Err(error) => eprintln!("relay: unreadable command ({:?} at column {})", error.classify(), error.column()),
                }
            }
            incoming=endpoint.accept()=>{
                let Some(incoming)=incoming else {break};
                if !incoming.remote_address_validated() && incoming.may_retry(){let _=incoming.retry();continue;}
                let state=state.clone();
                let events=events.clone();
                tokio::spawn(async move{
                    if let Ok(Ok(conn))=timeout(HANDSHAKE,incoming).await{let _=serve(conn,state,events).await;}
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"shutdown");
    Ok(())
}
