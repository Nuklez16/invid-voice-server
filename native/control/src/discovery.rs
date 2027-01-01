//! Loopback Protocol 2 endpoints for staged database copies. Discovery is
//! read-only. The opt-in admission runner also binds the native QUIC relay.
use crate::{
    pass::Keys,
    sessions::{Security, Sessions},
    transfer::{self, Pulse},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use invid_relay::{Relay, Setup};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs as aws,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::Serialize;
use std::{convert::Infallible, io, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

/// The optional parts of the protocol this server carries out, as apps
/// check for them in `hello` and `/api/info`.
pub(crate) const FEATURES: &[&str] = &[
    "categories",
    "channel.description",
    "channel.limit",
    "members.list",
    "member.leave",
    "category.image",
    "share.viewers",
    "channel.password",
    "poll.create",
    "watch",
    "watch.stop",
    "member.gone",
    "share.feedback",
    "voice.red",
    "watch.sync",
    "channel.afk",
    "link.preview",
    "member.nickname",
    "member.status",
    "invite",
    "invite.member",
    "voice.record",
    "voice.priority",
    "voice.whisper",
    "watch.twitch",
    "server.address",
    "invite.open",
    "client.info",
    "server.icon",
    "server.update",
    "voice.device",
    "webhook",
    "bot",
    "command",
];

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(super) struct Info {
    pub(super) protocol: u8,
    pub(super) server_id: String,
    pub(super) name: String,
    /// Sent to signed-in apps, not part of the public description.
    #[serde(skip)]
    pub(super) name_colour: Option<String>,
    /// For invite links; also only for signed-in apps.
    #[serde(skip)]
    pub(super) address: Option<crate::store::Address>,
    /// The server's own emoji as `emojis` lists them: also not public.
    #[serde(skip)]
    pub(super) emojis: Vec<serde_json::Value>,
    /// The path of the server's icon, or null: also not public.
    #[serde(skip)]
    pub(super) icon: serde_json::Value,
    pub(super) password_required: bool,
    pub(super) online: usize,
    pub(super) max_users: u32,
    pub(super) version: &'static str,
    pub(super) features: &'static [&'static str],
}

// Use the same snapshot for integrity checks and settings. Do not fetch
// the password hash into the HTTP process's response state.
pub(super) fn snapshot(
    path: &Path,
    keys: Option<Keys>,
) -> Result<(Info, Option<Security>), Box<dyn std::error::Error>> {
    let flags = if keys.is_some() {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let mut conn = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    conn.busy_timeout(Duration::from_millis(500))?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
    if keys.is_none() {
        conn.execute_batch("PRAGMA query_only=ON;")?;
    }
    let tx = conn.transaction()?;
    crate::validate_snapshot(&tx, crate::store::SCHEMA_VERSION)?;
    let setting = |key: &str| {
        tx.query_row("SELECT value FROM settings WHERE key=?1", [key], |row| {
            row.get::<_, String>(0)
        })
        .optional()
    };
    let max_users = setting("maxUsers")?
        .as_deref()
        .unwrap_or("64")
        .parse::<u32>()?;
    let info = Info {
        protocol: 2,
        server_id: setting("serverId")?.ok_or("missing identity")?,
        name: setting("serverName")?.unwrap_or_else(|| "Invid Voice Server".into()),
        name_colour: setting("nameColour")?.filter(|colour| !colour.is_empty()),
        address: crate::store::advertised(&tx)?,
        emojis: crate::admin::emojis(&tx)?,
        icon: crate::icon::current(&tx)?,
        password_required: tx
            .prepare("SELECT 1 FROM settings WHERE key='serverPassword' AND value<>''")?
            .exists([])?,
        online: 0,
        max_users,
        version: env!("CARGO_PKG_VERSION"),
        features: FEATURES,
    };
    let encoded = serde_json::to_vec(&info)?;
    if encoded.len() > 65536 || info.server_id.trim().is_empty() || max_users == 0 {
        return Err("invalid server configuration".into());
    }
    let security = if let Some(keys) = keys {
        let password = setting("serverPassword")?
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        let banned = tx
            .prepare("SELECT member_id FROM bans")?
            .query_map([], |row| row.get::<_, i64>(0))?
            .map(|id| Ok(u64::try_from(id?)?))
            .collect::<Result<std::collections::HashSet<u64>, Box<dyn std::error::Error>>>()?;
        let version = tx.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?;
        tx.commit()?;
        Some(Security {
            database: crate::device::Worker::start(conn, version)?,

            password: std::sync::RwLock::new(password),
            adopt: false,
            banned: std::sync::RwLock::new(std::sync::Arc::new(banned)),
            files: path.parent().map(|dir| dir.join("files")),
            keys: std::sync::RwLock::new(Arc::new(keys)),
            source: None,
        })
    } else {
        tx.commit()?;
        None
    };
    Ok((info, security))
}

fn tls(cert: &Path, key: &Path) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    acceptor(certs, PrivateKeyDer::from_pem_file(key)?)
}

/// TLS 1.3 only, with the hybrid key exchange the applications use.
pub(super) fn acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let suites = vec![
        aws::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    accepting(certs, key, suites, vec![aws::kx_group::X25519MLKEM768])
}

/// TLS 1.3 only too, for the integrations port: with the ordinary key
/// exchanges as well, and the one cipher every TLS 1.3 client has, because
/// programs that post to webhooks rarely know the hybrid one.
pub(super) fn ordinary_acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let suites = vec![
        aws::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        aws::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    let groups = vec![
        aws::kx_group::X25519MLKEM768,
        aws::kx_group::X25519,
        aws::kx_group::SECP256R1,
        aws::kx_group::SECP384R1,
    ];
    accepting(certs, key, suites, groups)
}

fn accepting(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    suites: Vec<rustls::SupportedCipherSuite>,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let mut provider = aws::default_provider();
    provider.cipher_suites = suites;
    provider.kx_groups = groups;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.ignore_client_order = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn route(
    request: Request<Incoming>,
    mut info: Info,
    sessions: Option<Arc<Sessions>>,
    peer: std::net::IpAddr,
    pulse: Pulse,
) -> Result<transfer::Reply, Infallible> {
    // File transfers answer for themselves; everything else is small JSON.
    let request = match &sessions {
        Some(owner) => match transfer::route(request, owner, &pulse).await {
            Ok(reply) => return Ok(reply),
            Err(request) => *request,
        },
        None => request,
    };
    let (status, data) = match (request.method(), request.uri().path()) {
        (&Method::GET, "/api/info") => {
            if let Some(owner) = sessions {
                owner.describe(&mut info);
            }
            (
                StatusCode::OK,
                Bytes::from(serde_json::to_vec(&info).expect("server metadata")),
            )
        }
        (&Method::POST, "/api/session") if sessions.is_some() => {
            sessions.unwrap().login(peer, request).await
        }
        (&Method::OPTIONS, _) => (StatusCode::NO_CONTENT, Bytes::new()),
        _ => (
            StatusCode::NOT_FOUND,
            Bytes::from_static(br#"{"ok":false,"code":"not_found"}"#),
        ),
    };
    let response = transfer::cors(Response::builder())
        .status(status)
        .header("Cache-Control", "no-store")
        .header("Content-Type", "application/json; charset=utf-8")
        .body(Full::new(data).map_err(|never| match never {}).boxed())
        .expect("fixed valid headers");
    Ok(response)
}

/// Answers HTTPS requests until `shutdown` completes.
pub(super) async fn serve(
    acceptor: Arc<std::sync::RwLock<TlsAcceptor>>,
    listener: TcpListener,
    metadata: Info,
    owner: Option<Arc<Sessions>>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(64));
    tokio::pin!(shutdown);
    loop {
        let (socket, peer) = tokio::select! {
            () = &mut shutdown => return Ok(()),
            // A connection that fails before it is accepted is the peer's problem.
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let tls = acceptor.read().expect("tls").clone();
        let info = metadata.clone();
        let sessions = owner.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(5), tls.accept(socket)).await else {
                return;
            };
            let pulse = Pulse::new();
            let moving = pulse.clone();
            let conn = http1::Builder::new()
                .keep_alive(false)
                .max_headers(64)
                .max_buf_size(16384)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |req| {
                        route(
                            req,
                            info.clone(),
                            sessions.clone(),
                            peer.ip(),
                            pulse.clone(),
                        )
                    }),
                );
            // A request has ten seconds, and a transfer as long as it keeps moving.
            let stalled = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if moving.idle() >= 10_000 {
                        break;
                    }
                }
            };
            tokio::select! {
                _ = conn => {}
                _ = stalled => {}
            }
        });
    }
}

/// Webhook posts for tests of what comes after the integrations port, which
/// the staged service doesn't have: a debug build of it started with `INVID_STAGED_POSTS` reads one
/// from each line of standard input, `{ webhookId, token, body, name, embeds }`, and
/// prints what became of it.
async fn staged_posts(sessions: Arc<Sessions>) {
    if !cfg!(debug_assertions) || std::env::var_os("INVID_STAGED_POSTS").is_none() {
        return std::future::pending().await;
    }
    let (lines, mut posts) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    std::thread::spawn(move || {
        for line in io::stdin().lines().map_while(Result::ok) {
            let _ = lines.send(serde_json::from_str(&line).unwrap_or_default());
        }
    });
    while let Some(line) = posts.recv().await {
        let text = |field: &str| line[field].as_str().map(str::to_owned);
        let done = sessions
            .webhook_post(crate::webhook_device::Post {
                webhook: line["webhookId"].as_u64().unwrap_or(0),
                hash: crate::webhook::hashed(line["token"].as_str().unwrap_or("")),
                body: text("body").unwrap_or_default(),
                name: text("name"),
                embeds: line["embeds"].as_array().cloned().unwrap_or_default(),
                ..Default::default()
            })
            .await;
        println!(
            "{}",
            match done {
                Ok(message) => serde_json::json!({"message": message}),
                Err(why) => serde_json::json!({"refused": format!("{why:?}")}),
            }
        );
    }
    std::future::pending().await
}

/// Validate all input before opening a socket. The printed address is for the
/// local compatibility harness. Database operations never run on the listener.
pub fn run(db: &Path, cert: &Path, key: &Path) -> Result<(), Box<dyn std::error::Error>> {
    run_with_keys(db, cert, key, None)
}

pub fn run_with_keys(
    db: &Path,
    cert: &Path,
    key: &Path,
    jwks: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    let keys = if let Some(file) = jwks {
        let mut bytes = Vec::new();
        std::fs::File::open(file)?
            .take(262145)
            .read_to_end(&mut bytes)?;
        Some(Keys::from_jwks(&bytes).map_err(|_| "invalid key set")?)
    } else {
        None
    };
    let (info, security) = snapshot(db, keys)?;
    let acceptor = Arc::new(std::sync::RwLock::new(tls(cert, key)?));
    let pem = if security.is_some() {
        Some((
            std::fs::read_to_string(cert)?,
            std::fs::read_to_string(key)?,
        ))
    } else {
        None
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            // Tests restart the service where it was; otherwise any free port.
            let port = std::env::var("INVID_STAGED_PORT")
                .ok()
                .and_then(|port| port.parse().ok())
                .unwrap_or(0);
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
            // The harness reads the address from the first line.
            println!("{}", listener.local_addr()?);
            let stop = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            let (Some(security), Some((cert, key))) = (security, pem) else {
                return serve(acceptor, listener, info, None, stop).await;
            };
            let (relay, mut events) = Relay::bind(Setup {
                bind: listener.local_addr()?,
                cert,
                key,
            })
            .map_err(|_| io::Error::other("cannot start relay"))?;
            let relay = Arc::new(relay);
            let sessions = Arc::new(Sessions::new(security, &info, relay.clone()));
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            let pump = async {
                loop {
                    tokio::select! {
                        _=tick.tick()=>sessions.expire(),
                        event=events.recv()=>match event{Some(e)=>sessions.event(e),None=>break},
                    }
                }
            };
            tokio::select! {
                result=serve(acceptor,listener,info,Some(sessions.clone()),stop)=>result,
                _=relay.run()=>Err(io::Error::other("relay stopped")),
                _=sessions.presence()=>Err(io::Error::other("presence stopped")),
                _=sessions.follow_commands()=>Err(io::Error::other("commands stopped")),
                _=sessions.monitor()=>Err(io::Error::other("policy monitor stopped")),
                _=sessions.pulse()=>Err(io::Error::other("feedback stopped")),
                _=staged_posts(sessions.clone())=>Err(io::Error::other("test posts stopped")),
                _=pump=>Err(io::Error::other("session owner stopped")),
            }
        })?;
    Ok(())
}
