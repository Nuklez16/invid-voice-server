//! The service as it runs in production: storage, the certificate, the port
//! applications connect to over HTTPS and QUIC, and an orderly stop.
use crate::{
    certificate::{self, Certificate},
    discovery::{self, Info},
    fetch, log,
    pass::Keys,
    sessions::{Security, Sessions},
    store,
};
use invid_relay::{Relay, Setup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

type Failure = Box<dyn std::error::Error>;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Invid's keys as they were when this version was built, used until newer
/// ones are fetched.
const BUNDLED_KEYS: &[u8] = include_bytes!("../../../keys/invid-voice-keys.json");

pub struct Options {
    pub data: PathBuf,
    /// Where Invid's public keys come from: a URL, or a JWKS file in development.
    pub keys: Option<String>,
}

/// Where the database, certificate and files live unless told otherwise.
pub fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("INVID_VOICE_DATA").filter(|dir| !dir.is_empty()) {
        return dir.into();
    }
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
        return PathBuf::from(base).join("InvidVoice");
    }
    "/var/lib/invid-voice".into()
}

/// One listener for IPv4 and IPv6 where the system allows it.
fn listen(port: u16) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let dual = || -> io::Result<std::net::TcpListener> {
        let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_only_v6(false)?;
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
        socket.listen(1024)?;
        Ok(socket.into())
    };
    let listener = match dual() {
        Ok(listener) => listener,
        // No IPv6 on this machine.
        Err(_) => std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?,
    };
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

/// Completes when the service is asked to stop: Ctrl+C, a terminate signal,
/// or the tray that started it closing its end of standard input.
async fn stopped() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::terminate()) {
                Ok(mut signal) => {
                    signal.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await
    };
    let tray = async {
        if std::env::var("INVID_VOICE_RUN").as_deref() != Ok("tray") {
            return std::future::pending::<()>().await;
        }
        // The server never outlives the tray: its pipe ends when the tray does.
        let ended = tokio::task::spawn_blocking(|| {
            use std::io::Read;
            let mut sink = [0u8; 256];
            let mut input = std::io::stdin().lock();
            while input.read(&mut sink).is_ok_and(|read| read > 0) {}
        });
        let _ = ended.await;
    };
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
        () = tray => {}
    }
}

fn tls_settings(db: &rusqlite::Connection) -> rusqlite::Result<certificate::Settings> {
    Ok(certificate::Settings {
        mode: store::setting(db, "tlsMode")?,
        domain: store::setting(db, "domain")?,
        acme_email: store::setting(db, "acmeEmail")?,
        cert_file: store::setting(db, "certFile")?,
        key_file: store::setting(db, "keyFile")?,
        public_ip: store::setting(db, "publicIp")?,
    })
}

/// systemd supplies a private runtime directory. Setup codes and credentials
/// never go in the readiness record.
fn ready(certificate: &Certificate) {
    let supplied = std::env::var("RUNTIME_DIRECTORY").ok();
    if !cfg!(target_os = "linux")
        || supplied.as_deref() != Some("/run/invid-voice")
        || !certificate.problem.is_empty()
    {
        return;
    }
    let ready = Path::new("/run/invid-voice/ready");
    let new = ready.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let record = format!("{} {VERSION}", std::process::id());
    if certificate::write_private(&new, &record).is_ok() {
        let _ = std::fs::rename(&new, ready);
    }
}

/// Runs the server until it is asked to stop.
pub fn run(options: Options) -> Result<(), Failure> {
    std::fs::create_dir_all(&options.data)?;
    let db = store::open(&options.data.join("voice.db"))?;
    let setting = |key: &str| store::setting(&db, key);
    let port: u16 = setting("clientPort")?.parse()?;
    let name = setting("serverName")?;
    let password = Some(setting("serverPassword")?).filter(|hash| !hash.is_empty());
    let info = Info {
        protocol: 2,
        server_id: setting("serverId")?,
        name: name.clone(),
        name_colour: Some(setting("nameColour")?).filter(|colour| !colour.is_empty()),
        password_required: password.is_some(),
        online: 0,
        max_users: setting("maxUsers")?.parse()?,
        version: VERSION,
        features: &[],
    };
    let certificate =
        certificate::load(&options.data, &tls_settings(&db)?).map_err(|e| e.to_string())?;
    let first = store::first_run(&db)?;
    let banned = db
        .prepare("SELECT member_id FROM bans")?
        .query_map([], |row| row.get::<_, i64>(0))?
        .map(|id| Ok(u64::try_from(id?)?))
        .collect::<Result<std::collections::HashSet<u64>, Failure>>()?;
    let files = options.data.join("files");
    std::fs::create_dir_all(&files)?;
    let version = db.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?;
    // The bundled copy is filled in when a release is built; without it the
    // first connection fetches the keys.
    let keys = Keys::from_jwks(BUNDLED_KEYS).unwrap_or_else(|_| Keys::none());
    let security = Security {
        database: crate::device::Worker::start(db, version)?,
        keys: std::sync::RwLock::new(Arc::new(keys)),
        source: Some(fetch::Source::new(options.keys)),
        password: std::sync::RwLock::new(password.map(Zeroizing::new)),
        adopt: true,
        banned: std::sync::RwLock::new(Arc::new(banned)),
        files: Some(files),
    };
    let certs = CertificateDer::pem_slice_iter(certificate.cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let acceptor = discovery::acceptor(
        certs,
        PrivateKeyDer::from_pem_slice(certificate.key.as_bytes())?,
    )?;
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async move {
        let listener = listen(port).map_err(|e| format!("Port {port} could not be opened: {e}"))?;
        let (relay, mut events) = Relay::bind(Setup {
            bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            cert: certificate.cert.clone(),
            key: certificate.key.clone(),
        })
        .map_err(|e| format!("The QUIC relay did not start on UDP port {port}: {e}"))?;
        let relay = Arc::new(relay);
        let sessions = Arc::new(Sessions::new(security, &info, relay.clone()));
        log::info("server", format!("Invid Voice Server {VERSION}: \"{name}\" ({})", info.server_id));
        log::info("server", format!("Apps connect on port {port} (TLS, {})", certificate.mode));
        if certificate.mode == "self-signed" {
            log::info("server", format!("Certificate fingerprint: {}", certificate.fingerprint));
        }
        if let Some((code, key)) = first {
            log::info("server", "First start. Open the web panel and finish setup with this code:");
            log::info("server", format!("  Setup code:     {code}"));
            if let Some(key) = key {
                log::info("server", format!("  Privilege key:  {key}  (redeem in the app to become admin)"));
            }
        }
        ready(&certificate);
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let pump = async {
            loop {
                tokio::select! {
                    _ = tick.tick() => sessions.expire(),
                    event = events.recv() => match event {
                        Some(event) => sessions.event(event),
                        None => break,
                    },
                }
            }
        };
        let stop = async {
            stopped().await;
            log::info("server", "Stopping");
            sessions.close_all("The server is shutting down.");
            // Long enough for the last records to leave.
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        let result: io::Result<()> = tokio::select! {
            result = discovery::serve(acceptor, listener, info, Some(sessions.clone()), stop) => result,
            _ = relay.run() => Err(io::Error::other("relay stopped")),
            _ = sessions.presence() => Err(io::Error::other("presence stopped")),
            _ = sessions.monitor() => Err(io::Error::other("policy monitor stopped")),
            _ = pump => Err(io::Error::other("session owner stopped")),
        };
        result.map_err(Failure::from)
    })
}
