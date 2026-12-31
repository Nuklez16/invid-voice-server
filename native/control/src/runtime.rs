//! The service as it runs in production: storage, the certificate, the port
//! applications connect to over HTTPS and QUIC, and an orderly stop.
use crate::{
    certificate::{self, Certificate},
    discovery::{self, Info},
    fetch, log,
    sessions::{Security, Sessions},
    store,
};
use invid_relay::{Command, Relay, Setup};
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

/// Completes when the service is asked to stop: Ctrl+C, a terminate signal
/// (or on Windows Ctrl+Break, the console closing or shutdown), or the tray
/// that started it closing its end of standard input.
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
        // WinSW stops the service with Ctrl+C (above); a console closing, a
        // sign-out or a shutdown ends it the same way.
        #[cfg(windows)]
        {
            use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
            let (Ok(mut brk), Ok(mut close), Ok(mut shutdown)) =
                (ctrl_break(), ctrl_close(), ctrl_shutdown())
            else {
                return std::future::pending::<()>().await;
            };
            tokio::select! {
                _ = brk.recv() => {}
                _ = close.recv() => {}
                _ = shutdown.recv() => {}
            }
        }
        #[cfg(not(any(unix, windows)))]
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
        public_host: store::public_address(&store::setting(db, "publicIp")?)
            .map_or_else(String::new, |public| public.host),
    })
}

/// How soon a failed certificate request is tried again, in milliseconds.
const RENEW_RETRY: i64 = 3_600_000;

fn acceptors_for(certificate: &Certificate) -> Result<[tokio_rustls::TlsAcceptor; 2], String> {
    acceptors(certificate).map_err(|e| e.to_string())
}

/// What the app port and the integrations port accept, with one certificate.
fn acceptors(certificate: &Certificate) -> Result<[tokio_rustls::TlsAcceptor; 2], Failure> {
    let certs = CertificateDer::pem_slice_iter(certificate.cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(certificate.key.as_bytes())?;
    Ok([
        discovery::acceptor(certs.clone(), key.clone_key())?,
        discovery::ordinary_acceptor(certs, key)?,
    ])
}

/// When to ask for a certificate again: before a Let's Encrypt one ends, or
/// in an hour when one is wanted and the self-signed fallback is served.
fn renewal_wait(current: &Certificate, wanted: &certificate::Settings) -> Option<i64> {
    match (wanted.mode.as_str(), current.mode) {
        ("acme", "acme") => certificate::renew_in(current),
        ("acme", _) => Some(RENEW_RETRY),
        _ => None,
    }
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

/// Runs the server until it is asked to stop. True when the operator asked
/// for a restart, and it should be run again.
pub fn run(options: Options) -> Result<bool, Failure> {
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
        address: store::advertised(&db)?,
        emojis: crate::admin::emojis(&db.unchecked_transaction()?)?,
        icon: crate::icon::current(&db)?,
        password_required: password.is_some(),
        online: 0,
        max_users: setting("maxUsers")?.parse()?,
        version: VERSION,
        features: discovery::FEATURES,
    };
    let tls = tls_settings(&db)?;
    let panel_host = setting("panelHost")?;
    let panel_port: u16 = setting("panelPort")?.parse()?;
    let voice_enabled = setting("voiceEnabled")? == "1";
    let auto_update = setting("autoUpdate")? == "1";
    let panel_db = store::open(&options.data.join("voice.db"))?;
    let data = options.data.clone();
    let first = store::first_run(&db)?;
    let banned = db
        .prepare("SELECT member_id FROM bans")?
        .query_map([], |row| row.get::<_, i64>(0))?
        .map(|id| Ok(u64::try_from(id?)?))
        .collect::<Result<std::collections::HashSet<u64>, Failure>>()?;
    let files = options.data.join("files");
    std::fs::create_dir_all(&files)?;
    let version = db.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?;
    // Both the bundled copy (filled in when a release is built) and the keys
    // last fetched, kept in the data folder, until the first fetch replaces
    // them; without either the first connection fetches them.
    let source =
        fetch::Source::new(options.keys).cached_in(options.data.join("invid-voice-keys.json"));
    let keys = source.starting(BUNDLED_KEYS);
    let security = Security {
        database: crate::device::Worker::start(db, version)?,
        keys: std::sync::RwLock::new(Arc::new(keys)),
        source: Some(source),
        password: std::sync::RwLock::new(password.map(Zeroizing::new)),
        adopt: true,
        banned: std::sync::RwLock::new(Arc::new(banned)),
        files: Some(files),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let ended = runtime.block_on(async move {
        let certificate = certificate::load(&data, &tls).await.map_err(|e| e.to_string())?;
        let [acceptor, outside] = acceptors(&certificate)?.map(|made| Arc::new(std::sync::RwLock::new(made)));
        let shown = Arc::new(std::sync::RwLock::new(certificate.clone()));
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
        if !voice_enabled {
            sessions.enable(false);
        }
        // The panel is what a port or certificate mistake is fixed from, so it
        // is opened even when those are wrong; a panel that cannot open is not
        // a reason to keep applications out.
        let panel = crate::panel::Panel::new(panel_db, sessions.clone(), shown.clone(), &panel_host, data.clone());
        let panel_listener = match crate::panel::listen(&panel_host, panel_port) {
            Ok(listener) => {
                let scheme = if crate::panel::is_loopback(&panel_host) { "http" } else { "https" };
                let host = if panel_host.contains(':') { format!("[{panel_host}]") } else { panel_host.clone() };
                log::info("server", format!("Web panel: {scheme}://{host}:{panel_port}"));
                if let Ok(host) = panel_host.parse()
                    && let Err(problem) = crate::panel_address::publish(&data, host, panel_port)
                {
                    log::error("server", format!("The tray icon can't be told where the panel is: {problem}"));
                }
                Some(listener)
            }
            Err(problem) => {
                log::error("server", format!("The web panel could not open {panel_host} port {panel_port}: {problem}"));
                crate::panel_address::forget(&data);
                None
            }
        };
        // The privileged side reads the setting from the data folder.
        crate::updater::sync_auto(&data, auto_update);
        // The history device is made or removed to match its setting, and the
        // integrations port is read.
        sessions.reread().await;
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
            // The updater marks an install it is running before the
            // installer stops the service.
            match crate::updater::installing(&data) {
                true => sessions.close_all("The server is updating.", "update"),
                false => sessions.close_all("The server is shutting down.", "shutdown"),
            }
            // Long enough for the last records to leave.
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        // A Let's Encrypt certificate is replaced before it ends, on every
        // listener, without anyone being disconnected.
        let renewal = async {
            let mut current = certificate.clone();
            let mut wait = renewal_wait(&current, &tls);
            loop {
                let Some(ms) = wait else {
                    return std::future::pending::<()>().await;
                };
                // Checked daily until it is due.
                tokio::time::sleep(Duration::from_millis(ms.clamp(0, 24 * 3_600_000) as u64)).await;
                wait = renewal_wait(&current, &tls);
                if wait.is_some_and(|ms| ms > 0) {
                    continue;
                }
                let next = match certificate::load(&data, &tls).await {
                    Ok(next) => next,
                    Err(problem) => Certificate { problem: problem.to_string(), ..current.clone() },
                };
                let applied = match next.problem.is_empty() {
                    true => acceptors_for(&next).and_then(|[made, ordinary]| {
                        relay.apply(Command::Renew { cert: next.cert.clone(), key: next.key.clone() })
                            .map_err(|e| e.to_string())?;
                        *acceptor.write().expect("tls") = made;
                        *outside.write().expect("tls") = ordinary;
                        Ok(())
                    }),
                    false => Err(next.problem.clone()),
                };
                match applied {
                    Ok(()) => {
                        log::info("tls", format!("Now serving the certificate that ends {}", log::stamp(next.expires_at.max(0) as u64)));
                        current = next;
                        *shown.write().expect("certificate") = current.clone();
                        ready(&current);
                        wait = renewal_wait(&current, &tls);
                    }
                    Err(problem) => {
                        // Falling back to self-signed would cut off every app
                        // while the current certificate still works.
                        let until = log::stamp(current.expires_at.max(0) as u64);
                        log::error("tls", format!("CERTIFICATE RENEWAL FAILED: {problem} Keeping the current certificate (valid until {until}); trying again in an hour."));
                        if !current.problem.starts_with("Renewing the certificate failed") {
                            current.problem = format!("Renewing the certificate failed: {problem} The current one is used until {until}.");
                            shown.write().expect("certificate").problem = current.problem.clone();
                        }
                        wait = Some(RENEW_RETRY);
                    }
                }
            }
        };
        let serve_panel = async {
            match panel_listener {
                Some(listener) => panel.clone().serve(listener, acceptor.clone(), std::future::pending()).await,
                None => std::future::pending().await,
            }
        };
        let restart = async {
            panel.restart.notified().await;
            // Long enough for the panel's reply to leave.
            tokio::time::sleep(Duration::from_millis(200)).await;
            log::info("server", "Restarting");
            sessions.close_all("The server is restarting.", "restart");
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        let result: io::Result<bool> = tokio::select! {
            () = renewal => Ok(false),
            () = serve_panel => Ok(false),
            () = restart => Ok(true),
            () = panel.links.follow() => Ok(false),
            () = crate::integrations::run(sessions.clone(), outside.clone(), listen) => Ok(false),
            result = discovery::serve(acceptor.clone(), listener, info, Some(sessions.clone()), stop) => result.map(|()| false),
            _ = relay.run() => Err(io::Error::other("relay stopped")),
            _ = sessions.presence() => Err(io::Error::other("presence stopped")),
            _ = sessions.follow_commands() => Err(io::Error::other("commands stopped")),
            _ = sessions.monitor() => Err(io::Error::other("policy monitor stopped")),
            _ = sessions.pulse() => Err(io::Error::other("feedback stopped")),
            _ = pump => Err(io::Error::other("session owner stopped")),
        };
        result.map_err(Failure::from)
    });
    // Files being written or deleted end well within this. A name server that
    // doesn't answer can hold a lookup for half a minute, which would be
    // waited for if the runtime were only dropped. The database is on a
    // thread of its own.
    runtime.shutdown_timeout(Duration::from_secs(1));
    ended
}
