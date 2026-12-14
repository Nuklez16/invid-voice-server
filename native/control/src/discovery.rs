//! Protocol 2 HTTPS discovery. The development listener only serves loopback
//! and has no session endpoint, media grants or advertised optional features.
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Info {
    protocol: u8,
    server_id: String,
    name: String,
    password_required: bool,
    online: usize,
    max_users: u32,
    version: &'static str,
    features: &'static [&'static str],
}

// Use the same snapshot for integrity checks and settings. Do not fetch
// the password hash into the HTTP process's response state.
fn snapshot(path: &Path) -> Result<Bytes, Box<dyn std::error::Error>> {
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx = conn.transaction()?;
    crate::validate_snapshot(&tx)?;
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
        password_required: tx
            .prepare("SELECT 1 FROM settings WHERE key='serverPassword' AND value<>''")?
            .exists([])?,
        online: 0,
        max_users,
        version: env!("CARGO_PKG_VERSION"),
        features: &[],
    };
    let encoded = serde_json::to_vec(&info)?;
    if encoded.len() > 65536 || info.server_id.trim().is_empty() || max_users == 0 {
        return Err("invalid server configuration".into());
    }
    tx.commit()?;
    Ok(encoded.into())
}

fn tls(cert: &Path, key: &Path) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let mut provider = aws::default_provider();
    provider.cipher_suites = vec![
        aws::cipher_suite::TLS13_AES_256_GCM_SHA384,
        aws::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = vec![aws::kx_group::X25519MLKEM768];
    let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, PrivateKeyDer::from_pem_file(key)?)?;
    config.ignore_client_order = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn route(
    request: Request<Incoming>,
    payload: Bytes,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (status, data) = match (request.method(), request.uri().path()) {
        (&Method::GET, "/api/info") => (StatusCode::OK, payload),
        (&Method::OPTIONS, _) => (StatusCode::NO_CONTENT, Bytes::new()),
        _ => (
            StatusCode::NOT_FOUND,
            Bytes::from_static(br#"{"ok":false,"code":"not_found"}"#),
        ),
    };
    let response = Response::builder()
        .status(status)
        .header("Cache-Control", "no-store")
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Access-Control-Allow-Origin", "*")
        .header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, Range, X-Invid-Meta",
        )
        .header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        .header(
            "Access-Control-Expose-Headers",
            "Content-Disposition, Content-Length, Content-Range, Accept-Ranges",
        )
        .header("Access-Control-Max-Age", "600")
        .body(Full::new(data))
        .expect("fixed valid headers");
    Ok(response)
}

async fn serve(acceptor: TlsAcceptor, payload: Bytes) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    println!("{}", listener.local_addr()?);
    let slots = Arc::new(Semaphore::new(64));
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        let (socket, _) = tokio::select! {
            result = &mut shutdown => return result,
            accepted = listener.accept() => accepted?,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let tls = acceptor.clone();
        let info = payload.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(Duration::from_secs(5), tls.accept(socket)).await else {
                return;
            };
            let conn = http1::Builder::new()
                .keep_alive(false)
                .max_headers(64)
                .max_buf_size(16384)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |req| route(req, info.clone())),
                );
            let _ = timeout(Duration::from_secs(10), conn).await;
        });
    }
}

/// Validate all input before opening a socket. The printed address is for the
/// local compatibility harness. Database operations never run on the listener.
pub fn run(db: &Path, cert: &Path, key: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let info = snapshot(db)?;
    let acceptor = tls(cert, key)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(serve(acceptor, info))?;
    Ok(())
}
