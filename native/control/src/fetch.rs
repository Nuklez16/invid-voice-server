//! What the server fetches from elsewhere: Invid's public keys for voice
//! passes, over HTTPS with the web's certificate authorities, or from a file
//! for a development server that trusts a local key.
use crate::{log, pass::Keys};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, Uri, body::Bytes};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    crypto::aws_lc_rs as aws,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::net::TcpStream;

type Failure = Box<dyn std::error::Error + Send + Sync>;

pub const DEFAULT_KEYS_URL: &str = "https://invid.au/.well-known/invid-voice-keys.json";
const KEYS_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// An unknown key id triggers a refetch, but not more often than this.
const KEYS_RETRY: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(10);

/// Sends one request to the address in its URI and returns the reply with
/// its body still to read. `trusted` adds a certificate authority to the web's.
async fn open(
    mut ask: Request<Full<Bytes>>,
    trusted: Option<&str>,
) -> Result<Response<hyper::body::Incoming>, Failure> {
    let uri: Uri = ask.uri().clone();
    let host = uri.host().ok_or("no host")?.to_owned();
    let secure = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("not an http address".into()),
    };
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let tcp = TcpStream::connect((host.trim_matches(['[', ']']), port)).await?;
    *ask.uri_mut() = uri
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .parse()?;
    let authority = uri.authority().map_or(host.as_str(), |a| a.as_str());
    let headers = ask.headers_mut();
    headers.insert("Host", authority.parse()?);
    headers.insert(
        "User-Agent",
        hyper::header::HeaderValue::from_static(concat!(
            "invid-voice-server/",
            env!("CARGO_PKG_VERSION")
        )),
    );
    let response = if secure {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for root in CertificateDer::pem_slice_iter(trusted.unwrap_or("").as_bytes()) {
            roots.add(root?)?;
        }
        let config = ClientConfig::builder_with_provider(Arc::new(aws::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        sender.send_request(ask).await?
    } else {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(connection);
        sender.send_request(ask).await?
    };
    Ok(response)
}

/// Sends one request to the address in its URI and reads the whole reply,
/// of at most `limit` bytes.
pub(crate) async fn exchange(
    ask: Request<Full<Bytes>>,
    trusted: Option<&str>,
    limit: usize,
) -> Result<Response<Bytes>, Failure> {
    let (parts, mut body) = open(ask, trusted).await?.into_parts();
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame?.into_data() {
            if data.len() + chunk.len() > limit {
                return Err("the reply is too large".into());
            }
            data.extend_from_slice(&chunk);
        }
    }
    Ok(Response::from_parts(parts, Bytes::from(data)))
}

/// Fetches `url` into `file` as it arrives, giving up past `size` bytes.
/// Returns how many bytes came. A redirect is an error.
pub(crate) async fn download(
    url: &str,
    file: &mut std::fs::File,
    size: u64,
) -> Result<u64, Failure> {
    use std::io::Write;
    let reply = open(Request::get(url).body(Full::default())?, None).await?;
    if reply.status() != hyper::StatusCode::OK {
        return Err(format!("HTTP {}", reply.status().as_u16()).into());
    }
    let mut body = reply.into_body();
    let mut received = 0u64;
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame?.into_data() {
            received += chunk.len() as u64;
            if received > size {
                return Err("it is larger than the feed says".into());
            }
            file.write_all(&chunk)?;
        }
    }
    Ok(received)
}

/// The body of `url`, of at most `limit` bytes, or why it could not be had.
pub async fn get(url: &str, limit: usize) -> Result<Vec<u8>, Failure> {
    let ask = Request::get(url)
        .header("Accept", "application/json")
        .body(Full::default())?;
    let reply = tokio::time::timeout(TIMEOUT, exchange(ask, None, limit))
        .await
        .map_err(|_| "timed out")??;
    // A redirect is an error: the address is the one that is trusted.
    if reply.status() != hyper::StatusCode::OK {
        return Err(format!("HTTP {}", reply.status().as_u16()).into());
    }
    Ok(reply.into_body().to_vec())
}

/// Where Invid's public keys come from, and when they were last asked for.
pub struct Source {
    origin: String,
    /// When loading was last tried, and when it last worked.
    times: Mutex<(Option<Instant>, Option<Instant>)>,
    loading: tokio::sync::Mutex<()>,
}

impl Source {
    pub fn new(origin: Option<String>) -> Self {
        Self {
            origin: origin.unwrap_or_else(|| DEFAULT_KEYS_URL.to_owned()),
            times: Mutex::default(),
            loading: tokio::sync::Mutex::new(()),
        }
    }

    /// Whether to load now: the keys are an hour old, or `known` is false
    /// for the key a pass names, and loading was not just tried.
    pub fn due(&self, known: bool) -> bool {
        let (tried, fetched) = *self.times.lock().expect("key times");
        let stale = fetched.is_none_or(|at| at.elapsed() > KEYS_MAX_AGE);
        (stale || !known) && tried.is_none_or(|at| at.elapsed() > KEYS_RETRY)
    }

    /// The current keys from the source, or None (logged) to keep the ones held.
    pub async fn load(&self) -> Option<Keys> {
        let _one = self.loading.lock().await;
        self.times.lock().expect("key times").0 = Some(Instant::now());
        let remote = self.origin.starts_with("http://") || self.origin.starts_with("https://");
        let document = match remote {
            true => get(&self.origin, 256 * 1024).await,
            false => tokio::fs::read(&self.origin).await.map_err(Into::into),
        };
        let keys =
            document.and_then(|data| Keys::from_jwks(&data).map_err(|_| "no usable keys".into()));
        match keys {
            Ok(keys) => {
                self.times.lock().expect("key times").1 = Some(Instant::now());
                Some(keys)
            }
            Err(problem) => {
                let origin = &self.origin;
                log::warn(
                    "identity",
                    format!("Could not load Invid's voice keys from {origin}: {problem}"),
                );
                None
            }
        }
    }
}
