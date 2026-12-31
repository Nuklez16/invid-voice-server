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
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::net::TcpStream;

type Failure = Box<dyn std::error::Error + Send + Sync>;

pub const DEFAULT_KEYS_URL: &str = "https://invid.au/.well-known/invid-voice-keys.json";
const KEYS_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// An unknown key id triggers a refetch, but not more often than this.
const KEYS_RETRY: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(10);

/// Put in a request's extensions, tells whether any of it may have been sent:
/// until then a failure means the other side never saw it.
#[derive(Clone, Default)]
pub(crate) struct Sent(Arc<AtomicBool>);

impl Sent {
    fn mark(ask: &Request<Full<Bytes>>) {
        if let Some(Self(sent)) = ask.extensions().get() {
            sent.store(true, Ordering::SeqCst);
        }
    }

    pub fn maybe(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Ordinary TLS that trusts the web's certificate authorities, and those in
/// `trusted`.
pub(crate) fn web_tls(trusted: Option<&str>) -> Result<ClientConfig, Failure> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in CertificateDer::pem_slice_iter(trusted.unwrap_or("").as_bytes()) {
        roots.add(root?)?;
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(aws::default_provider()))
        .with_safe_default_protocol_versions()?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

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
        let config = web_tls(trusted)?;
        let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())?;
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        Sent::mark(&ask);
        sender.send_request(ask).await?
    } else {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(connection);
        Sent::mark(&ask);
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
    /// Where the last keys fetched from the web are kept, for a start when
    /// the origin can't be reached.
    cache: Option<PathBuf>,
    /// When loading was last tried, and when it last worked.
    times: Mutex<(Option<Instant>, Option<Instant>)>,
    loading: tokio::sync::Mutex<()>,
}

impl Source {
    pub fn new(origin: Option<String>) -> Self {
        Self {
            origin: origin.unwrap_or_else(|| DEFAULT_KEYS_URL.to_owned()),
            cache: None,
            times: Mutex::default(),
            loading: tokio::sync::Mutex::new(()),
        }
    }

    /// Keeps the keys of each successful fetch from the web in `file`.
    pub fn cached_in(mut self, file: PathBuf) -> Self {
        self.cache = Some(file);
        self
    }

    fn remote(&self) -> bool {
        self.origin.starts_with("http://") || self.origin.starts_with("https://")
    }

    /// The keys an earlier fetch from this same origin kept, if any.
    pub fn cached(&self) -> Option<Keys> {
        let file = self.cache.as_ref().filter(|_| self.remote())?;
        let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
        if kept["origin"] != self.origin.as_str() {
            return None;
        }
        Keys::from_jwks(kept["jwks"].to_string().as_bytes()).ok()
    }

    /// The keys to start with, before any fetch: those bundled in the
    /// program and those kept, so a newer key from either is known; the
    /// bundled one wins on the same key ID.
    pub fn starting(&self, bundled: &[u8]) -> Keys {
        [Keys::from_jwks(bundled).ok(), self.cached()]
            .into_iter()
            .flatten()
            .reduce(Keys::and)
            .unwrap_or_else(Keys::none)
    }

    /// Written whole and renamed into place, readable by the service alone.
    fn keep(&self, document: &[u8]) {
        let Some(file) = self.cache.as_ref().filter(|_| self.remote()) else {
            return;
        };
        let Ok(jwks) = serde_json::from_slice::<serde_json::Value>(document) else {
            return;
        };
        let record = serde_json::json!({"origin":self.origin,"jwks":jwks}).to_string();
        let new = file.with_extension("new");
        let _ = std::fs::remove_file(&new);
        let kept = crate::certificate::write_private(&new, record)
            .and_then(|()| std::fs::rename(&new, file));
        if let Err(problem) = kept {
            let _ = std::fs::remove_file(&new);
            log::warn(
                "identity",
                format!(
                    "Could not keep Invid's voice keys in {}: {problem}",
                    file.display()
                ),
            );
        }
    }

    /// Whether to load now: the keys are an hour old, or `known` is false
    /// for the key a pass names, and loading was not just tried.
    fn due(&self, known: bool) -> bool {
        let (tried, fetched) = *self.times.lock().expect("key times");
        let stale = fetched.is_none_or(|at| at.elapsed() > KEYS_MAX_AGE);
        (stale || !known) && tried.is_none_or(|at| at.elapsed() > KEYS_RETRY)
    }

    /// The keys to check a pass with: the ones `held`, loaded anew first if
    /// that is due. `known` says whether some keys have the one it was signed
    /// with. If not, and they are being loaded for someone else, it waits for
    /// those: after a restart many sign in at once.
    pub async fn renew(
        &self,
        held: &RwLock<Arc<Keys>>,
        known: impl Fn(&Keys) -> bool,
    ) -> Arc<Keys> {
        let now = || held.read().expect("keys").clone();
        let keys = now();
        let known_now = known(&keys);
        if !self.due(known_now) && (known_now || self.loading.try_lock().is_ok()) {
            // What was being loaded until just now is held by now.
            return now();
        }
        let _one = self.loading.lock().await;
        let keys = now();
        if !self.due(known(&keys)) {
            return keys;
        }
        let Some(newer) = self.load().await else {
            return keys;
        };
        let newer = Arc::new(newer);
        *held.write().expect("keys") = newer.clone();
        newer
    }

    /// The current keys from the source, or None (logged) to keep the ones held.
    async fn load(&self) -> Option<Keys> {
        /// Whoever they are loaded for may hang up: then it was not tried.
        struct Trying<'a>(&'a Source, bool);
        impl Drop for Trying<'_> {
            fn drop(&mut self) {
                if !self.1 {
                    self.0.times.lock().expect("key times").0 = None;
                }
            }
        }
        self.times.lock().expect("key times").0 = Some(Instant::now());
        let mut trying = Trying(self, false);
        let document = match self.remote() {
            true => get(&self.origin, 256 * 1024).await,
            false => tokio::fs::read(&self.origin).await.map_err(Into::into),
        };
        trying.1 = true;
        let keys = document.and_then(|data| match Keys::from_jwks(&data) {
            Ok(keys) => Ok((keys, data)),
            Err(_) => Err("no usable keys".into()),
        });
        match keys {
            Ok((keys, data)) => {
                self.times.lock().expect("key times").1 = Some(Instant::now());
                self.keep(&data);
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A pass whose header names `kid`, enough for `Keys::knows`.
    fn naming(kid: &str) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        format!(
            "{}.e30.sig",
            URL_SAFE_NO_PAD.encode(format!("{{\"kid\":\"{kid}\"}}"))
        )
    }

    fn jwks(kid: &str) -> String {
        format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"{kid}","x":"{}"}}]}}"#,
            "A".repeat(43)
        )
    }

    #[tokio::test]
    async fn everyone_with_a_key_not_held_waits_for_the_one_load() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/keys.json", listener.local_addr().unwrap());
        let source = Source::new(Some(url));
        let held = RwLock::new(Arc::new(Keys::from_jwks(jwks("k1").as_bytes()).unwrap()));
        let knows = |kid: &'static str| move |keys: &Keys| keys.knows(&naming(kid));
        // The first hangs up halfway, which counts for nothing.
        tokio::select! {
            _ = source.renew(&held, knows("k2")) => panic!("nobody answered"),
            _ = listener.accept() => {}
        }
        let serve = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Someone whose key is held waits for nobody.
            let keys = source.renew(&held, knows("k1")).await;
            assert!(keys.knows(&naming("k1")) && !keys.knows(&naming("k2")));
            let late = async {
                let keys = source.renew(&held, knows("k2")).await;
                assert!(keys.knows(&naming("k2")));
            };
            let answer = async {
                tokio::task::yield_now().await;
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") {
                    asked.push(stream.read_u8().await.unwrap());
                }
                let body = jwks("k2");
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                stream.write_all((head + &body).as_bytes()).await.unwrap();
            };
            tokio::join!(late, answer);
        };
        let one = || source.renew(&held, knows("k2"));
        let (a, b, c, ()) = tokio::join!(one(), one(), one(), serve);
        for keys in [a, b, c] {
            assert!(keys.knows(&naming("k2")));
        }
        // A key nobody has is not looked for again at once.
        let keys = source.renew(&held, knows("k3")).await;
        assert!(keys.knows(&naming("k2")) && !keys.knows(&naming("k3")));
        let more = tokio::time::timeout(Duration::from_millis(50), listener.accept());
        assert!(more.await.is_err());
    }

    #[tokio::test]
    async fn fetched_keys_are_kept_for_a_start_without_the_origin() {
        let dir =
            std::env::temp_dir().join(format!("invid-keys-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("invid-voice-keys.json");
        // Serves one key set, then the next, then is gone.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/keys.json", listener.local_addr().unwrap());
        let served = tokio::spawn(async move {
            for kid in ["k1", "k2"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await.unwrap();
                    asked.push(byte[0]);
                }
                let body = jwks(kid);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let source = || Source::new(Some(url.clone())).cached_in(file.clone());
        assert!(source().cached().is_none());
        let first = source();
        assert!(first.load().await.unwrap().knows(&naming("k1")));
        assert!(source().cached().unwrap().knows(&naming("k1")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A later fetch replaces them.
        assert!(first.load().await.unwrap().knows(&naming("k2")));
        served.await.unwrap();
        let kept = source().cached().unwrap();
        assert!(kept.knows(&naming("k2")) && !kept.knows(&naming("k1")));
        // With the origin unreachable, what was kept is still there.
        let restarted = source();
        assert!(restarted.load().await.is_none());
        assert!(restarted.cached().unwrap().knows(&naming("k2")));
        // At start both the bundled keys and the kept ones are known, so an
        // upgrade bundling a newer key needs no fetch to accept it.
        let starting = restarted.starting(jwks("k9").as_bytes());
        assert!(starting.knows(&naming("k9")) && starting.knows(&naming("k2")));
        assert!(!starting.knows(&naming("k1")));
        assert!(restarted.starting(b"").knows(&naming("k2")));
        assert!(!dir.join("invid-voice-keys.new").exists());
        // Kept keys are only for the origin they came from, and never for a file.
        let other =
            Source::new(Some("https://example.invalid/keys.json".into())).cached_in(file.clone());
        assert!(other.cached().is_none());
        let local = dir.join("local.json");
        std::fs::write(&local, jwks("k3")).unwrap();
        let from_file = Source::new(Some(local.display().to_string())).cached_in(file.clone());
        assert!(from_file.load().await.unwrap().knows(&naming("k3")));
        assert!(from_file.cached().is_none());
        assert!(!from_file.starting(b"").knows(&naming("k3")));
        assert!(
            from_file
                .starting(jwks("k9").as_bytes())
                .knows(&naming("k9"))
        );
        assert!(source().cached().unwrap().knows(&naming("k2")));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
