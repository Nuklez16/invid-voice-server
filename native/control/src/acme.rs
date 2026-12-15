//! Asking Let's Encrypt for a certificate: an account key kept beside the
//! certificates, an order for the one domain, and its HTTP-01 check answered
//! on port 80 for as long as the order takes.
use crate::{certificate::write_private, fetch};
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Bytes, service::service_fn};
use hyper_util::rt::TokioIo;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, HttpClient,
    Identifier, Key, LetsEncrypt, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject};
use std::{
    collections::HashMap,
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// Where certificates are asked for. The variables point a test at a local
/// authority; a service has none of them set.
struct Authority {
    directory: String,
    /// The port the authority's check is answered on.
    port: u16,
}

impl Authority {
    fn from_env() -> Self {
        let variable = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        Self {
            directory: variable("INVID_VOICE_ACME_DIRECTORY")
                .unwrap_or_else(|| LetsEncrypt::Production.url().to_owned()),
            port: variable("INVID_VOICE_ACME_PORT")
                .and_then(|port| port.parse().ok())
                .unwrap_or(80),
        }
    }
}

struct Client;

impl HttpClient for Client {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = body
                .collect()
                .await
                .map(|body| body.to_bytes())
                .unwrap_or_default();
            let ask = Request::from_parts(parts, Full::new(body));
            let reply = tokio::time::timeout(
                Duration::from_secs(30),
                fetch::exchange(ask, None, 1024 * 1024),
            )
            .await
            .map_err(|_| instant_acme::Error::Str("the certificate authority did not answer"))?
            .map_err(instant_acme::Error::Other)?;
            Ok(BytesResponse::from(reply.map(Full::new)))
        })
    }
}

type Answers = Arc<Mutex<HashMap<String, String>>>;

/// Answers the authority's check until dropped.
struct Responder(tokio::task::JoinHandle<()>);

impl Drop for Responder {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn responder(port: u16, answers: Answers) -> Result<Responder, Failure> {
    let refused =
        |error: std::io::Error| format!("Port {port} is needed for the certificate check: {error}");
    let bind = |address: SocketAddr| -> std::io::Result<TcpListener> {
        let listener = std::net::TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        TcpListener::from_std(listener)
    };
    // Both families where there are both; the check may arrive over either.
    let listener = bind((Ipv6Addr::UNSPECIFIED, port).into())
        .or_else(|_| bind((Ipv4Addr::UNSPECIFIED, port).into()))
        .map_err(refused)?;
    Ok(Responder(tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let answers = answers.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let answer = answers
                        .lock()
                        .expect("answers")
                        .get(request.uri().path())
                        .cloned();
                    async move {
                        let reply = match answer {
                            Some(answer) => Response::new(Full::new(Bytes::from(answer))),
                            None => {
                                let mut reply =
                                    Response::new(Full::new(Bytes::from_static(b"Not found")));
                                *reply.status_mut() = StatusCode::NOT_FOUND;
                                reply
                            }
                        };
                        Ok::<_, std::convert::Infallible>(reply)
                    }
                });
                let serving = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service);
                let _ = tokio::time::timeout(Duration::from_secs(10), serving).await;
            });
        }
    })))
}

/// The account this server orders with, made on first use.
async fn account(dir: &Path, authority: &Authority, email: &str) -> Result<Account, Failure> {
    // The 1.0.0 server's account key (acme-account.key) is RSA and stays
    // where it is; this one is P-256.
    let path = dir.join("acme-account-p256.key");
    let der = match std::fs::read_to_string(&path) {
        Ok(pem) => PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())?,
        Err(_) => {
            let (_, der) = Key::generate_pkcs8()?;
            let body = {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let text = STANDARD.encode(der.secret_pkcs8_der());
                let lines: Vec<&str> = (0..text.len())
                    .step_by(64)
                    .map(|at| &text[at..(at + 64).min(text.len())])
                    .collect();
                lines.join("\n")
            };
            write_private(
                &path,
                &format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"),
            )?;
            der
        }
    };
    let key = Key::from_pkcs8_der(der.clone_key())?;
    let http = Box::new(Client);
    let (account, _) = Account::builder_with_http(http)
        .create_from_key(
            (key, PrivateKeyDer::Pkcs8(der)),
            authority.directory.clone(),
        )
        .await?;
    if !email.is_empty() {
        // The address only receives expiry notices; an order goes on without it.
        let _ = account.update_contacts(&[&format!("mailto:{email}")]).await;
    }
    Ok(account)
}

/// A certificate chain and its private key for `domain`, both in PEM.
pub async fn order(dir: &Path, domain: &str, email: &str) -> Result<(String, String), Failure> {
    let authority = Authority::from_env();
    let account = account(dir, &authority, email).await?;
    let identifiers = [Identifier::Dns(domain.to_owned())];
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    let answers = Answers::default();
    let _responder = responder(authority.port, answers.clone())?;
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization?;
        match authorization.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err("Let's Encrypt refused to check this domain.".into()),
        }
        let mut challenge = authorization
            .challenge(ChallengeType::Http01)
            .ok_or("Let's Encrypt offered no HTTP check for this domain.")?;
        let path = format!("/.well-known/acme-challenge/{}", challenge.token);
        let answer = challenge.key_authorization().as_str().to_owned();
        answers.lock().expect("answers").insert(path, answer);
        challenge.set_ready().await?;
    }
    let patience = RetryPolicy::new().timeout(Duration::from_secs(90));
    let status = order
        .poll_ready(&patience)
        .await
        .map_err(|problem| format!("Let's Encrypt did not issue the certificate: {problem}"))?;
    if status != OrderStatus::Ready {
        let reason = order
            .state()
            .error
            .as_ref()
            .and_then(|problem| problem.detail.clone());
        let reason = reason.unwrap_or_else(|| "the domain could not be checked".into());
        return Err(format!("Let's Encrypt did not issue the certificate: {reason}").into());
    }
    let key = order.finalize().await?;
    let chain = order.poll_certificate(&patience).await?;
    Ok((chain, key))
}
