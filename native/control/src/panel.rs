//! The web panel: first-run setup, then a signed-in operator manages the
//! server. It listens on its own port: plain HTTP on the loopback, TLS when
//! exposed. What it writes goes through the same checks as the command line.
use crate::{certificate::Certificate, log, password, sessions::Sessions, store};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SESSION_TTL_MS: i64 = 12 * 3_600_000;
const COOKIE: &str = "invid_voice_panel";
/// The name the panel's changes are recorded under.
async fn service_info() -> Value {
    (tokio::task::spawn_blocking(crate::service::info).await).unwrap_or(Value::Null)
}

pub(crate) const ACTOR: &str = "panel";
const CONTENT_POLICY: &str = "default-src 'self'; img-src 'self' data: https://invid.au; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
/// Failed sign-ins allowed from one address in ten minutes.
const ATTEMPTS: usize = 8;
const ATTEMPT_WINDOW_MS: i64 = 10 * 60_000;

type Reply = Response<Full<Bytes>>;

/// A refusal: the HTTP status, the code and what to tell the operator.
struct Refusal(StatusCode, &'static str, String);

fn refuse(status: StatusCode, code: &'static str, message: &str) -> Refusal {
    Refusal(status, code, message.to_owned())
}

/// A refusal from the service, with the status the 1.0.0 panel gave its code.
fn refusal(code: &str, message: String) -> Refusal {
    let (status, code) = match code {
        "forbidden" => (StatusCode::FORBIDDEN, "forbidden"),
        "not_found" => (StatusCode::NOT_FOUND, "not_found"),
        "slow_down" => (StatusCode::TOO_MANY_REQUESTS, "slow_down"),
        "stale" => (StatusCode::CONFLICT, "stale"),
        "too_large" => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
        "files_off" => (StatusCode::FORBIDDEN, "files_off"),
        "busy" => (StatusCode::SERVICE_UNAVAILABLE, "busy"),
        "unavailable" => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        _ => (StatusCode::BAD_REQUEST, "invalid"),
    };
    Refusal(status, code, message)
}

fn invalid(message: impl ToString) -> Refusal {
    Refusal(StatusCode::BAD_REQUEST, "invalid", message.to_string())
}

fn broken<E: std::fmt::Display>(problem: E) -> Refusal {
    log::error("http", problem.to_string());
    refuse(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "The server ran into a problem.",
    )
}

fn no_link(refused: crate::short_links::Refused) -> Refusal {
    use crate::short_links::Refused;
    match refused {
        Refused::Invalid(why) => invalid(why),
        Refused::Unavailable(why) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", &why),
        Refused::Broken(problem) => broken(problem),
    }
}

fn send(status: StatusCode, body: &Value) -> Reply {
    let mut reply = Response::new(Full::new(Bytes::from(body.to_string())));
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    reply
}

fn ok(mut fields: Value) -> Reply {
    fields["ok"] = true.into();
    send(StatusCode::OK, &fields)
}

/// Whether `host` is this computer: `localhost`, or a loopback address, with
/// or without the brackets an address in a URL has. Never by how a name
/// begins: `127.0.0.1.example.org` can be anyone's.
pub(crate) fn is_loopback(host: &str) -> bool {
    let bare = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']'));
    host == "localhost" || (bare.unwrap_or(host).parse::<IpAddr>()).is_ok_and(|ip| ip.is_loopback())
}

/// This machine's addresses on its networks, for the operator to hand out.
fn addresses() -> Vec<String> {
    (if_addrs::get_if_addrs().unwrap_or_default().iter())
        .filter(|interface| !interface.is_loopback() && interface.ip().is_ipv4())
        .map(|interface| interface.ip().to_string())
        .collect()
}

/// Where the built panel is: beside the program, or above it in a checkout.
pub(crate) fn assets() -> PathBuf {
    if let Some(dir) = std::env::var_os("INVID_VOICE_PANEL").filter(|dir| !dir.is_empty()) {
        return dir.into();
    }
    let program = std::env::current_exe().unwrap_or_default();
    (program.ancestors().skip(1))
        .map(|dir| dir.join("panel").join("dist"))
        .find(|dir| dir.join("index.html").is_file())
        .unwrap_or_else(|| program.with_file_name("panel").join("dist"))
}

/// The base64 in `data`, decoded; empty when there is none.
fn image_data(body: &Map<String, Value>) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose as base};
    let text: String = (body.get("data").and_then(Value::as_str).unwrap_or(""))
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    (base::STANDARD_NO_PAD.decode(&text))
        .or_else(|_| base::URL_SAFE_NO_PAD.decode(&text))
        .unwrap_or_default()
}

pub(crate) struct Panel {
    /// The panel's own connection. What it writes the service reads again.
    db: Arc<Mutex<Connection>>,
    sessions: Arc<Sessions>,
    certificate: Arc<RwLock<Certificate>>,
    assets: PathBuf,
    /// The data folder: the update request and status live there.
    data: PathBuf,
    /// Where emoji and icons are kept, with the other files.
    files: PathBuf,
    secure: bool,
    started: i64,
    tokens: Mutex<HashMap<String, i64>>,
    failures: Mutex<HashMap<String, Vec<i64>>>,
    /// The first-start privilege key, moved out of the database at setup so
    /// it is not kept at rest. Shown until used or the server restarts.
    initial_key: Mutex<String>,
    pub links: Arc<crate::short_links::ShortLinks>,
    /// Told when the operator asks for a restart.
    pub restart: tokio::sync::Notify,
}

impl Panel {
    pub fn new(
        db: Connection,
        sessions: Arc<Sessions>,
        certificate: Arc<RwLock<Certificate>>,
        host: &str,
        data: PathBuf,
    ) -> Arc<Self> {
        let db = Arc::new(Mutex::new(db));
        let links =
            crate::short_links::ShortLinks::new(db.clone(), sessions.clone(), certificate.clone());
        Arc::new(Self {
            db,
            sessions,
            certificate,
            assets: assets(),
            files: data.join("files"),
            data,
            secure: !is_loopback(host),
            started: crate::certificate::now(),
            tokens: Mutex::default(),
            failures: Mutex::default(),
            initial_key: Mutex::default(),
            links: Arc::new(links),
            restart: tokio::sync::Notify::new(),
        })
    }

    /// Runs `work` on the panel's database connection, off the async threads.
    async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Connection) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            work(&db.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
        })
        .await
        .map_err(broken)?
    }

    fn signed_in(&self, request: &Request<Incoming>) -> bool {
        let cookies = request
            .headers()
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok());
        let token = cookies.unwrap_or("").split(';').find_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == COOKIE).then_some(value)
        });
        let tokens = self.tokens.lock().expect("panel sessions");
        token
            .and_then(|token| tokens.get(token))
            .is_some_and(|end| *end > crate::certificate::now())
    }

    fn sign_in(&self, reply: &mut Reply) -> Result<(), Refusal> {
        let token = store::token(32).map_err(broken)?;
        let secure = if self.secure { "; Secure" } else { "" };
        let cookie = format!(
            "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
            SESSION_TTL_MS / 1000
        );
        let mut tokens = self.tokens.lock().expect("panel sessions");
        let now = crate::certificate::now();
        tokens.retain(|_, end| *end > now);
        tokens.insert(token, now + SESSION_TTL_MS);
        reply
            .headers_mut()
            .insert(header::SET_COOKIE, cookie.parse().map_err(broken)?);
        Ok(())
    }

    fn blocked(&self, who: &str) -> bool {
        let now = crate::certificate::now();
        let mut failures = self.failures.lock().expect("attempts");
        failures.retain(|_, times| {
            times.retain(|at| now - *at < ATTEMPT_WINDOW_MS);
            !times.is_empty()
        });
        failures
            .get(who)
            .is_some_and(|times| times.len() >= ATTEMPTS)
    }

    fn failed(&self, who: &str) {
        let mut failures = self.failures.lock().expect("attempts");
        failures
            .entry(who.to_owned())
            .or_default()
            .push(crate::certificate::now());
    }

    async fn overview(&self) -> Result<Value, Refusal> {
        let certificate = self.certificate.read().expect("certificate").clone();
        let held = self.initial_key.lock().expect("first key").clone();
        let (online, _) = self.sessions.present();
        let enabled = self.sessions.enabled();
        let (started, version) = (self.started, crate::runtime::VERSION);
        let address = self.sessions.address();
        let integrations = self.sessions.integrations.problem();
        self.with(move |db| {
            let setting = |key: &str| store::setting(db, key).map_err(broken);
            let count = |sql: &str| db.query_row(sql, [], |row| row.get::<_, i64>(0)).map_err(broken);
            // The first key is shown until someone redeems it.
            let unused = db
                .prepare("SELECT 1 FROM privilege_keys WHERE label=?1 AND used_at IS NULL")
                .and_then(|mut found| found.exists([store::FIRST_KEY_LABEL]))
                .map_err(broken)?;
            let initial = match (unused, held.is_empty()) {
                (false, _) => String::new(),
                (true, false) => held,
                (true, true) => store::peek_secret(db, "initialPrivilegeKey").map_err(broken)?.unwrap_or_default(),
            };
            let warnings: Vec<String> = (!certificate.problem.is_empty())
                .then(|| format!("Certificate problem: {}", certificate.problem))
                .into_iter()
                .chain((!integrations.is_empty()).then_some(integrations))
                .collect();
            Ok(json!({
                "server": {"id": setting("serverId")?, "name": setting("serverName")?, "version": version},
                "voice": {"state": if enabled { "running" } else { "stopped" }, "startedAt": if enabled { started } else { 0 },
                    "lastError": "", "enabled": setting("voiceEnabled")? == "1"},
                "tls": {"mode": certificate.mode, "fingerprint": certificate.fingerprint,
                    "expiresAt": certificate.expires_at, "problem": certificate.problem},
                "connect": {"port": setting("clientPort")?.parse::<u32>().unwrap_or(0), "address": address, "addresses": addresses()},
                "online": online,
                "counts": {
                    "members": count("SELECT count(*) FROM members WHERE kind='user'")?,
                    "admins": count("SELECT count(*) FROM member_roles r JOIN members m ON m.id=r.member_id WHERE r.role_id='admin' AND m.kind='user'")?,
                    "channels": count("SELECT count(*) FROM channels WHERE kind!='thread'")?,
                    "bans": count("SELECT count(*) FROM bans")?,
                },
                "initialKey": initial,
                "warnings": warnings,
            }))
        })
        .await
    }

    async fn api(
        &self,
        request: Request<Incoming>,
        path: &str,
        who: String,
    ) -> Result<Reply, Refusal> {
        let method = request.method().clone();
        let reads = method == Method::GET;
        // A page on another site must not be able to drive the panel.
        let header = |name| {
            request
                .headers()
                .get(name)
                .and_then(|value: &HeaderValue| value.to_str().ok())
        };
        let same_origin = match header(header::ORIGIN) {
            None => true,
            Some(origin) => origin
                .parse::<hyper::Uri>()
                .is_ok_and(|origin| origin.authority().map(|a| a.as_str()) == header(header::HOST)),
        };
        if !reads && !same_origin {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Cross-site request refused.",
            ));
        }
        let signed_in = self.signed_in(&request);
        let body = if reads || method == Method::DELETE {
            Map::new()
        } else {
            let json = header(header::CONTENT_TYPE)
                .is_some_and(|kind| kind.to_ascii_lowercase().starts_with("application/json"));
            if !json {
                return Err(refuse(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "invalid",
                    "Send JSON.",
                ));
            }
            // An emoji or icon arrives as base64 in JSON, so its route takes a larger body.
            let image = matches!(path, "/emojis" | "/server-icon")
                || (path.starts_with("/categories/") && path.ends_with("/image"));
            let data = Limited::new(
                request.into_body(),
                if image { 512 * 1024 } else { 64 * 1024 },
            )
            .collect()
            .await
            .map_err(|_| {
                refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "invalid",
                    "That request is too large.",
                )
            })?
            .to_bytes();
            let text: &[u8] = if data.is_empty() { b"{}" } else { &data };
            match serde_json::from_slice::<Value>(text) {
                Ok(Value::Object(body)) => body,
                _ => return Err(invalid("That request is not valid JSON.")),
            }
        };
        let needs_setup = self
            .with(|db| {
                Ok(store::setting(db, "panelPassword")
                    .map_err(broken)?
                    .is_empty())
            })
            .await?;
        let slow = || {
            refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "slow_down",
                "Too many failed attempts. Try again in a few minutes.",
            )
        };

        match (&method, path) {
            (&Method::GET, "/state") => {
                return Ok(send(
                    StatusCode::OK,
                    &json!({"setup": needs_setup, "signedIn": !needs_setup && signed_in, "version": crate::runtime::VERSION}),
                ));
            }
            (&Method::POST, "/setup") => {
                if !needs_setup {
                    return Err(refuse(
                        StatusCode::CONFLICT,
                        "invalid",
                        "This server is already set up.",
                    ));
                }
                if self.blocked(&who) {
                    return Err(slow());
                }
                let given = body
                    .get("code")
                    .and_then(Value::as_str)
                    .map(|code| code.trim().to_owned());
                let code = self
                    .with(|db| {
                        store::secret(db, "setupCode", || {
                            store::token(9).map_err(|e| e.to_string().into())
                        })
                        .map_err(broken)
                    })
                    .await?;
                if !given.is_some_and(|given| password::same(given.as_bytes(), code.as_bytes())) {
                    self.failed(&who);
                    return Err(refuse(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "That setup code is wrong. It is printed in the server's log on first start.",
                    ));
                }
                let Some(Value::String(chosen)) = body.get("password") else {
                    return Err(invalid("Choose a panel password."));
                };
                let mut input = Map::new();
                input.insert("panelPassword".into(), chosen.as_str().into());
                if let Some(name) = body
                    .get("serverName")
                    .filter(|name| name.as_str() != Some("") && !name.is_null())
                {
                    input.insert("serverName".into(), name.clone());
                }
                let first = self
                    .with(move |db| {
                        store::save_settings(db, &input).map_err(invalid)?;
                        // Neither the setup code nor the first privilege key stays in the database.
                        store::clear_secret(db, "setupCode").map_err(broken)?;
                        let first =
                            store::peek_secret(db, "initialPrivilegeKey").map_err(broken)?;
                        store::clear_secret(db, "initialPrivilegeKey").map_err(broken)?;
                        store::audit(db, ACTOR, "panel.setup", "").map_err(broken)?;
                        Ok(first.unwrap_or_default())
                    })
                    .await?;
                *self.initial_key.lock().expect("first key") = first;
                self.sessions.reread().await;
                let mut reply = ok(json!({}));
                self.sign_in(&mut reply)?;
                return Ok(reply);
            }
            (&Method::POST, "/login") => {
                if self.blocked(&who) {
                    return Err(slow());
                }
                let record = self
                    .with(|db| store::setting(db, "panelPassword").map_err(broken))
                    .await?;
                let given = body
                    .get("password")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let right = !needs_setup
                    && !given.is_empty()
                    && password::verify(zeroize::Zeroizing::new(given), &record).await == Ok(true);
                if !right {
                    self.failed(&who);
                    return Err(refuse(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "That password is wrong.",
                    ));
                }
                self.failures.lock().expect("attempts").remove(&who);
                let mut reply = ok(json!({}));
                self.sign_in(&mut reply)?;
                return Ok(reply);
            }
            _ => {}
        }
        if !signed_in || needs_setup {
            return Err(refuse(
                StatusCode::UNAUTHORIZED,
                "signed_out",
                "Sign in to the panel.",
            ));
        }

        match (&method, path) {
            (&Method::POST, "/logout") => {
                self.tokens.lock().expect("panel sessions").clear();
                let mut reply = ok(json!({}));
                let gone = format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
                reply
                    .headers_mut()
                    .insert(header::SET_COOKIE, gone.parse().map_err(broken)?);
                Ok(reply)
            }
            (&Method::GET, "/overview") => Ok(send(StatusCode::OK, &self.overview().await?)),
            (&Method::POST, "/voice") => {
                let action = body
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if !["start", "stop", "restart"].contains(&action.as_str()) {
                    return Err(invalid("Unknown action."));
                }
                let stop = action == "stop";
                let done = action.clone();
                self.with(move |db| {
                    store::set(db, "voiceEnabled", if stop { "0" } else { "1" }).map_err(broken)?;
                    store::audit(db, ACTOR, &format!("voice.{done}"), "").map_err(broken)
                })
                .await?;
                // Taken up now: a sign-in that saw the write first would
                // take it for another program's and stop serving.
                self.sessions.reread().await;
                log::info("panel", format!("Voice service: {action}"));
                if action != "start" {
                    self.sessions
                        .disable(if stop { "voice_off" } else { "restart" });
                }
                self.sessions.enable(!stop);
                let state = if stop { "stopped" } else { "running" };
                Ok(ok(json!({"voice": {"state": state, "lastError": ""}})))
            }
            (&Method::POST, "/restart") => {
                self.with(|db| store::audit(db, ACTOR, "server.restart", "").map_err(broken))
                    .await?;
                self.restart.notify_one();
                Ok(ok(json!({})))
            }
            // How the server is run. Reading systemd's state blocks briefly.
            (&Method::GET, "/service") => Ok(send(StatusCode::OK, &service_info().await)),
            // Windows: the switch to tray mode, through the elevated helper task.
            (&Method::POST, "/service/mode") => {
                let target = body
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let port = self
                    .with(|db| store::setting(db, "clientPort").map_err(broken))
                    .await?
                    .parse()
                    .unwrap_or(9987);
                let asked = tokio::task::spawn_blocking(move || {
                    crate::service::request_mode_switch(&target, port)
                })
                .await;
                let mode = match asked {
                    Ok(Ok(mode)) => mode,
                    Ok(Err((status, message))) => {
                        let status = StatusCode::from_u16(status)
                            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                        return Err(Refusal(status, "invalid", message));
                    }
                    Err(_) => {
                        return Err(Refusal(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "invalid",
                            "The switch could not be asked for.".into(),
                        ));
                    }
                };
                self.with(move |db| store::audit(db, ACTOR, "service.mode", mode).map_err(broken))
                    .await?;
                log::info("panel", format!("Switching to {mode} mode"));
                Ok(ok(json!({"service": service_info().await})))
            }
            (&Method::POST, "/service/boot") => {
                let Some(enabled) = body.get("enabled").and_then(Value::as_bool) else {
                    return Err(invalid("enabled is true or false."));
                };
                let changed =
                    tokio::task::spawn_blocking(move || crate::service::set_start_at_boot(enabled))
                        .await;
                match changed {
                    Ok(Ok(())) => {}
                    Ok(Err((status, message))) => {
                        let status = StatusCode::from_u16(status)
                            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                        return Err(Refusal(status, "invalid", message));
                    }
                    Err(_) => {
                        return Err(Refusal(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "invalid",
                            "The service could not be changed.".into(),
                        ));
                    }
                }
                self.with(move |db| {
                    store::audit(
                        db,
                        ACTOR,
                        "service.boot",
                        if enabled { "on" } else { "off" },
                    )
                    .map_err(broken)
                })
                .await?;
                Ok(ok(json!({"service": service_info().await})))
            }
            // Updates: the status the privileged side wrote, and the operator's requests.
            (&Method::GET, "/update") => {
                let auto = self
                    .with(|db| Ok(store::setting(db, "autoUpdate").map_err(broken)? == "1"))
                    .await?;
                Ok(send(
                    StatusCode::OK,
                    &crate::updater::info(&self.data, auto),
                ))
            }
            (&Method::POST, "/update") => {
                let install = match body.get("action").and_then(Value::as_str) {
                    Some("install") => true,
                    Some("check") => false,
                    _ => return Err(invalid("action is check or install.")),
                };
                crate::updater::request(&self.data, install)
                    .map_err(|reason| Refusal(StatusCode::CONFLICT, "invalid", reason))?;
                let auto = self
                    .with(move |db| {
                        store::audit(
                            db,
                            ACTOR,
                            if install {
                                "update.install"
                            } else {
                                "update.check"
                            },
                            "",
                        )
                        .map_err(broken)?;
                        Ok(store::setting(db, "autoUpdate").map_err(broken)? == "1")
                    })
                    .await?;
                log::info(
                    "panel",
                    if install {
                        "Install update now"
                    } else {
                        "Check for updates now"
                    },
                );
                Ok(ok(
                    json!({"update": crate::updater::info(&self.data, auto)}),
                ))
            }
            (&Method::GET, "/settings") => {
                let (settings, icon) = self
                    .with(|db| {
                        let icon = crate::icon::current(db).map_err(broken)?;
                        Ok((store::view(db).map_err(broken)?, icon))
                    })
                    .await?;
                let defaults: Map<String, Value> = store::DEFAULTS
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).into()))
                    .collect();
                let settings: Map<String, Value> = settings
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value))
                    .collect();
                Ok(send(
                    StatusCode::OK,
                    &json!({"settings": settings, "defaults": defaults, "icon": icon}),
                ))
            }
            (&Method::PUT, "/settings") => {
                let mut body = body;
                if let Some(site) = body.get("inviteSite").and_then(Value::as_str) {
                    self.links.check(site).await.map_err(no_link)?;
                }
                self.set_afk(&mut body).await?;
                let (restart, settings, auto) = self
                    .with(move |db| {
                        let (restart, _) = store::save_settings(db, &body).map_err(invalid)?;
                        let changed: Vec<&str> = (body.keys().map(String::as_str))
                            .filter(|name| !name.to_ascii_lowercase().contains("password"))
                            .collect();
                        store::audit(db, ACTOR, "settings.update", &changed.join(", "))
                            .map_err(broken)?;
                        let auto = store::setting(db, "autoUpdate").map_err(broken)? == "1";
                        Ok((restart, store::view(db).map_err(broken)?, auto))
                    })
                    .await?;
                crate::updater::sync_auto(&self.data, auto);
                self.sessions.reread().await;
                let settings: Map<String, Value> = settings
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value))
                    .collect();
                Ok(ok(json!({"restartNeeded": restart, "settings": settings})))
            }
            (&Method::GET, "/logs") => {
                Ok(send(StatusCode::OK, &json!({"lines": log::recent(300)})))
            }
            (&Method::GET, "/audit") => {
                let entries = self
                    .with(|db| {
                        db.prepare("SELECT id,at,actor,action,detail FROM audit_log ORDER BY id DESC LIMIT 200")
                            .and_then(|mut rows| {
                                rows.query_map([], |r| {
                                    Ok(json!({"id": r.get::<_, i64>(0)?, "at": r.get::<_, i64>(1)?, "actor": r.get::<_, String>(2)?,
                                        "action": r.get::<_, String>(3)?, "detail": r.get::<_, String>(4)?}))
                                })?
                                .collect::<rusqlite::Result<Vec<Value>>>()
                            })
                            .map_err(broken)
                    })
                    .await?;
                Ok(send(StatusCode::OK, &json!({"entries": entries})))
            }
            (&Method::GET, "/keys") => {
                let keys = self
                    .with(|db| {
                        db.prepare("SELECT id,label,created_at,used_by,used_at FROM privilege_keys ORDER BY created_at DESC")
                            .and_then(|mut rows| {
                                rows.query_map([], |r| {
                                    Ok(json!({"id": r.get::<_, String>(0)?, "label": r.get::<_, String>(1)?, "createdAt": r.get::<_, i64>(2)?,
                                        "usedBy": r.get::<_, Option<String>>(3)?, "usedAt": r.get::<_, Option<i64>>(4)?}))
                                })?
                                .collect::<rusqlite::Result<Vec<Value>>>()
                            })
                            .map_err(broken)
                    })
                    .await?;
                Ok(send(StatusCode::OK, &json!({"keys": keys})))
            }
            (&Method::POST, "/keys") => {
                let label = body
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let label: String =
                    String::from_utf16_lossy(&label.encode_utf16().take(60).collect::<Vec<u16>>());
                let (id, key) = self
                    .with(move |db| {
                        let made = store::create_privilege_key(db, &label).map_err(broken)?;
                        store::audit(db, ACTOR, "key.create", &label).map_err(broken)?;
                        Ok(made)
                    })
                    .await?;
                Ok(ok(json!({"id": id, "key": key})))
            }
            (&Method::DELETE, key) if key.strip_prefix("/keys/").is_some_and(word) => {
                let id = key["/keys/".len()..].to_owned();
                let removed = self
                    .with(move |db| {
                        let label: Option<String> = db
                            .query_row(
                                "SELECT COALESCE(label,'') FROM privilege_keys WHERE id=?1 AND used_at IS NULL",
                                [&id],
                                |r| r.get(0),
                            )
                            .optional()
                            .map_err(broken)?;
                        let removed = db
                            .execute(
                                "DELETE FROM privilege_keys WHERE id=?1 AND used_at IS NULL",
                                [&id],
                            )
                            .map_err(broken)?;
                        if removed > 0 {
                            let label = label.unwrap_or_default();
                            store::audit(db, ACTOR, "key.revoke", &label).map_err(broken)?;
                        }
                        Ok(removed)
                    })
                    .await?;
                if removed == 0 {
                    return Err(refuse(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "That key was already used or removed.",
                    ));
                }
                Ok(ok(json!({})))
            }
            _ => self.manage(&method, path, body).await,
        }
    }

    /// Takes `afkChannel` and `afkMinutes` out of a settings change and makes
    /// what changed with `channel.update`, as an app would, so the same rules
    /// apply and connected apps hear of it. With no AFK channel the timeout
    /// is left in `body`, to be kept as an ordinary setting.
    async fn set_afk(&self, body: &mut Map<String, Value>) -> Result<(), Refusal> {
        let channel = body.remove("afkChannel");
        let minutes = body.remove("afkMinutes");
        if channel.is_none() && minutes.is_none() {
            return Ok(());
        }
        let current = self
            .with(|db| crate::afk::current(db).map_err(broken))
            .await?;
        let wanted = match channel {
            None => current.as_ref().map(|(id, _)| id.clone()),
            Some(Value::Null) => None,
            Some(Value::String(id)) if id.trim().is_empty() => None,
            Some(Value::String(id)) => Some(id.trim().to_owned()),
            Some(_) => return Err(invalid("Choose a voice channel, or none.")),
        };
        // The form sends numbers as text.
        let minutes = match minutes {
            Some(Value::String(text)) => Some(
                text.trim()
                    .parse::<f64>()
                    .map_or(Value::String(text), Value::from),
            ),
            other => other,
        };
        let stored = current.as_ref().map(|(_, m)| *m);
        let new_minutes =
            minutes.filter(|m| m.as_f64() != stored.map(f64::from) || current.is_none());
        let old = current.map(|(id, _)| id);
        let update = |id: &str, extra: Map<String, Value>| {
            let mut record = extra;
            record.insert("channelId".into(), id.into());
            record
        };
        match (&old, &wanted) {
            (Some(old), None) => {
                let record = update(old, Map::from_iter([("isAfk".into(), false.into())]));
                self.change("channel.update", record).await?;
            }
            (_, Some(new)) if old.as_ref() != Some(new) => {
                let mut extra = Map::from_iter([("isAfk".into(), true.into())]);
                if let Some(minutes) = &new_minutes {
                    extra.insert("afkMinutes".into(), minutes.clone());
                }
                self.change("channel.update", update(new, extra)).await?;
                return Ok(());
            }
            _ => {}
        }
        match (&wanted, new_minutes) {
            (Some(id), Some(minutes)) => {
                let extra = Map::from_iter([("afkMinutes".into(), minutes)]);
                self.change("channel.update", update(id, extra)).await?;
            }
            (None, Some(minutes)) => {
                body.insert("afkMinutes".into(), minutes);
            }
            _ => {}
        }
        Ok(())
    }

    /// Asks the service for a change, as the panel: every permission, above every role.
    async fn change(
        &self,
        op: &str,
        mut record: Map<String, Value>,
    ) -> Result<Map<String, Value>, Refusal> {
        record.insert("op".into(), op.into());
        self.sessions
            .panel(Value::Object(record))
            .await
            .map_err(|(code, message, _)| refusal(code, message))
    }

    /// Checks an uploaded icon (a custom emoji or a category icon) and keeps
    /// it in the files folder under a new name. `what` begins the refusals.
    fn keep_image(
        &self,
        body: &Map<String, Value>,
        what: &str,
    ) -> Result<(String, &'static str, usize), Refusal> {
        let data = image_data(body);
        crate::files::keep_image(&self.files, &data, what)
            .map_err(|(code, message)| refusal(code, message))
    }

    /// Sends an emoji or icon as the image type its bytes proved,
    /// never as anything a browser would run.
    fn image(&self, file: &str, kind: &str, gone: &str) -> Result<Reply, Refusal> {
        let data = (word(file)
            .then(|| std::fs::read(self.files.join(file)).ok())
            .flatten())
        .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "not_found", gone))?;
        let mut reply = Response::new(Full::new(Bytes::from(data)));
        let headers = reply.headers_mut();
        headers.insert(header::CONTENT_TYPE, kind.parse().map_err(broken)?);
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=86400"),
        );
        Ok(reply)
    }

    /// The server's structure and its people: channels, categories, roles, members and bans.
    async fn manage(
        &self,
        method: &Method,
        path: &str,
        mut body: Map<String, Value>,
    ) -> Result<Reply, Refusal> {
        let parts: Vec<&str> = path.split('/').skip(1).collect();
        if !parts.iter().all(|part| word(part)) {
            return Err(refuse(StatusCode::NOT_FOUND, "not_found", "Not found."));
        }
        let done = |reply: Map<String, Value>| Ok(ok(Value::Object(reply)));
        let number = |text: &str| {
            text.parse::<u64>()
                .ok()
                .filter(|_| text.bytes().all(|b| b.is_ascii_digit()))
        };
        match (method, parts.as_slice()) {
            (&Method::GET, ["channels"]) => {
                let channels = self
                    .with(|db| crate::panel_data::channels(db).map_err(broken))
                    .await?;
                Ok(send(
                    StatusCode::OK,
                    &json!({"channels": channels, "bitrates": {"min": 16_000, "default": 64_000, "max": 128_000},
                        "limits": {"description": 2000, "userLimit": 99}}),
                ))
            }
            (&Method::POST, ["channels"]) => done(self.change("channel.create", body).await?),
            (&Method::POST, ["channels", "order"]) => {
                done(self.change("channel.reorder", body).await?)
            }
            (&Method::GET | &Method::PUT, ["channels", id, "overrides"]) => {
                let mut reply = Map::new();
                if method == Method::PUT {
                    body.insert("channelId".into(), (*id).into());
                    reply = self.change("channel.permissions", body).await?;
                }
                let id = (*id).to_owned();
                let overrides = self
                    .with(move |db| crate::panel_data::overrides(db, &id).map_err(broken))
                    .await?;
                reply.insert("overrides".into(), overrides.into());
                match method == Method::PUT {
                    true => done(reply),
                    false => Ok(send(StatusCode::OK, &reply.into())),
                }
            }
            (&Method::PATCH, ["channels", id]) => {
                body.insert("channelId".into(), (*id).into());
                done(self.change("channel.update", body).await?)
            }
            (&Method::DELETE, ["channels", id]) => {
                body.insert("channelId".into(), (*id).into());
                done(self.change("channel.delete", body).await?)
            }
            (&Method::GET, ["categories"]) => {
                let categories = self
                    .with(|db| crate::panel_data::categories(db).map_err(broken))
                    .await?;
                Ok(send(
                    StatusCode::OK,
                    &json!({"categories": categories, "icons": crate::structure::ICONS}),
                ))
            }
            (&Method::POST, ["categories"]) => done(self.change("category.create", body).await?),
            (&Method::PATCH, ["categories", id]) => {
                body.insert("categoryId".into(), (*id).into());
                done(self.change("category.update", body).await?)
            }
            (&Method::DELETE, ["categories", id]) => {
                body.insert("categoryId".into(), (*id).into());
                done(self.change("category.delete", body).await?)
            }
            (&Method::PUT, ["categories", id, "image"]) => {
                let (file, kind, size) = self.keep_image(&body, "A category icon")?;
                let record = json!({"categoryId": id, "file": file, "type": kind, "size": size});
                let Value::Object(record) = record else {
                    unreachable!()
                };
                match self.change("category.image", record).await {
                    Ok(reply) => done(reply),
                    Err(refused) => {
                        let _ = std::fs::remove_file(self.files.join(&file));
                        Err(refused)
                    }
                }
            }
            (&Method::DELETE, ["categories", id, "image"]) => {
                body.insert("categoryId".into(), (*id).into());
                body.remove("file");
                done(self.change("category.image", body).await?)
            }
            // The same path the app is given, so the panel shows `category.image` as it is.
            (&Method::GET, ["category-icons", id]) => {
                let id = (*id).to_owned();
                let found = self
                    .with(move |db| {
                        db.query_row(
                            "SELECT image_file,image_type FROM categories WHERE id=?1 AND image_file IS NOT NULL",
                            [id],
                            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                        )
                        .optional()
                        .map_err(broken)
                    })
                    .await?;
                let (file, kind) = found.ok_or_else(|| {
                    refuse(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "That category has no icon.",
                    )
                })?;
                self.image(&file, &kind, "That category has no icon.")
            }
            (&Method::PUT, ["server-icon"]) => {
                let icon = self.sessions.set_icon(None, Some(image_data(&body))).await;
                let icon = icon.map_err(|(code, message, _)| refusal(code, message))?;
                Ok(ok(json!({"icon": icon})))
            }
            (&Method::DELETE, ["server-icon"]) => {
                let icon = self.sessions.set_icon(None, None).await;
                icon.map_err(|(code, message, _)| refusal(code, message))?;
                Ok(ok(json!({})))
            }
            (&Method::GET, ["server-icon"]) => {
                let found = self
                    .with(|db| crate::icon::stored(db).map_err(broken))
                    .await?;
                let (file, _, kind) = found
                    .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "not_found", crate::icon::NONE))?;
                self.image(&file, &kind, crate::icon::NONE)
            }
            (&Method::GET, ["emojis"]) => {
                let emojis = self
                    .with(|db| crate::panel_data::emojis(db).map_err(broken))
                    .await?;
                Ok(send(StatusCode::OK, &json!({"emojis": emojis})))
            }
            (&Method::POST, ["emojis"]) => {
                // The name is checked before the image, as the 1.0.0 server does.
                let name = crate::admin::emoji_name(body.get("name").unwrap_or(&Value::Null))
                    .map_err(|(code, message)| refusal(code, message))?;
                let wanted = name.clone();
                let taken = self
                    .with(move |db| {
                        db.prepare("SELECT 1 FROM emojis WHERE name=?1")
                            .and_then(|mut found| found.exists([wanted]))
                            .map_err(broken)
                    })
                    .await?;
                if taken {
                    return Err(invalid(format!(
                        "There is already an emoji called :{name}:."
                    )));
                }
                let (file, kind, size) = self.keep_image(&body, "An emoji")?;
                let record = json!({"name": name, "file": file, "type": kind, "size": size});
                let Value::Object(record) = record else {
                    unreachable!()
                };
                match self.change("emoji.add", record).await {
                    Ok(reply) => done(reply),
                    Err(refused) => {
                        let _ = std::fs::remove_file(self.files.join(&file));
                        Err(refused)
                    }
                }
            }
            (&Method::GET, ["emojis", id]) => {
                let id = (*id).to_owned();
                let wanted = id.clone();
                let kind = self
                    .with(move |db| {
                        db.query_row("SELECT type FROM emojis WHERE id=?1", [wanted], |r| {
                            r.get::<_, String>(0)
                        })
                        .optional()
                        .map_err(broken)
                    })
                    .await?;
                let kind = kind.ok_or_else(|| {
                    refuse(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "That emoji no longer exists.",
                    )
                })?;
                self.image(&id, &kind, "That emoji no longer exists.")
            }
            (&Method::DELETE, ["emojis", id]) => {
                body.insert("id".into(), (*id).into());
                done(self.change("emoji.delete", body).await?)
            }
            (&Method::GET, ["members"]) => {
                let (online, _) = self.sessions.present();
                let members = self
                    .with(move |db| crate::panel_data::members(db, &online).map_err(broken))
                    .await?;
                Ok(send(StatusCode::OK, &json!({"members": members})))
            }
            // Removing inactive members: how many a threshold would remove, then removing them.
            (&Method::GET, ["members", "inactive", days]) if number(days).is_some() => {
                body.insert("days".into(), number(days).into());
                let found = self.change("members.inactive", body).await?;
                Ok(send(StatusCode::OK, &json!({"count": found["count"]})))
            }
            (&Method::POST, ["members", "prune"]) => {
                let mut removed = self.change("members.prune", body).await?;
                let count = removed.remove("count");
                removed.insert("removed".into(), count.into());
                done(removed)
            }
            (&Method::POST, ["members", id, action]) if number(id).is_some() => {
                body.insert("userId".into(), number(id).into());
                let truthy = |value: Option<&Value>| match value {
                    None | Some(Value::Null) | Some(Value::Bool(false)) => false,
                    Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n != 0.0),
                    Some(Value::String(text)) => !text.is_empty(),
                    Some(_) => true,
                };
                match *action {
                    "admin" => {
                        let admin = truthy(body.get("admin"));
                        body.insert("admin".into(), admin.into());
                        return done(self.change("member.admin", body).await?);
                    }
                    "roles" => {
                        return done(self.change("member.roles", body).await?);
                    }
                    "kick" | "ban" | "mute" | "move" | "timeout" => {
                        let muted = truthy(body.get("muted"));
                        body.insert("muted".into(), muted.into());
                        body.insert("op".into(), format!("member.{action}").into());
                        let ended = (self.sessions.panel_moderate(&Value::Object(body)).await)
                            .map_err(|(code, message)| refusal(&code, message))?;
                        if !ended.is_empty() {
                            let bots = crate::bot::need_tokens(&ended);
                            return Ok(ok(json!({"botsNeedToken": bots})));
                        }
                    }
                    _ => return Err(refuse(StatusCode::NOT_FOUND, "not_found", "Not found.")),
                }
                Ok(ok(json!({})))
            }
            (&Method::GET, ["invites"]) => {
                let mut found = self.change("invite.list", body).await?;
                let mut invites = found.remove("invites").unwrap_or_default();
                let short = self.links.show(&mut invites).await.map_err(no_link)?;
                Ok(send(
                    StatusCode::OK,
                    &json!({"invites": invites, "short": short}),
                ))
            }
            // The invite's short web link, made if there is none.
            (&Method::POST, ["invites", token, "link"]) => {
                let address = body.get("address").and_then(Value::as_str).unwrap_or("");
                let url = self.links.make(token, address).await.map_err(no_link)?;
                Ok(ok(json!({"url": url})))
            }
            (&Method::POST, ["invites"]) => done(self.change("invite.create", body).await?),
            (&Method::PATCH, ["invites", token]) => {
                body.insert("token".into(), (*token).into());
                let changed = self.change("invite.update", body).await?;
                self.links.changed.notify_one();
                done(changed)
            }
            (&Method::DELETE, ["invites", token]) => {
                body.insert("token".into(), (*token).into());
                let revoked = self.change("invite.revoke", body).await?;
                self.links.changed.notify_one();
                done(revoked)
            }
            (&Method::GET, ["webhooks"]) => {
                let mut found = self.change("webhook.list", body).await?;
                let (webhooks, port) = (
                    found.remove("webhooks").unwrap_or_default(),
                    found.remove("integrationsPort").unwrap_or_default(),
                );
                let problem = self.sessions.integrations.problem();
                let lacks = self.sessions.pictures.lacks().await;
                Ok(send(
                    StatusCode::OK,
                    &json!({"webhooks": webhooks, "port": port, "problem": problem, "needsAddress": lacks}),
                ))
            }
            (&Method::DELETE, ["webhooks", id]) if number(id).is_some() => {
                body.insert("webhookId".into(), number(id).into());
                done(self.change("webhook.delete", body).await?)
            }
            (&Method::GET, ["bots"]) => {
                let found = self.change("bot.list", body).await?;
                Ok(send(StatusCode::OK, &json!({"bots": found["bots"]})))
            }
            (&Method::DELETE, ["bots", id]) if number(id).is_some() => {
                body.insert("botId".into(), number(id).into());
                done(self.change("bot.delete", body).await?)
            }
            (&Method::DELETE, ["bots", id, "devices", device]) if number(id).is_some() => {
                body.insert("deviceId".into(), (*device).into());
                done(self.change("device.remove", body).await?)
            }
            (&Method::GET, ["roles"]) => {
                let roles = self
                    .with(|db| crate::panel_data::roles(db).map_err(broken))
                    .await?;
                Ok(send(
                    StatusCode::OK,
                    &json!({"roles": roles, "keys": {"server": crate::panel_data::SERVER_KEYS, "channel": crate::panel_data::CHANNEL_KEYS}}),
                ))
            }
            (&Method::POST, ["roles"]) => done(self.change("role.create", body).await?),
            (&Method::POST, ["roles", "order"]) => done(self.change("role.reorder", body).await?),
            (&Method::PATCH, ["roles", id]) => {
                body.insert("roleId".into(), (*id).into());
                done(self.change("role.update", body).await?)
            }
            (&Method::DELETE, ["roles", id]) => {
                body.insert("roleId".into(), (*id).into());
                done(self.change("role.delete", body).await?)
            }
            (&Method::GET, ["bans"]) => {
                let bans = self
                    .with(|db| crate::panel_data::bans(db).map_err(broken))
                    .await?;
                Ok(send(StatusCode::OK, &json!({"bans": bans})))
            }
            (&Method::DELETE, ["bans", id]) if number(id).is_some() => {
                body.insert("userId".into(), number(id).into());
                done(self.change("member.unban", body).await?)
            }
            _ => Err(refuse(StatusCode::NOT_FOUND, "not_found", "Not found.")),
        }
    }

    /// A file of the built panel; any other path is the page itself.
    fn asset(&self, method: &Method, pathname: &str) -> Reply {
        let plain = |status: StatusCode, text: &'static str| {
            let mut reply = Response::new(Full::new(Bytes::from_static(text.as_bytes())));
            *reply.status_mut() = status;
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            reply
        };
        if method != Method::GET && method != Method::HEAD {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "");
        }
        // Only names made of ordinary parts are looked for on disk.
        let parts: Vec<&str> = pathname
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        let ordinary = |part: &&str| {
            *part != ".."
                && *part != "."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        let wanted = parts.iter().all(ordinary).then(|| {
            parts
                .iter()
                .fold(self.assets.clone(), |dir, part| dir.join(part))
        });
        let file = wanted
            .filter(|file| !parts.is_empty() && file.is_file())
            .unwrap_or_else(|| self.assets.join("index.html"));
        let Ok(data) = std::fs::read(&file) else {
            return plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "The panel has not been built. Run: npm run build:panel\n",
            );
        };
        let kind = match file.extension().and_then(|e| e.to_str()).unwrap_or("") {
            "html" => "text/html; charset=utf-8",
            "js" => "text/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "woff2" => "font/woff2",
            "json" => "application/json",
            _ => "application/octet-stream",
        };
        let hashed = file
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|dir| dir == "assets");
        let cache = if hashed {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        let body = if method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(data)
        };
        let mut reply = Response::new(Full::new(body));
        let headers = reply.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_POLICY),
        );
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        reply
    }

    async fn handle(self: Arc<Self>, request: Request<Incoming>, who: String) -> Reply {
        let path = request.uri().path().to_owned();
        match path.strip_prefix("/api") {
            Some(rest) if rest.starts_with('/') => match self.api(request, rest, who).await {
                Ok(reply) => reply,
                Err(Refusal(status, code, message)) => send(
                    status,
                    &json!({"ok": false, "error": code, "message": message}),
                ),
            },
            _ => self.asset(request.method(), &path),
        }
    }

    /// Serves the panel until `shutdown` completes.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        acceptor: Arc<RwLock<TlsAcceptor>>,
        shutdown: impl Future<Output = ()>,
    ) {
        tokio::pin!(shutdown);
        loop {
            let (socket, peer) = tokio::select! {
                () = &mut shutdown => return,
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let panel = self.clone();
            let tls = self.secure.then(|| acceptor.read().expect("tls").clone());
            tokio::spawn(async move {
                let who = peer.ip().to_canonical().to_string();
                let service = service_fn(move |request| {
                    let (panel, who) = (panel.clone(), who.clone());
                    async move { Ok::<_, std::convert::Infallible>(panel.handle(request, who).await) }
                });
                let mut http = hyper::server::conn::http1::Builder::new();
                http.header_read_timeout(Duration::from_secs(10));
                http.timer(hyper_util::rt::TokioTimer::new());
                match tls {
                    Some(tls) => {
                        let Ok(Ok(stream)) =
                            tokio::time::timeout(Duration::from_secs(10), tls.accept(socket)).await
                        else {
                            return;
                        };
                        let _ = http.serve_connection(TokioIo::new(stream), service).await;
                    }
                    None => {
                        let _ = http.serve_connection(TokioIo::new(socket), service).await;
                    }
                }
            });
        }
    }
}

/// A name made of letters, digits, `_` and `-`, as ids in panel paths are.
fn word(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Opens the panel's port. An address this machine does not have is an error
/// the operator can fix from the command line.
pub(crate) fn listen(host: &str, port: u16) -> io::Result<TcpListener> {
    let address: IpAddr = host
        .parse()
        .map_err(|_| io::Error::other("the panel address is not an IP address"))?;
    let listener = std::net::TcpListener::bind((address, port))?;
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_computer_is_loopback() {
        for host in ["localhost", "127.0.0.1", "127.8.9.1", "::1", "[::1]"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in [
            "",
            "127.0.0.1.nip.io",
            "127.example.org",
            "127.",
            "localhost.example.org",
            "0.0.0.0",
            "::",
            "[2001:db8::1]",
            "192.168.1.5",
        ] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}
