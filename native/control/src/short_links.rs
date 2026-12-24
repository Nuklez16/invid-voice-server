//! Short web links for invites (docs/operating.md, Invites). The website
//! named by the setting `inviteSite` keeps an invite's address, certificate
//! and token under a code, and gives them back to whoever opens
//! `<site>/invite/<code>`. Links are made here and not by the panel's page:
//! that page may be plain HTTP on a private network and its content policy
//! lets it talk to this server only, and here the secret that deletes a link
//! again is kept, so revoking an invite takes its link down whoever revokes it.
//! That secret is made and kept here before the site is asked. When its reply
//! is lost, the link is asked for again with the same secret, to be handed out
//! or taken down.
use crate::{
    certificate::{Certificate, now},
    fetch, log,
    sessions::Sessions,
    store,
};
use http_body_util::Full;
use hyper::{Method, Request, body::Bytes};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

/// A link is asked for again after this long, or the site would forget one
/// nobody opened (it does after 90 days).
const REFRESH_MS: i64 = 30 * 24 * 3_600_000;
const TIMEOUT: Duration = Duration::from_secs(10);
/// The waits before trying again to keep a link, and to take one down. A site
/// that makes its own secrets gives each once, and then only this holds it.
const KEEP: [u64; 4] = [0, 100, 400, 1500];
const DISCARD: [u64; 2] = [0, 500];
/// How often revoked and changed invites are looked for: also the first wait
/// after something failed, which doubles each time up to the longest.
const TIDY: Duration = Duration::from_secs(60);
const TIDY_MAX: Duration = Duration::from_secs(3600);
/// The site is told of a later end once an hour for each link, or when the
/// end it knows is this near. Until then its link works as it is.
const AGAIN_MS: i64 = 3_600_000;
const NEAR_MS: i64 = AGAIN_MS / 2;
/// A link that outlasts its invite is taken down this long after the invite
/// ended, as the site does with a link that ended itself.
const OUTLASTS_MS: i64 = 24 * 3_600_000;
/// Links asked for in an hour without anyone asking in the panel. The site
/// takes 120 from one address; the rest is for the panel.
const UPKEEP: usize = 60;
const HOUR: Duration = Duration::from_secs(3600);

/// Why there is no link: what to tell the operator.
#[derive(Debug, PartialEq)]
pub(crate) enum Refused {
    /// The address, the invite or the site can't have one.
    Invalid(String),
    /// The site can't be used now, or at all.
    Unavailable(String),
    Broken(String),
}

impl Refused {
    fn text(self) -> String {
        let (Self::Invalid(why) | Self::Unavailable(why) | Self::Broken(why)) = self;
        why
    }
}

fn broken(problem: impl std::fmt::Display) -> Refused {
    Refused::Broken(problem.to_string())
}

/// What else would fail like a request that did.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reach {
    /// This link only.
    Link,
    /// Every request of its method: the site counts them (HTTP 429).
    Method,
    /// Everything asked of the site: it did not answer.
    Site,
    /// The same, and this request never got to it.
    Unsent,
}

struct Trouble(Reach, Refused);

fn reach(status: u16) -> Reach {
    match status {
        429 => Reach::Method,
        _ => Reach::Link,
    }
}

impl From<Refused> for Trouble {
    fn from(refused: Refused) -> Self {
        Self(Reach::Link, refused)
    }
}

/// What is left alone for a while after it failed, by link, method or site.
/// In memory: a restart tries everything again at once.
#[derive(Default)]
struct Waits(HashMap<String, (u32, Instant)>);

impl Waits {
    fn failures(&self, key: &str) -> u32 {
        self.0.get(key).map_or(0, |(failures, _)| *failures)
    }

    fn waiting(&self, keys: &[String], now: Instant) -> bool {
        (keys.iter()).any(|key| self.0.get(key).is_some_and(|(_, until)| *until > now))
    }

    /// Returns whether it is the first failure in a row.
    fn failed(&mut self, key: &str, first: Duration, now: Instant) -> bool {
        let failures = self.failures(key) + 1;
        let wait = first.saturating_mul(1 << (failures - 1).min(16));
        self.0
            .insert(key.to_owned(), (failures, now + wait.min(TIDY_MAX)));
        failures == 1
    }
}

/// A link that needs something of its site.
struct Due {
    row: i64,
    site: String,
    token: String,
    address: String,
    fingerprint: String,
    ends: Option<i64>,
    what: What,
}

enum What {
    /// To be taken down there and forgotten here. Without a `url` it has to be
    /// asked for first.
    Drop { url: String, secret: Option<String> },
    /// To be asked for again, to last until `ends`.
    Ask,
}

/// What is kept of a link.
struct Kept {
    row: i64,
    /// Empty while the site's answer is not known.
    url: String,
    secret: Option<String>,
    /// The latest end the site was given. It never makes a link end sooner.
    ends: Option<i64>,
    asked_at: i64,
}

impl Kept {
    /// Whether the site has the link, as far as can be told: past its end, or
    /// long unopened, it may have forgotten it and would make another.
    fn known(&self) -> bool {
        let stays = self.ends.unwrap_or(self.asked_at + 3 * REFRESH_MS);
        !self.url.is_empty() && stays > now()
    }
}

/// The later of two ends, where None is no end.
fn later(one: Option<i64>, other: Option<i64>) -> Option<i64> {
    one.zip(other).map(|(one, other)| one.max(other))
}

impl Due {
    /// Whether the site is asked for the link, and not only to delete it.
    fn asks(&self) -> bool {
        match &self.what {
            What::Drop { url, .. } => url.is_empty(),
            What::Ask => true,
        }
    }

    /// What its failures are counted under: the link, the method, the site.
    fn keys(&self) -> [String; 3] {
        let method = if self.asks() { "POST" } else { "DELETE" };
        [
            format!("link {}", self.row),
            format!("{method} {}", self.site),
            self.site.clone(),
        ]
    }
}

/// `inviteSite` as it is kept: an https origin written the one way a site
/// writes its own, or "" to make no short links. Plain http is taken only for
/// this computer, for development.
pub(crate) fn site(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('/').to_ascii_lowercase();
    if text.is_empty() {
        return Some(text);
    }
    let uri: hyper::Uri = text.parse().ok()?;
    let (scheme, host, given) = (uri.scheme_str()?, uri.host()?, uri.authority()?.as_str());
    let usual = match scheme {
        "https" => 443,
        "http" if crate::panel::is_loopback(host) => 80,
        _ => return None,
    };
    // Nothing but a scheme, a host and a port.
    if given.contains('@') || text != format!("{scheme}://{given}") || text.len() > 200 {
        return None;
    }
    let port = match given.strip_prefix(host)? {
        "" => usual,
        port => port.strip_prefix(':')?.parse::<u16>().ok()?,
    };
    let host = match host.strip_prefix('[') {
        Some(ip) => {
            let ip: std::net::Ipv6Addr = ip.strip_suffix(']')?.parse().ok()?;
            format!("[{ip}]")
        }
        None => host.to_owned(),
    };
    match port {
        0 => None,
        port if port == usual => Some(format!("{scheme}://{host}")),
        port => Some(format!("{scheme}://{host}:{port}")),
    }
}

/// `host[:port]` as links have it, by the desktop app's rules
/// (native/core/src/invite.rs there), or None.
fn address(text: &str) -> Option<String> {
    let text = text.trim().to_ascii_lowercase();
    let (host, rest) = match text.strip_prefix('[') {
        Some(inner) => {
            let (ip, rest) = inner.split_once(']')?;
            ip.parse::<std::net::Ipv6Addr>().ok()?;
            (format!("[{ip}]"), rest)
        }
        None => {
            let end = text.find(':').unwrap_or(text.len());
            (text[..end].to_owned(), &text[end..])
        }
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    if host.is_empty() || host.len() > 253 || !(host.starts_with('[') || host.bytes().all(plain)) {
        return None;
    }
    let port = match rest.strip_prefix(':') {
        None if rest.is_empty() => 9987,
        Some(digits) if digits.bytes().all(|b| b.is_ascii_digit()) => digits.parse::<u16>().ok()?,
        _ => return None,
    };
    (port > 0).then(|| format!("{host}:{port}"))
}

/// The code of a link `site` gave, if it is that site's own invite page.
fn code<'a>(site: &str, url: &'a str) -> Option<&'a str> {
    let code = url.strip_prefix(site)?.strip_prefix("/invite/")?;
    code_like(code).then_some(code)
}

fn code_like(code: &str) -> bool {
    (4..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Why the link in a reply can't be handed out. Links are taken only at the
/// very origin that was entered: whoever opens one trusts that name, and
/// which other names belong to the same people can't be told from here.
fn elsewhere(site: &str, reply: &Value) -> String {
    let origin = reply["url"].as_str().and_then(|url| {
        let uri: hyper::Uri = url.parse().ok()?;
        self::site(&format!("{}://{}", uri.scheme_str()?, uri.authority()?))
    });
    match origin.filter(|origin| origin != site) {
        Some(origin) => format!(
            "{} makes its links at {origin}. Enter that as the website for short links under Settings.",
            name(site)
        ),
        None => format!(
            "{} answered with something that is not one of its invite links.",
            name(site)
        ),
    }
}

/// Takes a link down at its site. One that is gone already is as good.
async fn take_down(site: &str, code: &str, secret: &str) -> Result<(), Trouble> {
    let ask = Request::builder()
        .method(Method::DELETE)
        .uri(format!("{site}/api/voice/invites/{code}"))
        .header("Authorization", format!("Bearer {secret}"))
        .body(Full::default())
        .map_err(broken)?;
    match send(site, ask).await? {
        (200..=299 | 404 | 410, _) => Ok(()),
        (status, _) => Err(Trouble(
            reach(status),
            Refused::Unavailable(format!(
                "{} did not take a link down (HTTP {status}).",
                name(site)
            )),
        )),
    }
}

/// Takes down a link kept here. Without its secret someone else made it first,
/// usually the desktop app, which deletes it itself.
async fn withdraw(site: &str, url: &str, secret: Option<&str>) -> Result<(), Trouble> {
    match (secret, code(site, url)) {
        (Some(secret), Some(code)) => take_down(site, code, secret).await,
        _ => Ok(()),
    }
}

/// Takes down a link that won't be handed out, if the reply says it is this
/// server's. Returns whether the site has none of this server's now.
async fn discard(site: &str, reply: &Value) -> bool {
    let Some(secret) = reply["secret"].as_str() else {
        return true;
    };
    let last = || reply["url"].as_str().and_then(|url| url.rsplit('/').next());
    let code = (reply["code"].as_str().filter(|code| code_like(code)))
        .or_else(|| last().filter(|code| code_like(code)));
    let mut why = "its reply has no code.".to_owned();
    for wait in DISCARD {
        let Some(code) = code else { break };
        tokio::time::sleep(Duration::from_millis(wait)).await;
        match take_down(site, code, secret).await {
            Ok(()) => return true,
            Err(Trouble(_, problem)) => why = problem.text(),
        }
    }
    log::warn(
        "invites",
        format!(
            "A short link that was made but not used could not be taken down, and stays at {} until it ends: {why}",
            name(site)
        ),
    );
    false
}

/// Asks a site for the link of an invite.
async fn post(site: &str, body: &Value) -> Result<(u16, Value), Trouble> {
    let ask = Request::post(format!("{site}/api/voice/invites"))
        .header("Content-Type", "application/json")
        .body(Full::from(body.to_string()))
        .map_err(broken)?;
    send(site, ask).await
}

/// Where what is kept of links is written.
enum Keeper {
    Service(Arc<Sessions>),
    /// Straight into the test's database, after this many refusals.
    #[cfg(test)]
    Test(Arc<Mutex<Connection>>, Arc<std::sync::atomic::AtomicUsize>),
}

pub(crate) struct ShortLinks {
    /// Only read here. What it writes goes through the service, which takes
    /// anyone else's write for another program's.
    db: Arc<Mutex<Connection>>,
    keeper: Keeper,
    certificate: Arc<RwLock<Certificate>>,
    /// One request to the site at a time.
    one: tokio::sync::Mutex<()>,
    waits: Mutex<Waits>,
    /// When links were asked for without anyone asking in the panel.
    upkeep: Mutex<Vec<Instant>>,
    /// Told when an invite was changed or revoked in the panel.
    pub changed: tokio::sync::Notify,
}

impl ShortLinks {
    pub fn new(
        db: Arc<Mutex<Connection>>,
        sessions: Arc<Sessions>,
        certificate: Arc<RwLock<Certificate>>,
    ) -> Self {
        Self::kept_by(Keeper::Service(sessions), db, certificate)
    }

    fn kept_by(
        keeper: Keeper,
        db: Arc<Mutex<Connection>>,
        certificate: Arc<RwLock<Certificate>>,
    ) -> Self {
        Self {
            db,
            keeper,
            certificate,
            one: tokio::sync::Mutex::new(()),
            waits: Mutex::default(),
            upkeep: Mutex::default(),
            changed: tokio::sync::Notify::new(),
        }
    }

    fn fingerprint(&self) -> String {
        let certificate = self.certificate.read().expect("certificate");
        certificate.fingerprint.replace(':', "").to_lowercase()
    }

    async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, Refused> {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            work(&db.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
        })
        .await
        .map_err(broken)?
        .map_err(broken)
    }

    async fn save(&self, record: Value) -> Result<(), Refused> {
        let done = match &self.keeper {
            Keeper::Service(sessions) => sessions.panel(record).await.map(|_| ()),
            #[cfg(test)]
            Keeper::Test(db, refusals) => tests::keep(db, refusals, record),
        };
        done.map_err(|(_, why, _)| Refused::Broken(why))
    }

    /// Saves what is known of a link, trying for a moment if it can't be.
    async fn keep(&self, record: Value) -> Result<(), Trouble> {
        for wait in KEEP {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            if self.save(record.clone()).await.is_ok() {
                return Ok(());
            }
        }
        let why = "The server could not save the short link, so it is not used. Try again.";
        Err(Refused::Unavailable(why.into()).into())
    }

    /// Whether `given`, about to be saved as `inviteSite`, gives out links
    /// this server can use: asks it for one that leads nowhere, and takes
    /// that down again. A site that can't be asked now is taken as it is;
    /// making a link says what is wrong then.
    pub async fn check(&self, given: &str) -> Result<(), Refused> {
        // What is no origin at all is refused where it is saved.
        let Some(site) = site(given).filter(|site| !site.is_empty()) else {
            return Ok(());
        };
        if site == self.site().await? {
            return Ok(());
        }
        let token = store::token(16).map_err(broken)?;
        let body = json!({"address":"check.invalid:9987","fingerprint":"0".repeat(64),
            "token":token,"expiresAt":now() + 3_600_000});
        let _one = self.one.lock().await;
        let Ok((status, reply)) = post(&site, &body).await else {
            return Ok(());
        };
        discard(&site, &reply).await;
        let url = reply["url"].as_str().and_then(|url| code(&site, url));
        match status {
            200 | 201 if url.is_some() => Ok(()),
            200 | 201 => Err(Refused::Invalid(elsewhere(&site, &reply))),
            429 | 500.. => Ok(()),
            _ => Err(Refused::Invalid(format!(
                "{} does not make short invite links (HTTP {status}).",
                name(&site)
            ))),
        }
    }

    async fn site(&self) -> Result<String, Refused> {
        self.with(|db| store::setting(db, "inviteSite")).await
    }

    /// Adds each invite's short links to it, by the address they lead to.
    /// Returns whether new ones can be made.
    pub async fn show(&self, invites: &mut Value) -> Result<bool, Refused> {
        let (site, fingerprint) = (self.site().await?, self.fingerprint());
        let on = !site.is_empty();
        let rows: Vec<(String, String, String)> = self
            .with(move |db| {
                db.prepare(
                    "SELECT token,address,url FROM invite_links
                    WHERE site=?1 AND fingerprint=?2 AND url<>''",
                )?
                .query_map([site, fingerprint], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect()
            })
            .await?;
        for invite in invites.as_array_mut().into_iter().flatten() {
            let links: Map<String, Value> = (rows.iter())
                .filter(|(token, ..)| invite["token"] == token.as_str())
                .map(|(_, address, url)| (address.clone(), url.as_str().into()))
                .collect();
            if !links.is_empty() {
                invite["links"] = links.into();
            }
        }
        Ok(on)
    }

    /// The short link of a live invite at `typed`, made if there is none yet.
    /// Goes on to the end if whoever asked hangs up, so the site's answer is
    /// not lost with them.
    pub async fn make(self: &Arc<Self>, token: &str, typed: &str) -> Result<String, Refused> {
        let address = address(typed).ok_or_else(|| Refused::Invalid(
            "That address can't go in a link. Enter a name or IP address, with a port if it isn't 9987.".into(),
        ))?;
        let (links, token) = (self.clone(), token.to_owned());
        tokio::spawn(async move { links.find(&token, address).await })
            .await
            .map_err(broken)?
    }

    async fn find(&self, token: &str, address: String) -> Result<String, Refused> {
        let _one = self.one.lock().await;
        let site = self.site().await?;
        if site.is_empty() {
            return Err(Refused::Unavailable(
                "Short links are switched off under Settings.".into(),
            ));
        }
        let fingerprint = self.fingerprint();
        let key = (
            token.to_owned(),
            site.clone(),
            address.clone(),
            fingerprint.clone(),
        );
        let found: Option<(Option<i64>, Option<String>)> = self
            .with(move |db| {
                db.query_row(
                    "SELECT i.expires_at,(SELECT l.url FROM invite_links l WHERE l.token=i.token
                        AND l.site=?2 AND l.address=?3 AND l.fingerprint=?4 AND l.url<>''
                        AND (l.ends IS NULL OR l.ends>=i.expires_at))
                    FROM invites i WHERE i.token=?1 AND i.revoked_at IS NULL
                    AND (i.expires_at IS NULL OR i.expires_at>?5)",
                    params![key.0, key.1, key.2, key.3, now()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .await?;
        match found {
            None => Err(Refused::Invalid("That invite no longer works.".into())),
            Some((_, Some(url))) => Ok(url),
            Some((ends, None)) => {
                let asked = self.ask(token, &site, &address, &fingerprint, ends).await;
                asked.map(|(url, _)| url).map_err(|Trouble(_, why)| why)
            }
        }
    }

    async fn kept(&self, key: [String; 4]) -> Result<Option<Kept>, Refused> {
        self.with(move |db| {
            db.query_row(
                "SELECT rowid,url,secret,ends,asked_at FROM invite_links
                WHERE token=?1 AND site=?2 AND address=?3 AND fingerprint=?4",
                key,
                |r| {
                    Ok(Kept {
                        row: r.get(0)?,
                        url: r.get(1)?,
                        secret: r.get(2)?,
                        ends: r.get(3)?,
                        asked_at: r.get(4)?,
                    })
                },
            )
            .optional()
        })
        .await
    }

    /// Asks the site for the link and keeps what it gives: the link, and the
    /// secret that deletes it unless someone else made it. Asking for one it
    /// has gives the same one, made to last as long as the invite does now.
    ///
    /// Before a link may be made its secret is kept, in a row without a `url`.
    /// That row stays while it is not known whether the site made the link.
    async fn ask(
        &self,
        token: &str,
        site: &str,
        address: &str,
        fingerprint: &str,
        ends: Option<i64>,
    ) -> Result<(String, Option<String>), Trouble> {
        let key = [token, site, address, fingerprint].map(str::to_owned);
        let kept = self.kept(key.clone()).await?;
        let ends = kept.as_ref().map_or(ends, |kept| later(kept.ends, ends));
        let known = kept.as_ref().filter(|kept| kept.known());
        let record = |url: &str, secret: Option<&str>| {
            json!({"op":"invite.linked","token":token,"site":site,"address":address,
                "fingerprint":fingerprint,"url":url,"secret":secret,"ends":ends})
        };
        let secret = match (known, kept.as_ref().and_then(|kept| kept.secret.clone())) {
            (Some(_), secret) => secret,
            (None, secret) => {
                let secret = secret.map_or_else(|| store::token(32).map_err(broken), Ok)?;
                self.keep(record("", Some(&secret))).await?;
                Some(secret)
            }
        };
        let mut body = json!({"address":address,"fingerprint":fingerprint,"token":token});
        if let Some(ends) = ends {
            body["expiresAt"] = ends.into();
        }
        if let Some(secret) = &secret {
            body["secret"] = secret.as_str().into();
        }
        let (problem, made_none) = match post(site, &body).await {
            Err(trouble) => {
                let unsent = trouble.0 == Reach::Unsent;
                (trouble, unsent && kept.is_none())
            }
            Ok((status, reply)) => {
                let url = reply["url"].as_str();
                let why = match (status, url.filter(|url| code(site, url).is_some())) {
                    (200 | 201, Some(url)) => {
                        // It comes with a link of this server's. Without it the
                        // link is someone else's, or the one known already from
                        // a site that tells its secret once.
                        let same = known.is_some_and(|known| known.url == url);
                        let theirs = reply["secret"].as_str().map(str::to_owned);
                        let secret = theirs.or(secret.clone().filter(|_| same));
                        match self.keep(record(url, secret.as_deref())).await {
                            Ok(()) => return Ok((url.to_owned(), secret)),
                            Err(Trouble(_, why)) => why.text(),
                        }
                    }
                    (200 | 201, None) => elsewhere(site, &reply),
                    (429, _) => format!(
                        "{} takes no more links from this server for now. Try again in an hour.",
                        name(site)
                    ),
                    _ => format!("{} did not make a link (HTTP {status}).", name(site)),
                };
                // One handed out before stays, whatever is wrong now.
                let old = known.is_some() && reply["secret"].as_str() == secret.as_deref();
                let gone = !old && discard(site, &reply).await;
                let made_none = match status {
                    200 | 201 => gone,
                    // This request made none; one before it may have.
                    400..=499 => kept.is_none(),
                    // Whoever answers for the site may not know what it did.
                    _ => false,
                };
                let why = Refused::Unavailable(why);
                (Trouble(reach(status), why), made_none)
            }
        };
        if made_none
            && known.is_none()
            && let Ok(Some(Kept { row, .. })) = self.kept(key).await
        {
            // Left behind, it would only be asked for once more.
            let _ = self.save(json!({"op":"invite.unlinked","row":row})).await;
        }
        Err(problem)
    }

    /// The links to take down: those of revoked invites, and those the site
    /// would keep though their invite ended a day ago. The site never shortens a
    /// link's life, and the secret can end it once, not at each change.
    async fn dead(&self) -> Result<Vec<Due>, Refused> {
        self.with(|db| {
            db.prepare(
                "SELECT l.rowid,l.site,l.token,l.address,l.fingerprint,l.ends,l.url,l.secret
                FROM invite_links l
                JOIN invites i USING (token) WHERE i.revoked_at IS NOT NULL
                OR (i.expires_at<?1-?2 AND (l.ends IS NULL OR l.ends>?1))",
            )?
            .query_map([now(), OUTLASTS_MS], |r| {
                let (url, secret) = (r.get(6)?, r.get(7)?);
                Ok(Due {
                    row: r.get(0)?,
                    site: r.get(1)?,
                    token: r.get(2)?,
                    address: r.get(3)?,
                    fingerprint: r.get(4)?,
                    ends: r.get(5)?,
                    what: What::Drop { url, secret },
                })
            })?
            .collect()
        })
        .await
    }

    /// The links to ask the configured site for again: those whose invite
    /// ends later than it knows, soonest needed first, those it might forget,
    /// and those whose answer was lost. An earlier end needs nothing of it: the server refuses the
    /// invite from then on, whatever the site still shows.
    async fn behind(&self, site: String, fingerprint: String) -> Result<Vec<Due>, Refused> {
        self.with(move |db| {
            db.prepare(
                "SELECT l.rowid,l.site,l.token,l.address,l.fingerprint,i.expires_at FROM invite_links l
                JOIN invites i USING (token) WHERE l.site=?1 AND l.fingerprint=?2
                AND i.revoked_at IS NULL AND (i.expires_at IS NULL OR i.expires_at>?3)
                AND (l.url='' OR l.asked_at<?3-?4 OR (l.ends IS NOT NULL
                    AND (i.expires_at IS NULL OR i.expires_at>l.ends)
                    AND (l.asked_at<?3-?5 OR l.ends<?3+?6)))
                ORDER BY l.ends IS NULL,l.ends",
            )?
            .query_map(
                params![site, fingerprint, now(), REFRESH_MS, AGAIN_MS, NEAR_MS],
                |r| {
                    Ok(Due {
                        row: r.get(0)?,
                        site: r.get(1)?,
                        token: r.get(2)?,
                        address: r.get(3)?,
                        fingerprint: r.get(4)?,
                        ends: r.get(5)?,
                        what: What::Ask,
                    })
                },
            )?
            .collect()
        })
        .await
    }

    /// Whether one more link may be asked for unasked this hour; counts it.
    fn may_ask(&self) -> bool {
        let (mut asked, now) = (self.upkeep.lock().expect("upkeep"), Instant::now());
        asked.retain(|at| now.saturating_duration_since(*at) < HOUR);
        let may = asked.len() < UPKEEP;
        if may {
            asked.push(now);
        }
        may
    }

    async fn settle(&self, due: &Due) -> Result<(), Trouble> {
        let _one = self.one.lock().await;
        let ask = || {
            self.ask(
                &due.token,
                &due.site,
                &due.address,
                &due.fingerprint,
                due.ends,
            )
        };
        let What::Drop { url, secret } = &due.what else {
            return ask().await.map(|_| ());
        };
        // Past its own end the site has forgotten it, or is gone too.
        let over = due.ends.is_some_and(|ends| ends <= now());
        let done = match url.is_empty() {
            true if over => Ok(()),
            // Whether it was made, and under which code, only asking tells.
            true => match ask().await {
                Ok((url, secret)) => withdraw(&due.site, &url, secret.as_deref()).await,
                Err(trouble) => Err(trouble),
            },
            false => withdraw(&due.site, url, secret.as_deref()).await,
        };
        if done.is_ok() || over {
            self.save(json!({"op":"invite.unlinked","row":due.row}))
                .await?;
        }
        done
    }

    /// Takes down the links that are over, and tells the site of those whose
    /// invite got a later end, wherever that was done. One that fails is left
    /// for longer each time and holds no other up. A link that can't be taken
    /// down is given up when it is past its own end, and at the latest when
    /// its invite is forgotten, 30 days after it was revoked (`invite::sweep`).
    /// Returns what newly went wrong.
    async fn tidy(&self) -> Result<Vec<String>, Refused> {
        let every = every();
        let (site, fingerprint) = (self.site().await?, self.fingerprint());
        let mut dues = self.dead().await?;
        if !site.is_empty() {
            dues.extend(self.behind(site, fingerprint).await?);
        }
        {
            let (mut waits, now) = (self.waits.lock().expect("waits"), Instant::now());
            waits.0.retain(|_, (_, until)| *until + TIDY_MAX > now);
            // Those that failed least go first, or one the site never
            // answers for would keep the rest waiting.
            dues.sort_by_cached_key(|due| waits.failures(&due.keys()[0]));
        }
        let mut new = Vec::new();
        for due in dues {
            let keys = due.keys();
            if (self.waits.lock().expect("waits")).waiting(&keys, Instant::now()) {
                continue;
            }
            if due.asks() && !self.may_ask() {
                continue;
            }
            let done = self.settle(&due).await;
            let mut waits = self.waits.lock().expect("waits");
            match done {
                Ok(()) => keys.iter().for_each(|key| {
                    waits.0.remove(key);
                }),
                Err(Trouble(reach, why)) => {
                    let now = Instant::now();
                    let first = waits.failed(&keys[0], every, now);
                    let first = match reach {
                        Reach::Link => first,
                        Reach::Method => waits.failed(&keys[1], every, now),
                        Reach::Site | Reach::Unsent => waits.failed(&keys[2], every, now),
                    };
                    if first {
                        new.push(why.text());
                    }
                }
            }
        }
        Ok(new)
    }

    /// Keeps the site in step for as long as the server runs. Asks nothing
    /// of it while no invite has a short link.
    pub async fn follow(&self) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(every()) => {}
                () = self.changed.notified() => {}
            }
            let new = self.tidy().await.unwrap_or_else(|why| vec![why.text()]);
            if let Some(why) = new.first() {
                let more = match new.len() - 1 {
                    0 => String::new(),
                    more => format!(" ({more} more like it)"),
                };
                log::warn(
                    "invites",
                    format!(
                        "Short invite links could not be brought up to date, trying again: {why}{more}"
                    ),
                );
            }
        }
    }
}

fn every() -> Duration {
    crate::sessions::sweep_every().min(TIDY)
}

/// The site as people know it.
fn name(site: &str) -> &str {
    site.split_once("://").map_or(site, |(_, host)| host)
}

/// One request to the site: its status and the JSON of its reply.
async fn send(site: &str, mut ask: Request<Full<Bytes>>) -> Result<(u16, Value), Trouble> {
    let sent = fetch::Sent::default();
    ask.extensions_mut().insert(sent.clone());
    let away = |why: String| {
        let why = format!("{} could not be reached: {why}", name(site));
        let reach = match sent.maybe() {
            true => Reach::Site,
            false => Reach::Unsent,
        };
        Trouble(reach, Refused::Unavailable(why))
    };
    let reply = tokio::time::timeout(TIMEOUT, fetch::exchange(ask, None, 16 * 1024))
        .await
        .map_err(|_| away("it did not answer.".into()))?
        .map_err(|problem| away(format!("{problem}.")))?;
    let body = serde_json::from_slice(reply.body()).unwrap_or(Value::Null);
    Ok((reply.status().as_u16(), body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// The status of an answer that never arrives.
    const LOST: u16 = 0;

    /// `Keeper::Test`: what the service does with a record from the panel.
    pub(super) fn keep(
        db: &Mutex<Connection>,
        refusals: &AtomicUsize,
        record: Value,
    ) -> Result<(), crate::transfer::Refusal> {
        let less = |left: usize| left.checked_sub(1);
        if (refusals.try_update(Ordering::SeqCst, Ordering::SeqCst, less)).is_ok() {
            return Err(("busy", "The server is busy. Try again.".into(), Map::new()));
        }
        let request = crate::admin::Request {
            actor: 0,
            actor_name: "panel".into(),
            panel: true,
            record,
            online: Vec::new(),
            device: String::new(),
            devices: Vec::new(),
            kicked: Vec::new(),
            storage: false,
            generations: Default::default(),
        };
        let mut db = db.lock().unwrap();
        let tx = db.transaction().unwrap();
        crate::admin::apply(&tx, &mut Default::default(), &request).unwrap();
        tx.commit().unwrap();
        Ok(())
    }

    type Asked = (String, String, String, Value);
    /// What the stand-in answers to a request (method, path, authorization, body).
    type Answer = Box<dyn Fn(&Asked) -> (u16, Value) + Send>;

    /// A stand-in for the website, and the short links of a server using it.
    struct Stand {
        links: Arc<ShortLinks>,
        db: Arc<Mutex<Connection>>,
        dir: PathBuf,
        origin: String,
        asked: Arc<Mutex<Vec<Asked>>>,
        answer: Arc<Mutex<Answer>>,
        /// How many saves still fail.
        refusals: Arc<AtomicUsize>,
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Stand {
        async fn new(refusals: usize) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
            let answer: Arc<Mutex<Answer>> = Arc::new(Mutex::new(Box::new(|_| (500, Value::Null))));
            let (seen, say) = (asked.clone(), answer.clone());
            tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let (seen, say) = (seen.clone(), say.clone());
                    let service =
                        hyper::service::service_fn(move |ask: Request<hyper::body::Incoming>| {
                            let (seen, say) = (seen.clone(), say.clone());
                            async move {
                                use http_body_util::BodyExt;
                                let auth = ask.headers().get("Authorization");
                                let auth =
                                    auth.map_or("", |auth| auth.to_str().unwrap()).to_owned();
                                let (method, path) =
                                    (ask.method().to_string(), ask.uri().path().to_owned());
                                let body = ask.into_body().collect().await.unwrap().to_bytes();
                                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                                let asked = (method, path, auth, body);
                                let (status, body) = say.lock().unwrap()(&asked);
                                seen.lock().unwrap().push(asked);
                                if status == LOST {
                                    return Err(std::io::Error::other("hung up"));
                                }
                                let mut reply =
                                    hyper::Response::new(Full::new(Bytes::from(body.to_string())));
                                *reply.status_mut() = status.try_into().unwrap();
                                Ok(reply)
                            }
                        });
                    tokio::spawn(
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service),
                    );
                }
            });
            let (dir, db) = crate::admin::tests::server();
            db.execute(
                "INSERT INTO settings (key,value) VALUES ('inviteSite',?1)
                ON CONFLICT (key) DO UPDATE SET value=excluded.value",
                [&origin],
            )
            .unwrap();
            let db = Arc::new(Mutex::new(db));
            let certificate = Certificate {
                cert: String::new(),
                key: String::new(),
                fingerprint: "AA:BB".into(),
                mode: "self-signed",
                expires_at: 0,
                problem: String::new(),
            };
            let refusals = Arc::new(AtomicUsize::new(refusals));
            let links = Arc::new(ShortLinks::kept_by(
                Keeper::Test(db.clone(), refusals.clone()),
                db.clone(),
                Arc::new(RwLock::new(certificate)),
            ));
            Self {
                links,
                db,
                dir,
                origin,
                asked,
                answer,
                refusals,
            }
        }

        fn answers(&self, answer: impl Fn(&Asked) -> (u16, Value) + Send + 'static) {
            *self.answer.lock().unwrap() = Box::new(answer);
        }

        /// Makes links at `origin`, each with the code of its token, as a site
        /// does that makes its own secrets and takes no notice of ours.
        fn works_at(&self, origin: &str) {
            let origin = origin.to_owned();
            self.answers(move |(method, _, _, body)| match method.as_str() {
                "POST" => {
                    let code = format!(
                        "code{}",
                        body["token"].as_str().unwrap().replace(['-', '_'], "")
                    );
                    let url = format!("{origin}/invite/{code}");
                    (
                        201,
                        json!({"success":true,"code":code,"url":url,"secret":"s1"}),
                    )
                }
                _ => (200, json!({"success":true,"deleted":true})),
            });
        }

        fn sql(&self, sql: &str) {
            self.db.lock().unwrap().execute_batch(sql).unwrap();
        }

        /// An invite, ending `ends` ms from now or never.
        fn invite(&self, token: &str, ends: Option<i64>) {
            self.db
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO invites (token,creator,created_at,expires_at) VALUES (?1,2,0,?2)",
                    params![token, ends.map(|ms| now() + ms)],
                )
                .unwrap();
        }

        fn rows(&self) -> i64 {
            let db = self.db.lock().unwrap();
            db.query_row("SELECT count(*) FROM invite_links", [], |r| r.get(0))
                .unwrap()
        }

        /// The link and secret kept for each address of an invite.
        fn kept(&self, token: &str) -> Vec<(String, Option<String>)> {
            let db = self.db.lock().unwrap();
            db.prepare("SELECT url,secret FROM invite_links WHERE token=?1 ORDER BY rowid")
                .unwrap()
                .query_map([token], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }

        /// The method and path of each request since this was last asked.
        fn seen(&self) -> Vec<String> {
            let asked = std::mem::take(&mut *self.asked.lock().unwrap());
            asked
                .into_iter()
                .map(|(method, path, auth, body)| {
                    let token = body["token"].as_str().unwrap_or("").to_owned();
                    format!(
                        "{method} {}{auth}{token}",
                        path.trim_start_matches("/api/voice/invites")
                    )
                })
                .collect()
        }
    }

    #[tokio::test]
    async fn a_link_that_cannot_be_handed_out_is_taken_down() {
        let site = Stand::new(0).await;
        site.invite("tokena", None);
        site.works_at("https://voice.invid.au");
        let here = name(&site.origin).to_owned();
        let moved = format!(
            "{here} makes its links at https://voice.invid.au. Enter that as the website for short links under Settings."
        );
        let refused = site.links.make("tokena", "den.example").await;
        assert_eq!(refused, Err(Refused::Unavailable(moved)));
        let gone = ["POST tokena", "DELETE /codetokenaBearer s1"];
        assert_eq!(site.seen(), gone);
        assert_eq!(site.rows(), 0);
        // Without a code in the reply, its address has it.
        for (url, why) in [
            (
                json!("https://voice.invid.au/invite/codetokena"),
                "makes its links at https://voice.invid.au. Enter that as the website for short links under Settings.",
            ),
            (
                json!(format!("{}/x/codetokena", site.origin)),
                "answered with something that is not one of its invite links.",
            ),
        ] {
            site.answers(move |_| (201, json!({"url":url,"secret":"s1"})));
            let refused = site.links.make("tokena", "den.example").await;
            assert_eq!(refused, Err(Refused::Unavailable(format!("{here} {why}"))));
            assert_eq!(site.seen(), gone);
        }
        // Taking it down is tried once more.
        site.answers(|_| (503, json!({"code":"codetokena","secret":"s1"})));
        assert!(site.links.make("tokena", "den.example").await.is_err());
        assert_eq!(site.seen(), [gone[0], gone[1], gone[1]]);
    }

    #[tokio::test]
    async fn a_new_link_is_saved_or_taken_down() {
        const WHY: &str = "The server could not save the short link, so it is not used. Try again.";
        // Saving fails twice and then works.
        let site = Stand::new(2).await;
        site.invite("tokena", None);
        site.works_at(&site.origin);
        let url = format!("{}/invite/codetokena", site.origin);
        let made = site.links.make("tokena", "den.example").await;
        assert_eq!(made, Ok(url.clone()));
        assert_eq!(site.seen(), ["POST tokena"]);
        // The secret is the one this site made.
        assert_eq!(site.kept("tokena"), [(url, Some("s1".into()))]);
        // It never works: the site is not asked.
        let site = Stand::new(usize::MAX).await;
        site.invite("tokena", None);
        site.works_at(&site.origin);
        let refused = site.links.make("tokena", "den.example").await;
        assert_eq!(refused, Err(Refused::Unavailable(WHY.into())));
        assert_eq!((site.seen(), site.rows()), (vec![], 0));
        // It stops working while the site makes the link.
        let (refusals, code) = (
            site.refusals.clone(),
            format!("{}/invite/abcd", site.origin),
        );
        refusals.store(0, Ordering::SeqCst);
        site.answers(move |(method, ..)| {
            if method == "POST" {
                refusals.store(usize::MAX, Ordering::SeqCst);
            }
            (201, json!({"url":code,"secret":"s1"}))
        });
        let refused = site.links.make("tokena", "den.example").await;
        assert_eq!(refused, Err(Refused::Unavailable(WHY.into())));
        assert_eq!(site.seen(), ["POST tokena", "DELETE /abcdBearer s1"]);
    }

    #[tokio::test]
    async fn a_link_is_kept_though_whoever_asked_hung_up() {
        let site = Stand::new(1).await;
        site.invite("tokena", None);
        site.works_at(&site.origin);
        let asking = site.links.make("tokena", "den.example");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), asking)
                .await
                .is_err()
        );
        for _ in 0..100 {
            if site.kept("tokena").iter().any(|(url, _)| !url.is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            (site.seen(), site.rows()),
            (vec!["POST tokena".to_owned()], 1)
        );
    }

    #[tokio::test]
    async fn a_site_is_tried_before_it_is_saved() {
        let site = Stand::new(0).await;
        let (origin, here) = (site.origin.clone(), name(&site.origin).to_owned());
        // The one in use, none, and no origin at all are not asked.
        for given in [origin.as_str(), "", "http://voice.invid.au"] {
            assert_eq!(site.links.check(given).await, Ok(()));
        }
        assert_eq!(site.seen(), [""; 0]);
        site.sql("UPDATE settings SET value='' WHERE key='inviteSite'");
        site.works_at(&origin);
        assert_eq!(site.links.check(&format!("{origin}/")).await, Ok(()));
        let asked = site.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2);
        assert_eq!(
            (asked[0].0.as_str(), &asked[0].3["address"]),
            ("POST", &json!("check.invalid:9987"))
        );
        assert_eq!(
            (asked[1].0.as_str(), asked[1].2.as_str()),
            ("DELETE", "Bearer s1")
        );
        assert_eq!(site.rows(), 0);
        site.works_at("https://voice.invid.au");
        assert_eq!(
            site.links.check(&origin).await,
            Err(Refused::Invalid(format!(
                "{here} makes its links at https://voice.invid.au. Enter that as the website for short links under Settings."
            )))
        );
        site.answers(|_| (404, Value::Null));
        assert_eq!(
            site.links.check(&origin).await,
            Err(Refused::Invalid(format!(
                "{here} does not make short invite links (HTTP 404)."
            )))
        );
        // One that can't say now is taken.
        for status in [429, 503] {
            site.answers(move |_| (status, Value::Null));
            assert_eq!(site.links.check(&origin).await, Ok(()));
        }
        assert_eq!(site.links.check("http://127.0.0.1:1").await, Ok(()));
    }

    const MINUTE: i64 = 60_000;
    const DAY: i64 = 24 * 60 * MINUTE;

    impl Stand {
        /// Keeps a link of an invite, asked for `ago` ms ago, that the site
        /// has until `ends` ms from now.
        fn link(&self, token: &str, site: &str, ends: Option<i64>, ago: i64) {
            self.db.lock().unwrap().execute(
                "INSERT INTO invite_links (token,site,address,fingerprint,url,secret,ends,asked_at)
                VALUES (?1,?2,'den.example:9987','aabb',?2||'/invite/code'||?1,'s1',?3,?4)",
                params![token, site, ends.map(|ms| now() + ms), now() - ago],
            ).unwrap();
        }

        fn revoke(&self, token: &str) {
            self.sql(&format!(
                "UPDATE invites SET revoked_at={} WHERE token='{token}'",
                now()
            ));
        }

        async fn tidied(&self) -> (Vec<String>, usize) {
            let new = self.links.tidy().await.unwrap();
            (self.seen(), new.len())
        }

        /// Ends every wait, as time would.
        fn waited(&self) {
            for (_, until) in self.links.waits.lock().unwrap().0.values_mut() {
                *until = Instant::now();
            }
        }
    }

    fn dropped(token: &str) -> String {
        format!("DELETE /code{token}Bearer s1")
    }

    #[tokio::test]
    async fn a_stuck_link_holds_no_other_up() {
        let site = Stand::new(0).await;
        for token in ["stuckdrop", "drop"] {
            site.invite(token, None);
            site.link(token, &site.origin, None, 0);
            site.revoke(token);
        }
        for token in ["stuckask", "ask"] {
            site.invite(token, None);
            site.link(token, &site.origin, Some(MINUTE), 0);
        }
        let origin = site.origin.clone();
        site.answers(move |(method, path, _, body)| {
            let token = body["token"].as_str().unwrap_or("");
            match path.contains("stuck") || token.contains("stuck") {
                true => (503, Value::Null),
                false if method == "POST" => {
                    (200, json!({"url":format!("{origin}/invite/code{token}")}))
                }
                false => (200, Value::Null),
            }
        });
        let (mut seen, new) = site.tidied().await;
        seen.sort();
        assert_eq!(
            seen,
            [
                dropped("drop"),
                dropped("stuckdrop"),
                "POST ask".into(),
                "POST stuckask".into()
            ]
        );
        assert_eq!((new, site.rows()), (2, 3));
        // What failed is left alone for a while, longer each time.
        assert_eq!(site.tidied().await, (vec![], 0));
        site.waited();
        assert_eq!(
            site.tidied().await,
            (vec![dropped("stuckdrop"), "POST stuckask".into()], 0)
        );
        let mut waits = Waits::default();
        let start = Instant::now();
        let mut wait = || {
            waits.failed("x", TIDY, start);
            (waits.0["x"].1 - start).as_secs()
        };
        assert_eq!(
            [(); 8].map(|()| wait()),
            [60, 120, 240, 480, 960, 1920, 3600, 3600]
        );
    }

    #[tokio::test]
    async fn a_site_that_is_away_is_not_asked_for_each_link() {
        let (site, away) = (Stand::new(0).await, "http://127.0.0.1:1");
        site.works_at(&site.origin);
        for (token, at) in [("a", away), ("b", away), ("here", site.origin.as_str())] {
            site.invite(token, None);
            site.link(token, at, None, 0);
            site.revoke(token);
        }
        assert_eq!(site.tidied().await, (vec![dropped("here")], 1));
        // Each gets its turn, so one the site never answers for is not in the way.
        site.waited();
        assert_eq!(site.tidied().await, (vec![], 0));
        let failures = |key: &str| site.links.waits.lock().unwrap().failures(key);
        assert_eq!(
            [failures("link 1"), failures("link 2"), failures(away)],
            [1, 1, 2]
        );
        // Given up once past its own end; the other when its invite is forgotten.
        site.sql("UPDATE invite_links SET ends=1 WHERE token='a'");
        for _ in 0..2 {
            site.waited();
            site.tidied().await;
        }
        assert_eq!(site.rows(), 1);
        site.sql("UPDATE invites SET revoked_at=1");
        crate::admin::tests::ask(
            &mut site.db.lock().unwrap(),
            &mut Default::default(),
            1,
            json!({"op":"sweep"}),
        )
        .unwrap();
        assert_eq!(site.rows(), 0);
    }

    #[tokio::test]
    async fn too_many_requests_stops_only_that_kind() {
        let site = Stand::new(0).await;
        for token in ["a", "b", "c"] {
            site.invite(token, None);
            site.link(token, &site.origin, Some(MINUTE), 0);
        }
        site.revoke("a");
        site.revoke("b");
        site.answers(|(method, ..)| (if method == "DELETE" { 429 } else { 500 }, Value::Null));
        assert_eq!(
            site.tidied().await,
            (vec![dropped("a"), "POST c".into()], 2)
        );
    }

    #[tokio::test]
    async fn the_site_is_told_of_a_later_end_and_not_too_often() {
        let site = Stand::new(0).await;
        let origin = site.origin.clone();
        site.answers(move |(_, _, _, body)| {
            let token = body["token"].as_str().unwrap_or("");
            (200, json!({"url":format!("{origin}/invite/code{token}")}))
        });
        for (token, ends, known, ago) in [
            ("earlier", Some(60 * MINUTE), Some(DAY), 2 * DAY),
            ("endless", Some(60 * MINUTE), None, 2 * DAY),
            ("justasked", Some(DAY), Some(60 * MINUTE), 10 * MINUTE),
            ("later", Some(DAY), Some(60 * MINUTE), 61 * MINUTE),
            ("near", Some(60 * MINUTE), Some(29 * MINUTE), MINUTE),
            ("forgotten", None, None, 31 * DAY),
            // Ended before its link: only a day later is that taken down.
            ("over", Some(-MINUTE), Some(DAY), 0),
            ("longover", Some(-25 * 60 * MINUTE), Some(DAY), 0),
            (
                "longgone",
                Some(-25 * 60 * MINUTE),
                Some(-25 * 60 * MINUTE),
                0,
            ),
        ] {
            site.invite(token, ends);
            site.link(token, &site.origin, known, ago);
        }
        let asked = ["POST near", "POST later", "POST forgotten"].map(String::from);
        let mut all = vec![dropped("longover")];
        all.extend(asked);
        assert_eq!(site.tidied().await, (all, 0));
        assert_eq!(site.tidied().await, (vec![], 0));
        // One the site has for longer is handed out as it is.
        for token in ["earlier", "endless", "later"] {
            assert!(site.links.make(token, "den.example").await.is_ok());
        }
        assert_eq!(site.seen(), [""; 0]);
        // Asked for again after 30 days, it keeps the later end it has there.
        let ends = |token: &str| -> Option<i64> {
            let sql = "SELECT ends FROM invite_links WHERE token=?1";
            let db = site.db.lock().unwrap();
            db.query_row(sql, [token], |r| r.get(0)).unwrap()
        };
        let before = ends("earlier");
        site.sql(&format!(
            "UPDATE invite_links SET asked_at={} WHERE token IN ('earlier','endless')",
            now() - 31 * DAY
        ));
        assert_eq!(site.links.tidy().await.unwrap(), [""; 0]);
        let asked = std::mem::take(&mut *site.asked.lock().unwrap());
        let sent = |token: &str| {
            let (.., body) = asked
                .iter()
                .find(|(.., body)| body["token"] == token)
                .unwrap();
            body["expiresAt"].as_i64()
        };
        assert_eq!(
            (asked.len(), sent("earlier"), sent("endless")),
            (2, before, None)
        );
        assert_eq!((ends("earlier"), ends("endless")), (before, None));
    }

    /// Invid's website, as far as short links go: who may delete one is
    /// settled by the secret it was made with.
    #[derive(Clone, Default)]
    struct Website {
        /// Address and token, code, and secret of each link.
        links: Arc<Mutex<Vec<(String, String, String)>>>,
        /// How many links it made.
        made: Arc<AtomicUsize>,
        /// Whether its answers to POST get lost.
        lost: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Website {
        fn at(site: &Stand) -> Self {
            let (web, origin) = (Self::default(), site.origin.clone());
            let here = web.clone();
            site.answers(move |(method, path, auth, body)| {
                let mut links = here.links.lock().unwrap();
                if method == "DELETE" {
                    let before = links.len();
                    links.retain(|(_, code, secret)| {
                        !(path.ends_with(code.as_str()) && *auth == format!("Bearer {secret}"))
                    });
                    let gone = if links.len() < before { 200 } else { 404 };
                    return (gone, Value::Null);
                }
                let key = format!("{} {}", body["address"], body["token"]);
                let sent = body["secret"].as_str().expect("a secret").to_owned();
                assert_eq!(sent.len(), 43);
                if !links.iter().any(|(at, ..)| *at == key) {
                    let code = format!("code{}", here.made.fetch_add(1, Ordering::SeqCst));
                    links.push((key.clone(), code, sent.clone()));
                }
                let (_, code, secret) = links.iter().find(|(at, ..)| *at == key).unwrap();
                let url = format!("{origin}/invite/{code}");
                match (here.lost.load(Ordering::SeqCst), *secret == sent) {
                    (true, _) => (LOST, Value::Null),
                    (_, true) => (201, json!({"url":url,"secret":secret})),
                    (_, false) => (200, json!({"url":url})),
                }
            });
            web
        }

        fn lose(&self, lost: bool) {
            self.lost.store(lost, Ordering::SeqCst);
        }

        fn secrets(&self) -> Vec<String> {
            let links = self.links.lock().unwrap();
            links.iter().map(|(.., secret)| secret.clone()).collect()
        }
    }

    #[tokio::test]
    async fn a_link_whose_answer_was_lost_is_still_this_servers() {
        let site = Stand::new(0).await;
        let web = Website::at(&site);
        for token in ["again", "tidied", "revoked"] {
            site.invite(token, None);
            web.lose(true);
            assert!(site.links.make(token, "den.example").await.is_err());
            let secret = web.secrets().pop().unwrap();
            // Kept before the answer, and not shown as a link.
            assert_eq!(site.kept(token), [(String::new(), Some(secret.clone()))]);
            let mut shown = json!([{"token":token}]);
            assert!(site.links.show(&mut shown).await.unwrap());
            assert_eq!(shown, json!([{"token":token}]));
            web.lose(false);
            let kept = match token {
                // Get link once more: the same link and secret as the first time.
                "again" => {
                    let url = site.links.make(token, "den.example").await.unwrap();
                    vec![(url, Some(secret))]
                }
                // Nobody asks: the server does.
                "tidied" => {
                    assert_eq!(site.links.tidy().await.unwrap(), [""; 0]);
                    vec![(format!("{}/invite/code1", site.origin), Some(secret))]
                }
                _ => {
                    site.revoke(token);
                    assert_eq!(site.links.tidy().await.unwrap(), [""; 0]);
                    vec![]
                }
            };
            assert_eq!(site.kept(token), kept);
        }
        assert_eq!(
            (web.secrets().len(), web.made.load(Ordering::SeqCst)),
            (2, 3)
        );
        for token in ["again", "tidied"] {
            site.revoke(token);
        }
        assert_eq!(site.links.tidy().await.unwrap(), [""; 0]);
        assert_eq!((web.secrets().len(), site.rows()), (0, 0));
    }

    #[tokio::test]
    async fn a_stop_between_keeping_the_secret_and_asking_leaves_no_link_behind() {
        let site = Stand::new(0).await;
        let web = Website::at(&site);
        let secret = "s".repeat(43);
        for (token, ends) in [("live", None), ("revoked", None), ("ended", Some(-MINUTE))] {
            site.invite(token, None);
            site.link(token, &site.origin, ends, 0);
        }
        site.sql(&format!("UPDATE invite_links SET url='',secret='{secret}'"));
        site.revoke("revoked");
        site.revoke("ended");
        let url = site.links.make("live", "den.example").await.unwrap();
        assert_eq!(site.kept("live"), [(url, Some(secret.clone()))]);
        site.seen();
        // Only asking tells whether it was made. One past its end is not asked for.
        let bearer = format!("Bearer {secret}");
        assert_eq!(
            site.tidied().await,
            (
                vec!["POST revoked".into(), format!("DELETE /code1{bearer}")],
                0
            )
        );
        assert_eq!((web.secrets(), site.rows()), (vec![secret], 1));
    }

    #[tokio::test]
    async fn a_link_someone_else_made_is_left_to_them() {
        let site = Stand::new(0).await;
        let web = Website::at(&site);
        site.invite("theirs", None);
        let theirs = (
            "\"den.example:9987\" \"theirs\"".into(),
            "code9".into(),
            "x".into(),
        );
        web.links.lock().unwrap().push(theirs);
        let url = site.links.make("theirs", "den.example").await.unwrap();
        assert_eq!(site.kept("theirs"), [(url, None)]);
        site.revoke("theirs");
        site.seen();
        assert_eq!(site.tidied().await, (vec![], 0));
        assert_eq!((web.secrets(), site.rows()), (vec!["x".into()], 0));
    }

    #[tokio::test]
    async fn a_link_the_site_makes_anew_is_this_servers_too() {
        let site = Stand::new(0).await;
        let web = Website::at(&site);
        site.invite("tokena", None);
        // Its link ended and the site forgot it; the invite then got a later end.
        site.link("tokena", &site.origin, Some(-MINUTE), 61 * MINUTE);
        site.sql(&format!(
            "UPDATE invite_links SET secret='{}'",
            "s".repeat(43)
        ));
        web.lose(true);
        assert_eq!(site.links.tidy().await.unwrap().len(), 1);
        assert_eq!(web.secrets().len(), 1);
        web.lose(false);
        site.revoke("tokena");
        site.waited();
        assert_eq!(site.links.tidy().await.unwrap(), [""; 0]);
        assert_eq!((web.secrets().len(), site.rows()), (0, 0));
    }

    #[tokio::test]
    async fn nothing_is_kept_of_a_link_that_was_certainly_not_made() {
        let site = Stand::new(0).await;
        site.invite("tokena", None);
        for (status, rows) in [(400, 0), (404, 0), (429, 0), (502, 1)] {
            site.answers(move |_| (status, Value::Null));
            assert!(site.links.make("tokena", "den.example").await.is_err());
            assert_eq!(site.rows(), rows, "{status}");
        }
        // After an answer that says nothing, a refusal doesn't settle it.
        site.answers(|_| (429, Value::Null));
        assert!(site.links.make("tokena", "den.example").await.is_err());
        assert_eq!(site.rows(), 1);
        site.sql("DELETE FROM invite_links; UPDATE settings SET value='http://127.0.0.1:1' WHERE key='inviteSite'");
        assert!(site.links.make("tokena", "den.example").await.is_err());
        assert_eq!(site.rows(), 0);
    }

    #[tokio::test]
    async fn a_link_in_use_outlives_trouble_with_asking_again() {
        let site = Stand::new(0).await;
        site.invite("tokena", None);
        site.link("tokena", &site.origin, None, 31 * DAY);
        let kept = site.kept("tokena");
        // The site answers as to its maker, but under another name.
        let url = "https://voice.invid.au/invite/codetokena";
        site.answers(move |_| (201, json!({"url":url,"secret":"s1"})));
        assert_eq!(site.tidied().await, (vec!["POST tokena".into()], 1));
        assert_eq!(site.kept("tokena"), kept);
    }

    #[tokio::test]
    async fn upkeep_leaves_the_panel_some_of_the_sites_allowance() {
        let site = Stand::new(0).await;
        site.works_at(&site.origin);
        for n in 0..UPKEEP + 5 {
            let token = format!("many{n}");
            site.invite(&token, None);
            site.link(&token, &site.origin, Some(MINUTE), 0);
        }
        assert_eq!(site.tidied().await.0.len(), UPKEEP);
        assert_eq!(site.tidied().await, (vec![], 0));
        site.invite("panel", None);
        assert!(site.links.make("panel", "den.example").await.is_ok());
        assert_eq!(site.seen(), ["POST panel"]);
        site.links.upkeep.lock().unwrap().clear();
        assert_eq!(site.tidied().await.0.len(), 5);
    }

    #[test]
    fn the_site_is_an_https_origin_or_nothing() {
        for (given, kept) in [
            (" https://Voice.Invid.au/ ", "https://voice.invid.au"),
            ("https://voice.invid.au:443", "https://voice.invid.au"),
            ("https://dev.invid.au:8443", "https://dev.invid.au:8443"),
            ("http://127.0.0.1:80/", "http://127.0.0.1"),
            ("http://127.0.0.1:443", "http://127.0.0.1:443"),
            ("https://[2001:DB8:0::7]:443", "https://[2001:db8::7]"),
            ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
            ("http://[::1]:3000", "http://[::1]:3000"),
            ("http://localhost:3000", "http://localhost:3000"),
            ("", ""),
        ] {
            assert_eq!(site(given).as_deref(), Some(kept));
        }
        for bad in [
            "voice.invid.au",
            "http://voice.invid.au",
            "http://127.0.0.1.nip.io",
            "http://127.example.org:3000",
            "http://localhost.example.org",
            "http://[2001:db8::1]:3000",
            "https://voice.invid.au/x",
            "https://voice.invid.au?x",
            "https://me@voice.invid.au",
            "ftp://voice.invid.au",
            "https://",
            "https://voice.invid.au:",
            "https://voice.invid.au:0",
            "https://voice.invid.au:65536",
        ] {
            assert_eq!(site(bad), None, "{bad}");
        }
    }

    #[test]
    fn addresses_are_kept_one_way() {
        for (given, kept) in [
            ("Voice.Example.org ", "voice.example.org:9987"),
            ("203.0.113.7:9000", "203.0.113.7:9000"),
            ("[2001:DB8::7]", "[2001:db8::7]:9987"),
        ] {
            assert_eq!(address(given).as_deref(), Some(kept));
        }
        for bad in [
            "",
            ":9000",
            "a b",
            "a_b",
            "home:0",
            "home:65536",
            "home:+80",
            "home:",
            "a:1:2",
            "::1",
            "[::1",
            "[home]",
            "[::1]x",
            "https://home",
            "home/x",
        ] {
            assert_eq!(address(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_the_sites_own_invite_page_is_handed_out() {
        let code = |url| code("https://voice.invid.au", url);
        assert_eq!(
            code("https://voice.invid.au/invite/abcdEFGH"),
            Some("abcdEFGH")
        );
        for bad in [
            "http://voice.invid.au/invite/abcdEFGH",
            "https://invid.au/invite/abcdEFGH",
            "https://voice.invid.au.example/invite/abcdEFGH",
            "https://voice.invid.au/abcdEFGH",
            "https://voice.invid.au/invite/a?b=c",
            "https://voice.invid.au/invite/",
        ] {
            assert_eq!(code(bad), None, "{bad}");
        }
    }
}
