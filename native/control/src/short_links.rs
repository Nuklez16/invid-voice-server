//! Short web links for invites (docs/operating.md, Invites). The website
//! named by the setting `inviteSite` keeps an invite's address, certificate
//! and token under a code, and gives them back to whoever opens
//! `<site>/invite/<code>`. Links are made here and not by the panel's page:
//! that page may be plain HTTP on a private network and its content policy
//! lets it talk to this server only, and here the secret that deletes a link
//! again is kept, so revoking an invite takes its link down whoever revokes it.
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
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

/// A link is asked for again after this long, or the site would forget one
/// nobody opened (it does after 90 days).
const REFRESH_MS: i64 = 30 * 24 * 3_600_000;
const TIMEOUT: Duration = Duration::from_secs(10);
/// How often revoked and changed invites are looked for, and the longest
/// wait after the site could not be reached.
const TIDY: Duration = Duration::from_secs(60);
const TIDY_MAX: Duration = Duration::from_secs(3600);

/// Why there is no link: what to tell the operator.
#[derive(Debug, PartialEq)]
pub(crate) enum Refused {
    /// The address or the invite can't have one.
    Invalid(&'static str),
    /// The site can't be used now, or at all.
    Unavailable(String),
    Broken(String),
}

fn broken(problem: impl std::fmt::Display) -> Refused {
    Refused::Broken(problem.to_string())
}

/// `inviteSite` as it is kept: an https origin, or "" to make no short
/// links. Plain http is taken only for this computer, for development.
pub(crate) fn site(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('/').to_ascii_lowercase();
    if text.is_empty() {
        return Some(text);
    }
    let uri: hyper::Uri = text.parse().ok()?;
    let host = uri.host()?;
    let known = match uri.scheme_str()? {
        "https" => true,
        "http" => crate::panel::is_loopback(host),
        _ => false,
    };
    let origin = format!("{}://{}", uri.scheme_str()?, uri.authority()?);
    (known && origin == text && !text.contains('@') && text.len() <= 200).then_some(text)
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
    let word = (4..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric());
    word.then_some(code)
}

pub(crate) struct ShortLinks {
    /// Only read here. What it writes goes through the service, which takes
    /// anyone else's write for another program's.
    db: Arc<Mutex<Connection>>,
    sessions: Arc<Sessions>,
    certificate: Arc<RwLock<Certificate>>,
    /// One request to the site at a time.
    one: tokio::sync::Mutex<()>,
    /// Told when an invite was changed or revoked in the panel.
    pub changed: tokio::sync::Notify,
}

impl ShortLinks {
    pub fn new(
        db: Arc<Mutex<Connection>>,
        sessions: Arc<Sessions>,
        certificate: Arc<RwLock<Certificate>>,
    ) -> Self {
        Self {
            db,
            sessions,
            certificate,
            one: tokio::sync::Mutex::new(()),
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
        let done = self.sessions.panel(record).await;
        done.map(|_| ()).map_err(|(_, why, _)| Refused::Broken(why))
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
                    "SELECT token,address,url FROM invite_links WHERE site=?1 AND fingerprint=?2",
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
    pub async fn make(&self, token: &str, typed: &str) -> Result<String, Refused> {
        let address = address(typed).ok_or(Refused::Invalid(
            "That address can't go in a link. Enter a name or IP address, with a port if it isn't 9987.",
        ))?;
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
                        AND l.site=?2 AND l.address=?3 AND l.fingerprint=?4 AND l.ends IS i.expires_at)
                    FROM invites i WHERE i.token=?1 AND i.revoked_at IS NULL
                    AND (i.expires_at IS NULL OR i.expires_at>?5)",
                    params![key.0, key.1, key.2, key.3, now()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            })
            .await?;
        match found {
            None => Err(Refused::Invalid("That invite no longer works.")),
            Some((_, Some(url))) => Ok(url),
            Some((ends, None)) => self.ask(token, &site, &address, &fingerprint, ends).await,
        }
    }

    /// Asks the site for the link and keeps what it gives. Asking for one it
    /// has gives the same one, made to last as long as the invite does now.
    async fn ask(
        &self,
        token: &str,
        site: &str,
        address: &str,
        fingerprint: &str,
        ends: Option<i64>,
    ) -> Result<String, Refused> {
        let mut body = json!({"address":address,"fingerprint":fingerprint,"token":token});
        if let Some(ends) = ends {
            body["expiresAt"] = ends.into();
        }
        let ask = Request::post(format!("{site}/api/voice/invites"))
            .header("Content-Type", "application/json")
            .body(Full::from(body.to_string()))
            .map_err(broken)?;
        let (status, reply) = send(site, ask).await?;
        let url = reply["url"]
            .as_str()
            .filter(|url| code(site, url).is_some());
        let url = match (status, url) {
            (200 | 201, Some(url)) => url.to_owned(),
            (429, _) => {
                return Err(Refused::Unavailable(format!(
                    "{} takes no more links from this server for now. Try again in an hour.",
                    name(site)
                )));
            }
            _ => {
                return Err(Refused::Unavailable(format!(
                    "{} did not make a link (HTTP {status}).",
                    name(site)
                )));
            }
        };
        // The secret comes only with a new link. An invite forgotten
        // meanwhile takes no row, and its link ends by itself.
        self.save(
            json!({"op":"invite.linked","token":token,"site":site,"address":address,
            "fingerprint":fingerprint,"url":url,"secret":reply["secret"].as_str(),"ends":ends}),
        )
        .await?;
        Ok(url)
    }

    /// Takes down the links of revoked invites, and tells the site of those
    /// whose invite got another end, wherever that was done.
    async fn tidy(&self) -> Result<(), Refused> {
        let _one = self.one.lock().await;
        type Dead = (i64, String, String, Option<String>);
        let dead: Vec<Dead> = self
            .with(|db| {
                db.prepare(
                    "SELECT l.rowid,l.site,l.url,l.secret FROM invite_links l
                    JOIN invites i USING (token) WHERE i.revoked_at IS NOT NULL",
                )?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect()
            })
            .await?;
        for (row, site, url, secret) in dead {
            // Without the secret someone else made the link first, usually
            // the desktop app, which deletes it itself.
            if let (Some(secret), Some(code)) = (secret, code(&site, &url)) {
                let ask = Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("{site}/api/voice/invites/{code}"))
                    .header("Authorization", format!("Bearer {secret}"))
                    .body(Full::default())
                    .map_err(broken)?;
                let (status, _) = send(&site, ask).await?;
                // Any other refusal (404: it is gone already) would not change by asking again.
                if status == 429 || status >= 500 {
                    return Err(Refused::Unavailable(format!("HTTP {status}")));
                }
            }
            self.save(json!({"op":"invite.unlinked","row":row})).await?;
        }
        let (site, fingerprint) = (self.site().await?, self.fingerprint());
        let (from, pinned) = (site.clone(), fingerprint.clone());
        let changed: Vec<(String, String, Option<i64>)> = self
            .with(move |db| {
                db.prepare(
                    "SELECT l.token,l.address,i.expires_at FROM invite_links l
                    JOIN invites i USING (token) WHERE l.site=?1 AND l.fingerprint=?2
                    AND i.revoked_at IS NULL AND (i.expires_at IS NULL OR i.expires_at>?3)
                    AND (l.ends IS NOT i.expires_at OR l.asked_at<?3-?4)",
                )?
                .query_map(params![from, pinned, now(), REFRESH_MS], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect()
            })
            .await?;
        if !site.is_empty() {
            for (token, address, ends) in changed {
                self.ask(&token, &site, &address, &fingerprint, ends)
                    .await?;
            }
        }
        Ok(())
    }

    /// Keeps the site in step for as long as the server runs. Asks nothing
    /// of it while no invite has a short link.
    pub async fn follow(&self) {
        let every = crate::sessions::sweep_every().min(TIDY);
        let mut wait = every;
        loop {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.changed.notified() => {}
            }
            wait = match self.tidy().await {
                Ok(()) => every,
                Err(problem) => {
                    if wait == every {
                        let why = match problem {
                            Refused::Invalid(why) => why.to_owned(),
                            Refused::Unavailable(why) | Refused::Broken(why) => why,
                        };
                        log::warn(
                            "invites",
                            format!(
                                "Short invite links could not be brought up to date, trying again: {why}"
                            ),
                        );
                    }
                    (wait * 2).min(TIDY_MAX)
                }
            };
        }
    }
}

/// The site as people know it.
fn name(site: &str) -> &str {
    site.split_once("://").map_or(site, |(_, host)| host)
}

/// One request to the site: its status and the JSON of its reply.
async fn send(site: &str, ask: Request<Full<Bytes>>) -> Result<(u16, Value), Refused> {
    let away =
        |why: String| Refused::Unavailable(format!("{} could not be reached: {why}", name(site)));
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

    #[test]
    fn the_site_is_an_https_origin_or_nothing() {
        for (given, kept) in [
            (" https://Voice.Invid.au/ ", "https://voice.invid.au"),
            ("https://dev.invid.au:8443", "https://dev.invid.au:8443"),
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
