//! The server's database as the service opens it: made on first start,
//! brought to the current schema, and read and written for settings, secrets
//! and privilege keys. The schema steps are the 1.0.0 server's own, so a
//! database either of them made is the same database.
use crate::structure::random_id;
use aws_lc_rs::digest::{SHA256, digest};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Map, Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};

type Failure = Box<dyn std::error::Error>;

/// Every setting, with its default. Stored as text.
pub const DEFAULTS: &[(&str, &str)] = &[
    ("serverName", "Invid Voice Server"),
    ("nameColour", ""),
    ("serverPassword", ""),
    ("maxUsers", "64"),
    ("panelPassword", ""),
    ("clientPort", "9987"),
    ("panelPort", "9988"),
    // Where programs outside post to webhooks; 0 is off.
    ("integrationsPort", "0"),
    // Whether the pictures webhook posts name are fetched.
    ("webhookPictures", "1"),
    ("panelHost", "127.0.0.1"),
    ("tlsMode", "self-signed"),
    ("domain", ""),
    ("acmeEmail", ""),
    ("certFile", ""),
    ("keyFile", ""),
    // An IP address or host name, with a port when it isn't the app's own.
    // Up to 1.8.0 it could only be an IP address, hence the name.
    ("publicIp", ""),
    ("voiceEnabled", "1"),
    ("voiceFrameMs", "10"),
    ("maxFileMb", "100"),
    ("filesQuotaMb", "2048"),
    ("maxImageMb", "10"),
    ("maxVideoMb", "50"),
    ("maxAudioMb", "20"),
    ("historyEscrow", "0"),
    ("autoUpdate", "1"),
    ("spamMessages", "8"),
    ("spamMentions", "10"),
    ("spamAttachments", "10"),
    ("spamNewMemberMinutes", "0"),
    ("afkChannel", ""),
    ("afkMinutes", "15"),
    ("inviteSite", "https://voice.invid.au"),
];

/// Settings that take effect without a restart.
const LIVE: &[&str] = &[
    "serverName",
    "nameColour",
    "maxUsers",
    "serverPassword",
    "panelPassword",
    "maxFileMb",
    "filesQuotaMb",
    "maxImageMb",
    "maxVideoMb",
    "maxAudioMb",
    "historyEscrow",
    "autoUpdate",
    "spamMessages",
    "spamMentions",
    "spamAttachments",
    "spamNewMemberMinutes",
    "afkChannel",
    "afkMinutes",
    "inviteSite",
    "publicIp",
    "integrationsPort",
    "webhookPictures",
];

pub const FIRST_KEY_LABEL: &str = "First start";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The schema this server reads and writes.
pub(crate) const SCHEMA_VERSION: i64 = 19;

fn steps() -> Vec<String> {
    serde_json::from_str(include_str!("schema-steps.json")).expect("schema steps")
}

/// Opens the database at `path`, making it or bringing it to the current
/// schema first. A database from a newer server is refused untouched.
pub fn open(path: &Path) -> Result<Connection, Failure> {
    let mut db = Connection::open(path)?;
    db.busy_timeout(Duration::from_millis(5000))?;
    // secure_delete overwrites deleted rows (messages, keys, secrets) with
    // zeros instead of leaving them in free pages of the file.
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF;",
    )?;
    let steps = steps();
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version < 0 || version as usize > steps.len() {
        return Err("This database was made by a newer Invid Voice Server.".into());
    }
    for (step, sql) in steps.iter().enumerate().skip(version as usize) {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.execute_batch(&format!("PRAGMA user_version={}", step + 1))?;
        tx.commit()?;
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let seeded = tx
        .prepare("SELECT 1 FROM settings WHERE key='serverId'")?
        .exists([])?;
    if !seeded {
        // What Invid.au addresses a voice pass to. Never changes.
        let id = random_id("srv_", 24).map_err(|(_, message)| message)?;
        tx.execute(
            "INSERT INTO settings (key,value) VALUES ('serverId',?1)",
            [id],
        )?;
        for (name, topic) in [("Lobby", "Everyone lands here."), ("Gaming", "")] {
            let id = random_id("ch_", 12).map_err(|(_, message)| message)?;
            tx.execute(
                "INSERT INTO channels (id,name,kind,topic,position,bitrate,screenshare,is_default,created_at,category_id,description,user_limit)
                VALUES (?1,?2,'voice',?3,(SELECT COALESCE(MAX(position),-1)+1 FROM channels WHERE kind!='thread'),64000,1,
                NOT EXISTS (SELECT 1 FROM channels WHERE is_default=1),?4,NULL,'',0)",
                params![id, name, topic, now()],
            )?;
        }
    }
    // Roles keep a dense order: everyone at the bottom, Admin at the top.
    let middle: Vec<String> = tx
        .prepare("SELECT id FROM roles WHERE id NOT IN ('everyone','admin') ORDER BY position,id")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    tx.execute("UPDATE roles SET position=0 WHERE id='everyone'", [])?;
    for (index, id) in middle.iter().enumerate() {
        tx.execute(
            "UPDATE roles SET position=?1 WHERE id=?2",
            params![index as i64 + 1, id],
        )?;
    }
    tx.execute(
        "UPDATE roles SET position=?1 WHERE id='admin'",
        [middle.len() as i64 + 1],
    )?;
    tx.commit()?;
    Ok(db)
}

/// A setting's value, or its default.
pub fn setting(db: &Connection, key: &str) -> rusqlite::Result<String> {
    let stored: Option<String> = db
        .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()?;
    let default = || {
        DEFAULTS
            .iter()
            .find(|(name, _)| *name == key)
            .map_or("", |(_, value)| value)
    };
    Ok(stored.unwrap_or_else(|| default().to_owned()))
}

pub fn set(db: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO settings (key,value) VALUES (?1,?2) ON CONFLICT (key) DO UPDATE SET value=excluded.value",
        [key, value],
    )?;
    Ok(())
}

/// A value the server makes for itself once: the setup code, API secrets.
pub fn secret(
    db: &Connection,
    key: &str,
    make: impl FnOnce() -> Result<String, Failure>,
) -> Result<String, Failure> {
    if let Some(value) = peek_secret(db, key)? {
        return Ok(value);
    }
    let value = make()?;
    db.execute(
        "INSERT INTO settings (key,value) VALUES (?1,?2)",
        [&format!("secret.{key}"), &value],
    )?;
    Ok(value)
}

/// A secret if it is stored, without making one.
pub fn peek_secret(db: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    db.query_row(
        "SELECT value FROM settings WHERE key=?1",
        [format!("secret.{key}")],
        |r| r.get(0),
    )
    .optional()
}

pub fn clear_secret(db: &Connection, key: &str) -> rusqlite::Result<()> {
    db.execute(
        "DELETE FROM settings WHERE key=?1",
        [format!("secret.{key}")],
    )?;
    Ok(())
}

/// Records who changed what, for the panel's audit page.
pub fn audit(db: &Connection, actor: &str, action: &str, detail: &str) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,?3,?4)",
        params![now(), actor, action, detail],
    )?;
    Ok(())
}

/// Random bytes as base64url, for codes and tokens.
pub fn token(bytes: usize) -> Result<String, Failure> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut value = vec![0u8; bytes];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| "no randomness")?;
    Ok(URL_SAFE_NO_PAD.encode(value))
}

/// A key that makes whoever redeems it an Admin, once. Only its hash is kept.
pub fn create_privilege_key(db: &Connection, label: &str) -> Result<(String, String), Failure> {
    let part = |length| random_id("", length).map_err(|(_, message)| message);
    let id = random_id("key_", 8).map_err(|(_, message)| message)?;
    let key = [part(5)?, part(5)?, part(5)?, part(5)?].join("-");
    let hash: String = (digest(&SHA256, key.as_bytes()).as_ref().iter())
        .map(|byte| format!("{byte:02x}"))
        .collect();
    db.execute(
        "INSERT INTO privilege_keys (id,key_hash,role_id,label,created_at) VALUES (?1,?2,'admin',?3,?4)",
        params![id, hash, label, now()],
    )?;
    Ok((id, key))
}

/// The setup code a new server needs, and its first privilege key while
/// that is still readable. None once the panel has a password.
pub fn first_run(db: &Connection) -> Result<Option<(String, Option<String>)>, Failure> {
    if !setting(db, "panelPassword")?.is_empty() {
        return Ok(None);
    }
    let code = secret(db, "setupCode", || token(9))?;
    // The first privilege key is made once. Its readable copy is dropped at
    // setup or when any key is redeemed, and is not made again after that.
    let made = db
        .prepare("SELECT 1 FROM privilege_keys WHERE label=?1")?
        .exists([FIRST_KEY_LABEL])?;
    let key = match made {
        true => peek_secret(db, "initialPrivilegeKey")?,
        false => Some(secret(db, "initialPrivilegeKey", || {
            Ok(create_privilege_key(db, FIRST_KEY_LABEL)?.1)
        })?),
    };
    Ok(Some((code, key)))
}

/// A value as JavaScript's Number() reads it, which the panel and the
/// command line have always been checked with.
fn number(value: &Value) -> f64 {
    match value {
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(text) => match text.trim() {
            "" => 0.0,
            text => text.parse().unwrap_or(f64::NAN),
        },
        Value::Bool(on) => f64::from(u8::from(*on)),
        Value::Null => 0.0,
        _ => f64::NAN,
    }
}

fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

fn whole(value: &Value, min: f64, max: f64, refusal: &str) -> Result<String, String> {
    let n = number(value);
    if n.fract() != 0.0 || !(min..=max).contains(&n) {
        return Err(refusal.to_owned());
    }
    Ok(format!("{n}"))
}

fn domain_like(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    let Some((last, rest)) = labels.split_last() else {
        return false;
    };
    let label = |part: &&str| {
        (1..=63).contains(&part.len())
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    (1..=253).contains(&domain.len())
        && !rest.is_empty()
        && rest.iter().all(label)
        && last.len() >= 2
        && last.bytes().all(|b| b.is_ascii_lowercase())
}

/// Where people reach the server from outside.
#[derive(Clone, Debug, PartialEq)]
pub struct Address {
    /// An IP address, without brackets, or a host name.
    pub host: String,
    /// The port outside, when it isn't the one the server listens on.
    pub port: Option<u16>,
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            None => f.write_str(&self.host),
            Some(port) if self.host.contains(':') => write!(f, "[{}]:{port}", self.host),
            Some(port) => write!(f, "{}:{port}", self.host),
        }
    }
}

/// `publicIp` as it is typed: an IP address or a host name, with or without
/// a port. None when it is neither.
pub fn public_address(text: &str) -> Option<Address> {
    let text = text.trim().to_lowercase();
    let bare = (text.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')))
        .filter(|ip| ip.contains(':'))
        .unwrap_or(&text);
    let ip = |ip: IpAddr, port| {
        (!ip.is_unspecified()).then(|| Address {
            host: ip.to_string(),
            port,
        })
    };
    if let Ok(found) = bare.parse::<IpAddr>() {
        return ip(found, None);
    }
    if let Ok(found) = text.parse::<SocketAddr>() {
        return ip(found.ip(), Some(found.port()).filter(|port| *port != 0))
            .filter(|address| address.port.is_some());
    }
    let (host, port) = match text.split_once(':') {
        None => (text.as_str(), None),
        Some((host, port)) => {
            let digits = port.bytes().all(|b| b.is_ascii_digit());
            let port = port.parse().ok().filter(|port| digits && *port != 0)?;
            (host, Some(port))
        }
    };
    domain_like(host).then(|| Address {
        host: host.to_owned(),
        port,
    })
}

/// The address for invite links: the domain when the certificate is for one,
/// else the public address. A port given with the public address counts for
/// either, as both lead to the same router.
pub fn advertised(db: &Connection) -> rusqlite::Result<Option<Address>> {
    let public = public_address(&setting(db, "publicIp")?);
    let domain = setting(db, "domain")?;
    if domain.is_empty() || setting(db, "tlsMode")? == "self-signed" {
        return Ok(public);
    }
    Ok(Some(Address {
        host: domain,
        port: public.and_then(|public| public.port),
    }))
}

/// Settings the panel and the command line may read back. Password hashes
/// never leave the server.
pub fn view(db: &Connection) -> rusqlite::Result<Vec<(&'static str, Value)>> {
    let mut out = Vec::new();
    for (key, _) in DEFAULTS {
        let value = setting(db, key)?;
        let shown = match *key {
            "serverPassword" => ("hasServerPassword", json!(!value.is_empty())),
            "panelPassword" | "voiceEnabled" => continue,
            "historyEscrow" | "autoUpdate" | "webhookPictures" => (*key, json!(value == "1")),
            "serverName" | "nameColour" | "panelHost" | "tlsMode" | "domain" | "acmeEmail"
            | "certFile" | "keyFile" | "publicIp" | "afkChannel" | "inviteSite" => {
                (*key, json!(value))
            }
            _ => (
                *key,
                value
                    .parse::<i64>()
                    .map_or(json!(number(&json!(value))), |n| json!(n)),
            ),
        };
        out.push(shown);
    }
    Ok(out)
}

/// Validates and saves settings. Returns whether they need a restart, and
/// whether what connected apps are told of the server changed.
pub fn save_settings(db: &Connection, input: &Map<String, Value>) -> Result<(bool, bool), Failure> {
    let mut next: Vec<(&str, String)> = Vec::new();
    let given = |key: &str| input.get(key);
    if let Some(value) = given("serverName") {
        let name = crate::structure::name_text(value, 60, "The server name")
            .map_err(|_| "The server name must be 1 to 60 characters.")?;
        next.push(("serverName", name));
    }
    if let Some(value) = given("nameColour") {
        let colour = match value {
            Value::Null => String::new(),
            value => text(value).trim().to_lowercase(),
        };
        let hex = colour.strip_prefix('#').is_some_and(|rest| {
            rest.len() == 6
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !colour.is_empty() && !hex {
            return Err("The name colour must be #rrggbb, or empty for none.".into());
        }
        next.push(("nameColour", colour));
    }
    if let Some(value) = given("maxUsers") {
        next.push((
            "maxUsers",
            whole(
                value,
                1.0,
                1000.0,
                "The user limit must be between 1 and 1000.",
            )?,
        ));
    }
    // null or "" removes the password; a string sets it.
    if let Some(value) = given("serverPassword") {
        let password = match value {
            Value::Null => String::new(),
            value => text(value),
        };
        if password.encode_utf16().count() > 128 {
            return Err("That password is too long.".into());
        }
        let stored = match password.is_empty() {
            true => String::new(),
            false => crate::password::hash(&password, false)
                .map_err(|_| "The password could not be saved.")?,
        };
        next.push(("serverPassword", stored));
    }
    if let Some(value) = given("panelPassword") {
        let password = text(value);
        let length = password.encode_utf16().count();
        if length < 10 {
            return Err("The panel password must be at least 10 characters.".into());
        }
        if length > 128 {
            return Err("The panel password can be up to 128 characters.".into());
        }
        let stored = crate::password::hash(&password, true)
            .map_err(|_| "The password could not be saved.")?;
        next.push(("panelPassword", stored));
    }
    if let Some(value) = given("maxFileMb") {
        let refusal = "The file size limit must be between 0 (off) and 4096 MB.";
        next.push(("maxFileMb", whole(value, 0.0, 4096.0, refusal)?));
    }
    for (key, label) in [
        ("maxImageMb", "image"),
        ("maxVideoMb", "video"),
        ("maxAudioMb", "sound"),
    ] {
        if let Some(value) = given(key) {
            let refusal = format!("The {label} size limit must be between 0 (off) and 4096 MB.");
            next.push((key, whole(value, 0.0, 4096.0, &refusal)?));
        }
    }
    for key in ["autoUpdate", "historyEscrow", "webhookPictures"] {
        if let Some(value) = given(key) {
            let on = match value {
                Value::Bool(on) => *on,
                Value::String(text) if text == "1" || text == "true" => true,
                Value::String(text) if text == "0" || text == "false" => false,
                _ => return Err(format!("{key} is on or off.").into()),
            };
            next.push((key, if on { "1" } else { "0" }.to_owned()));
        }
    }
    for (key, label, max) in [
        ("spamMessages", "Messages per 10 seconds", 1000.0),
        ("spamMentions", "Mentions per message", 1000.0),
        ("spamAttachments", "Attachments per minute", 1000.0),
        ("spamNewMemberMinutes", "The new member wait", 10_080.0),
    ] {
        if let Some(value) = given(key) {
            let refusal = format!("{label} must be between 0 (off) and {max}.");
            next.push((key, whole(value, 0.0, max, &refusal)?));
        }
    }
    if let Some(value) = given("afkMinutes") {
        let refusal = format!(
            "The AFK timeout must be a whole number from {} to {}.",
            crate::afk::MIN_MINUTES,
            crate::afk::MAX_MINUTES
        );
        let (min, max) = (
            crate::afk::MIN_MINUTES as f64,
            crate::afk::MAX_MINUTES as f64,
        );
        next.push(("afkMinutes", whole(value, min, max, &refusal)?));
    }
    // A channel that may be the AFK channel, or "" (or null) for none.
    if let Some(value) = given("afkChannel") {
        let id = match value {
            Value::Null => String::new(),
            value => text(value).trim().to_owned(),
        };
        if !id.is_empty()
            && let Some((_, refusal)) = crate::afk::refusal(db, &id)?
        {
            return Err(refusal.into());
        }
        next.push(("afkChannel", id));
    }
    if let Some(value) = given("filesQuotaMb") {
        let refusal = "The file storage limit must be at least 1 MB.";
        next.push(("filesQuotaMb", whole(value, 1.0, 1_000_000.0, refusal)?));
    }
    for key in ["clientPort", "panelPort"] {
        if let Some(value) = given(key) {
            let refusal = format!("{key} must be a port between 1 and 65535.");
            next.push((key, whole(value, 1.0, 65535.0, &refusal)?));
        }
    }
    if let Some(value) = given("integrationsPort") {
        let refusal = "The webhook port must be between 1 and 65535, or 0 for off.";
        next.push(("integrationsPort", whole(value, 0.0, 65535.0, refusal)?));
    }
    if let Some(value) = given("voiceFrameMs") {
        let ms = text(value);
        if ms != "5" && ms != "10" {
            return Err("Choose 5 or 10 ms for voice frames.".into());
        }
        next.push(("voiceFrameMs", ms));
    }
    if let Some(value) = given("panelHost") {
        let host = text(value).trim().to_owned();
        if host.parse::<IpAddr>().is_err() {
            return Err(
                "The panel address must be an IP address, such as 127.0.0.1 or 0.0.0.0.".into(),
            );
        }
        next.push(("panelHost", host));
    }
    if let Some(value) = given("tlsMode") {
        let mode = text(value);
        if !["self-signed", "acme", "files"].contains(&mode.as_str()) {
            return Err("Unknown certificate mode.".into());
        }
        next.push(("tlsMode", mode));
    }
    if let Some(value) = given("domain") {
        let domain = text(value).trim().to_lowercase();
        if !domain.is_empty() && !domain_like(&domain) {
            return Err("That domain does not look right.".into());
        }
        next.push(("domain", domain));
    }
    if let Some(value) = given("inviteSite") {
        let site = crate::short_links::site(&text(value)).ok_or(
            "The website for invite links must look like https://voice.invid.au, or be empty to make no short links.",
        )?;
        next.push(("inviteSite", site));
    }
    if let Some(value) = given("publicIp") {
        let typed = text(value);
        let address = match typed.trim().is_empty() {
            true => String::new(),
            false => public_address(&typed)
                .ok_or("The public address must be an IP address or a domain name, with a port if it needs one, such as 203.0.113.7 or voice.example.org:9000.")?
                .to_string(),
        };
        next.push(("publicIp", address));
    }
    for (key, max) in [("acmeEmail", 200), ("certFile", 500), ("keyFile", 500)] {
        if let Some(value) = given(key) {
            let value = text(value).trim().to_owned();
            if value.encode_utf16().count() > max {
                return Err(format!("{key} is too long.").into());
            }
            next.push((key, value));
        }
    }
    let after = |key: &str| -> rusqlite::Result<String> {
        match next.iter().find(|(name, _)| *name == key) {
            Some((_, value)) => Ok(value.clone()),
            None => setting(db, key),
        }
    };
    if after("tlsMode")? == "acme" && after("domain")?.is_empty() {
        return Err("A Let's Encrypt certificate needs a domain.".into());
    }
    let outside = after("integrationsPort")?;
    if outside != "0" {
        for (key, what) in [
            ("clientPort", "the app port"),
            ("panelPort", "the panel port"),
        ] {
            if after(key)? == outside {
                return Err(format!("The webhook port can't be the same as {what}.").into());
            }
        }
        if outside == "80" && after("tlsMode")? == "acme" {
            return Err(
                "The webhook port can't be 80: Let's Encrypt checks the domain there.".into(),
            );
        }
    }
    let (mut restart, mut told) = (false, false);
    for (key, value) in &next {
        if setting(db, key)? == *value {
            continue;
        }
        set(db, key, value)?;
        restart |= !LIVE.contains(key);
        told |= matches!(
            *key,
            "serverName" | "nameColour" | "publicIp" | "domain" | "tlsMode"
        );
    }
    Ok((restart, told))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schema_version_is_the_number_of_steps() {
        assert_eq!(steps().len() as i64, SCHEMA_VERSION);
    }

    fn fresh() -> (std::path::PathBuf, Connection) {
        let dir = std::env::temp_dir().join(format!("invid-store-{}", token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let db = open(&dir.join("voice.db")).unwrap();
        (dir, db)
    }

    #[test]
    fn a_new_database_is_the_one_the_running_service_expects() {
        let (dir, mut db) = fresh();
        let tx = db.transaction().unwrap();
        crate::validate_snapshot(&tx, SCHEMA_VERSION).unwrap();
        let channels: Vec<(String, bool, i64)> = tx
            .prepare("SELECT name,is_default,position FROM channels ORDER BY position")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            channels,
            [("Lobby".into(), true, 0), ("Gaming".into(), false, 1)]
        );
        let roles: Vec<(String, i64)> = tx
            .prepare("SELECT id,position FROM roles ORDER BY position")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(roles, [("everyone".into(), 0), ("admin".into(), 1)]);
        let id: String = setting(&tx, "serverId").unwrap();
        assert!(id.starts_with("srv_") && id.len() == 28);
        drop(tx);
        drop(db);
        // Opening it again changes nothing that identifies it.
        let again = open(&dir.join("voice.db")).unwrap();
        assert_eq!(setting(&again, "serverId").unwrap(), id);
        let count: i64 = again
            .query_row("SELECT count(*) FROM channels", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        drop(again);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn everyone_may_create_polls_on_new_and_older_servers() {
        let everyone = |db: &Connection| -> Vec<String> {
            let stored: String = db
                .query_row(
                    "SELECT permissions FROM roles WHERE id='everyone'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            serde_json::from_str(&stored).unwrap()
        };
        let (dir, db) = fresh();
        assert_eq!(
            everyone(&db)
                .iter()
                .filter(|key| *key == "poll.create")
                .count(),
            1
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
        // A schema-11 server whose everyone role was changed keeps its
        // changes and gains poll.create once.
        let dir = std::env::temp_dir().join(format!("invid-store-{}", token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("voice.db");
        let old = Connection::open(&path).unwrap();
        for sql in &steps()[..11] {
            old.execute_batch(sql).unwrap();
        }
        old.execute_batch(
            "UPDATE roles SET permissions='[\"channel.view\",\"text.send\"]' WHERE id='everyone'; PRAGMA user_version=11;",
        )
        .unwrap();
        drop(old);
        let db = open(&path).unwrap();
        assert_eq!(
            everyone(&db),
            [
                "channel.view",
                "text.send",
                "poll.create",
                "watch.start",
                "command.use"
            ]
        );
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        drop(db);
        let again = open(&path).unwrap();
        assert_eq!(
            everyone(&again),
            [
                "channel.view",
                "text.send",
                "poll.create",
                "watch.start",
                "command.use"
            ]
        );
        drop(again);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn everyone_may_start_watch_together_on_new_and_older_servers() {
        let everyone = |db: &Connection| -> Vec<String> {
            let stored: String = db
                .query_row(
                    "SELECT permissions FROM roles WHERE id='everyone'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            serde_json::from_str(&stored).unwrap()
        };
        let (dir, db) = fresh();
        let held = everyone(&db);
        assert_eq!(held.iter().filter(|key| *key == "watch.start").count(), 1);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
        // A schema-12 server whose everyone role was changed (here, polls
        // taken away) keeps its changes and gains watch.start once.
        let dir = std::env::temp_dir().join(format!("invid-store-{}", token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("voice.db");
        let old = Connection::open(&path).unwrap();
        for sql in &steps()[..12] {
            old.execute_batch(sql).unwrap();
        }
        old.execute_batch(
            "UPDATE roles SET permissions='[\"channel.view\",\"voice.connect\"]' WHERE id='everyone'; PRAGMA user_version=12;",
        )
        .unwrap();
        drop(old);
        let db = open(&path).unwrap();
        assert_eq!(
            everyone(&db),
            [
                "channel.view",
                "voice.connect",
                "watch.start",
                "command.use"
            ]
        );
        drop(db);
        let again = open(&path).unwrap();
        assert_eq!(
            everyone(&again),
            [
                "channel.view",
                "voice.connect",
                "watch.start",
                "command.use"
            ]
        );
        drop(again);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nicknames_invites_webhooks_and_bots_come_to_an_older_server_without_touching_its_roles() {
        let dir = std::env::temp_dir().join(format!("invid-store-{}", token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("voice.db");
        let old = Connection::open(&path).unwrap();
        for sql in &steps()[..13] {
            old.execute_batch(sql).unwrap();
        }
        old.execute_batch(
            "INSERT INTO members (id,username,first_seen,last_seen) VALUES (7,'ana',0,0); PRAGMA user_version=13;",
        )
        .unwrap();
        let roles = |db: &Connection| -> Vec<String> {
            db.prepare("SELECT id||permissions FROM roles ORDER BY id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let before = roles(&old);
        drop(old);
        let mut db = open(&path).unwrap();
        // Nobody is given the new permissions, but for everyone's commands.
        let after: Vec<String> = (roles(&db).iter())
            .map(|role| role.replace(",\"command.use\"", ""))
            .collect();
        assert_eq!(after, before);
        assert!(roles(&db)[1].contains("command.use"));
        assert!(before.iter().all(|role| {
            [
                "nickname.",
                "invite.",
                "record",
                "priority",
                "whisper",
                "webhook.",
            ]
            .iter()
            .all(|key| !role.contains(key))
        }));
        for table in ["nicknames", "invites", "invite_uses", "webhooks", "bots"] {
            let rows: i64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(rows, 0, "{table}");
        }
        // Everyone there already is a person.
        let kind: String = db
            .query_row("SELECT kind FROM members WHERE id=7", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kind, "user");
        let tx = db.transaction().unwrap();
        crate::validate_snapshot(&tx, SCHEMA_VERSION).unwrap();
        // A new table with a column missing is noticed, as an old one is.
        tx.execute_batch("ALTER TABLE invites DROP COLUMN max_uses")
            .unwrap();
        assert!(crate::validate_snapshot(&tx, SCHEMA_VERSION).is_err());
        drop(tx);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_public_address_is_an_ip_address_or_a_name_with_or_without_a_port() {
        for (typed, host, port, kept) in [
            // As 1.8.0 kept them.
            ("203.0.113.7", "203.0.113.7", None, "203.0.113.7"),
            ("2001:DB8::7", "2001:db8::7", None, "2001:db8::7"),
            ("[2001:db8::7]", "2001:db8::7", None, "2001:db8::7"),
            (
                " Voice.Example.org ",
                "voice.example.org",
                None,
                "voice.example.org",
            ),
            (
                "voice.example.org:9000",
                "voice.example.org",
                Some(9000),
                "voice.example.org:9000",
            ),
            (
                "203.0.113.7:9000",
                "203.0.113.7",
                Some(9000),
                "203.0.113.7:9000",
            ),
            (
                "[2001:db8::7]:9000",
                "2001:db8::7",
                Some(9000),
                "[2001:db8::7]:9000",
            ),
        ] {
            let address = public_address(typed).unwrap();
            assert_eq!((address.host.as_str(), address.port), (host, port));
            assert_eq!(address.to_string(), kept);
            assert_eq!(public_address(kept), Some(address));
        }
        for bad in [
            "",
            "voice",
            "0.0.0.0",
            "::",
            "203.0.113.7:0",
            "203.0.113.7:70000",
            "voice.example.org:",
            "voice.example.org:+90",
            "voice.example.org:x",
            "https://voice.example.org",
            "voice.example.org/x",
            "[203.0.113.7]",
            "a b.example.org",
        ] {
            assert_eq!(public_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn invites_use_the_domain_else_the_public_address() {
        let (dir, db) = fresh();
        let save = |input: Value| save_settings(&db, input.as_object().unwrap()).unwrap();
        let shown = || advertised(&db).unwrap().map(|address| address.to_string());
        assert_eq!(shown(), None);
        // No restart: apps hear of it at once.
        assert_eq!(
            save(json!({"publicIp":"Den.Example.org:9000"})),
            (false, true)
        );
        // A self-signed server may have a name too.
        assert_eq!(shown().as_deref(), Some("den.example.org:9000"));
        save(json!({"domain":"voice.example.org"}));
        assert_eq!(shown().as_deref(), Some("den.example.org:9000"));
        save(json!({"tlsMode":"acme"}));
        assert_eq!(shown().as_deref(), Some("voice.example.org:9000"));
        save(json!({"publicIp":""}));
        assert_eq!(shown().as_deref(), Some("voice.example.org"));
        save(json!({"tlsMode":"self-signed"}));
        assert_eq!(shown(), None);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_are_checked_before_they_are_saved() {
        let (dir, db) = fresh();
        let save = |input: Value| {
            save_settings(&db, input.as_object().unwrap()).map_err(|e| e.to_string())
        };
        assert_eq!(save(json!({"serverName":"  The Den "})), Ok((false, true)));
        assert_eq!(setting(&db, "serverName").unwrap(), "The Den");
        assert_eq!(save(json!({"serverName":"The Den"})), Ok((false, false)));
        // Cleaned as other names are, and then it is the name it already has.
        let unseen = "\u{202e}The\n\u{200b} Den\u{7}\u{85}";
        assert_eq!(save(json!({"serverName":unseen})), Ok((false, false)));
        assert_eq!(
            save(json!({"clientPort":"9000","maxUsers":10})),
            Ok((true, false))
        );
        assert_eq!(setting(&db, "clientPort").unwrap(), "9000");
        for (input, refusal) in [
            (
                json!({"serverName":" "}),
                "The server name must be 1 to 60 characters.",
            ),
            (
                json!({"serverName":"\u{0}\u{200b}\n"}),
                "The server name must be 1 to 60 characters.",
            ),
            (
                json!({"serverName":null}),
                "The server name must be 1 to 60 characters.",
            ),
            (
                json!({"nameColour":"red"}),
                "The name colour must be #rrggbb, or empty for none.",
            ),
            (
                json!({"maxUsers":"1.5"}),
                "The user limit must be between 1 and 1000.",
            ),
            (
                json!({"clientPort":70000}),
                "clientPort must be a port between 1 and 65535.",
            ),
            (
                json!({"voiceFrameMs":20}),
                "Choose 5 or 10 ms for voice frames.",
            ),
            (
                json!({"panelHost":"localhost"}),
                "The panel address must be an IP address, such as 127.0.0.1 or 0.0.0.0.",
            ),
            (
                json!({"tlsMode":"acme"}),
                "A Let's Encrypt certificate needs a domain.",
            ),
            (
                json!({"domain":"-bad.example"}),
                "That domain does not look right.",
            ),
            (
                json!({"publicIp":"voice example"}),
                "The public address must be an IP address or a domain name, with a port if it needs one, such as 203.0.113.7 or voice.example.org:9000.",
            ),
            (json!({"autoUpdate":"yes"}), "autoUpdate is on or off."),
            (
                json!({"webhookPictures":2}),
                "webhookPictures is on or off.",
            ),
            (
                json!({"inviteSite":"http://voice.invid.au"}),
                "The website for invite links must look like https://voice.invid.au, or be empty to make no short links.",
            ),
            (
                json!({"panelPassword":"short"}),
                "The panel password must be at least 10 characters.",
            ),
            (
                json!({"panelPassword":"x".repeat(129)}),
                "The panel password can be up to 128 characters.",
            ),
            (
                json!({"spamMessages":1001}),
                "Messages per 10 seconds must be between 0 (off) and 1000.",
            ),
        ] {
            assert_eq!(save(input), Err(refusal.to_owned()));
        }
        // Off until it is given a port, which no other listener has.
        assert_eq!(setting(&db, "integrationsPort").unwrap(), "0");
        assert_eq!(save(json!({"integrationsPort":"9443"})), Ok((false, false)));
        for (input, refusal) in [
            (
                json!({"integrationsPort":65536}),
                "The webhook port must be between 1 and 65535, or 0 for off.",
            ),
            (
                json!({"integrationsPort":9000}),
                "The webhook port can't be the same as the app port.",
            ),
            (
                json!({"integrationsPort":9988}),
                "The webhook port can't be the same as the panel port.",
            ),
            (
                json!({"clientPort":9443}),
                "The webhook port can't be the same as the app port.",
            ),
            (
                json!({"integrationsPort":80,"tlsMode":"acme","domain":"voice.example.org"}),
                "The webhook port can't be 80: Let's Encrypt checks the domain there.",
            ),
        ] {
            assert_eq!(save(input), Err(refusal.to_owned()));
        }
        // Moving both at once is fine, and so is turning it off.
        assert_eq!(
            save(json!({"clientPort":9443,"integrationsPort":9000})),
            Ok((true, false))
        );
        assert_eq!(save(json!({"integrationsPort":0})), Ok((false, false)));
        assert!(
            view(&db)
                .unwrap()
                .contains(&("webhookPictures", json!(true)))
        );
        assert_eq!(save(json!({"webhookPictures":"0"})), Ok((false, false)));
        assert!(
            view(&db)
                .unwrap()
                .contains(&("webhookPictures", json!(false)))
        );
        assert!(view(&db).unwrap().contains(&("integrationsPort", json!(0))));
        assert_eq!(
            save(json!({"tlsMode":"acme","domain":"Voice.Example.org"})),
            Ok((true, true))
        );
        assert_eq!(setting(&db, "domain").unwrap(), "voice.example.org");
        assert_eq!(
            save(json!({"serverPassword":"open sesame"})),
            Ok((false, false))
        );
        assert!(
            setting(&db, "serverPassword")
                .unwrap()
                .starts_with("scrypt$N=16384,")
        );
        let shown = view(&db).unwrap();
        assert!(shown.contains(&("hasServerPassword", json!(true))));
        assert!(shown.contains(&("maxUsers", json!(10))));
        assert!(
            !shown
                .iter()
                .any(|(key, _)| key.contains("Password") && *key != "hasServerPassword")
        );
        // A first start has a setup code and one readable privilege key, made once.
        let (code, key) = first_run(&db).unwrap().unwrap();
        assert_eq!(first_run(&db).unwrap(), Some((code, key.clone())));
        assert_eq!(key.unwrap().len(), 23);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
