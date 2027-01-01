//! Control-plane compatibility checks. Never run database operations on relay tasks.
#![forbid(unsafe_code)]
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

/// Inspect a consistent 0.5.4 snapshot without opening a writable database.
/// No application secrets or user records are returned to the caller.
pub fn check_database(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx = db.transaction()?;
    validate_snapshot(&tx, 11)?;
    tx.commit()?;
    Ok(())
}

/// A database at schema 11 (what the 1.0.0 bridge leaves) up to `newest`.
/// The bridge check takes only 11; the running server takes its own schema too.
fn validate_snapshot(
    tx: &rusqlite::Transaction<'_>,
    newest: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !(11..=newest).contains(&version) {
        return Err("unexpected voice database schema".into());
    }
    schema::check(tx, version)?;
    let integrity: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if integrity != "ok" || tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("database integrity check failed".into());
    }
    if !tx
        .prepare("SELECT 1 FROM settings WHERE key='serverId' AND length(value)>0")?
        .exists([])?
    {
        return Err("server identity is missing".into());
    }
    permissions::read_rules(tx, &[])?;
    Ok(())
}
mod acme;
mod address_guard;
mod admin;
pub mod admission;
mod afk;
mod bot;
pub mod certificate;
mod command;
mod device;
pub mod discovery;
mod feedback;
pub mod fetch;
mod files;
mod history;
mod icon;
mod integrations;
mod invite;
mod keys;
pub mod lease;
pub mod log;
mod messages;
mod naming;
mod nickname;
mod panel;
pub mod panel_address;
mod panel_data;
pub mod pass;
pub mod password;
pub mod permissions;
mod pictures;
mod recording;
mod rooms;
pub mod runtime;
mod schema;
pub mod service;
mod sessions;
mod short_links;
mod status;
pub mod store;
mod structure;
mod texts;
pub mod together;
mod transfer;
pub mod update;
pub mod updater;
pub mod upgrade;
mod webhook;
mod webhook_device;
mod webhook_payload;
mod webhook_seal;
mod whisper;
pub mod windows;

/// Check the administrator-owned installation and a stopped database copy
/// before the first native upgrade. This is a compatibility gate only.
/// The updater must separately verify the signature of the incoming package.
pub fn check_bridge(prefix: &Path, snapshot: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, io::Read};
    fn linked(meta: &fs::Metadata) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
        }
        #[cfg(not(windows))]
        meta.is_symlink()
    }
    fn regular(path: &Path) -> std::io::Result<()> {
        let meta = path.symlink_metadata()?;
        if linked(&meta) || !meta.is_file() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
    fn read(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
        regular(path)?;
        let mut data = Vec::new();
        fs::File::open(path)?
            .take(limit + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > limit {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(data)
    }
    let app = prefix.join("app");
    for dir in [prefix, &app] {
        let meta = dir.symlink_metadata()?;
        if linked(&meta) || !meta.is_dir() {
            return Err("invalid installation directory".into());
        }
    }
    let version = read(&prefix.join("VERSION"), 32)?;
    #[derive(serde::Deserialize)]
    struct Installed {
        name: String,
        version: String,
    }
    let package: Installed = serde_json::from_slice(&read(&app.join("package.json"), 65536)?)?;
    if !matches!(version.as_slice(), b"1.0.0" | b"1.0.0\n" | b"1.0.0\r\n")
        || package.version != "1.0.0"
        || package.name != "invid-voice-server"
    {
        return Err("install the 1.0.0 bridge first".into());
    }
    regular(snapshot)?;
    check_database(snapshot)
}

/// Read-only preflight for a first 1.1.0 installation. The installer must
/// supply the actual platform paths, hold its installation lock, and reserve
/// directories exclusively before writing. This never authorises an upgrade.
pub fn check_new_install(prefix: &Path, data: &Path) -> std::io::Result<()> {
    use std::io::ErrorKind;
    fn vacant(path: &Path) -> std::io::Result<()> {
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(ErrorKind::AlreadyExists.into()),
        }
    }
    for path in [prefix, data] {
        if !path.is_absolute() || path.file_name().is_none() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let parent = path.parent().ok_or(ErrorKind::InvalidInput)?;
        let metadata = parent.symlink_metadata()?;
        if !metadata.is_dir() {
            return Err(ErrorKind::InvalidInput.into());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(ErrorKind::InvalidInput.into());
            }
        }
        vacant(path)?;
    }
    if prefix == data {
        return Err(ErrorKind::InvalidInput.into());
    }
    for suffix in [".old", ".new"] {
        let mut candidate = prefix.as_os_str().to_owned();
        candidate.push(suffix);
        vacant(Path::new(&candidate))?;
    }
    Ok(())
}
