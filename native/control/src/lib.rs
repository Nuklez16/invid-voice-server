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
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 11 {
        return Err("expected voice database schema 11".into());
    }
    schema::check(&tx)?;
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
    tx.commit()?;
    Ok(())
}
pub mod pass;
pub mod permissions;
mod schema;
pub mod update;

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
