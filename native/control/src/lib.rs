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
pub mod update;
