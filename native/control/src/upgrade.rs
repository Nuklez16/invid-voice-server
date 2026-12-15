//! The installer's checks before it replaces a server: that the version may
//! follow the installed one, and that the data is whole. Read-only: nothing
//! here opens the database through the store, which seeds and migrates.
use crate::update;
use rusqlite::{Connection, OpenFlags};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::path::Path;

/// A version as a release or a development build names itself.
fn version(text: &str) -> Result<[u32; 3], String> {
    let stable = text.strip_suffix("-dev").unwrap_or(text);
    update::version(stable).map_err(|_| format!("Not an X.Y.Z version: {text}"))
}

/// Whether `target` may be installed over `installed`, or on a machine with
/// no server. The native server follows only the 1.0.0 bridge, which settled
/// the data it reads, or another native release.
pub fn check_versions(installed: Option<&str>, target: &str) -> Result<(), String> {
    let to = version(target)?;
    let Some(installed) = installed else {
        return match to < [1, 1, 0] {
            true => Err("This installer is for the native server, 1.1.0 or later.".into()),
            false => Ok(()),
        };
    };
    let from = version(installed)?;
    if to < from {
        return Err("Refusing an in-place downgrade.".into());
    }
    if !update::path_allowed(from, to) {
        return Err(match to < [1, 1, 0] {
            true => "Unsupported bridge version.".into(),
            false => {
                "Install Invid Voice Server 1.0.0 before upgrading to the native server.".into()
            }
        });
    }
    Ok(())
}

/// Every entry under `root` is a folder or an ordinary file with one name.
pub fn check_tree(root: &Path) -> Result<(), String> {
    let unreadable = |problem: std::io::Error| format!("The data could not be read: {problem}");
    let mut todo = vec![root.to_path_buf()];
    while let Some(path) = todo.pop() {
        let found = std::fs::symlink_metadata(&path).map_err(unreadable)?;
        if found.is_dir() {
            for entry in std::fs::read_dir(&path).map_err(unreadable)? {
                todo.push(entry.map_err(unreadable)?.path());
            }
            continue;
        }
        #[cfg(unix)]
        let single = std::os::unix::fs::MetadataExt::nlink(&found) == 1;
        #[cfg(not(unix))]
        let single = true;
        if !found.is_file() || !single {
            return Err("Upgrade requires ordinary data files without links.".into());
        }
    }
    Ok(())
}

/// The data folder holds a database this server can read and the identity
/// apps have pinned.
pub fn check_data(root: &Path) -> Result<(), String> {
    check_tree(root)?;
    let broken = |_| "Database integrity check failed.".to_owned();
    let db = Connection::open_with_flags(root.join("voice.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|problem| format!("The database could not be opened: {problem}"))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")
        .map_err(broken)?;
    let made: i64 = db
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(broken)?;
    if !(1..=crate::store::SCHEMA_VERSION).contains(&made) {
        return Err("Unsupported database version.".into());
    }
    let whole: String = db
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(broken)?;
    let orphans = db
        .prepare("PRAGMA foreign_key_check")
        .and_then(|mut rows| rows.exists([]))
        .map_err(broken)?;
    if whole != "ok" || orphans {
        return Err("Database integrity check failed.".into());
    }
    let setting = |key: &str| {
        let found = db.query_row("SELECT value FROM settings WHERE key=?1", [key], |row| {
            row.get::<_, String>(0)
        });
        found.ok().filter(|value| !value.is_empty())
    };
    if setting("serverId").is_none() {
        return Err("Missing server ID.".into());
    }
    if setting("tlsMode").is_none_or(|mode| mode == "self-signed") {
        let unmatched = || "Server certificate and private key do not match.".to_owned();
        let cert = CertificateDer::from_pem_file(root.join("tls/self-signed.crt"))
            .map_err(|_| "The server's certificate is missing or unreadable.".to_owned())?;
        let key = PrivateKeyDer::from_pem_file(root.join("tls/self-signed.key"))
            .map_err(|_| "The server's private key is missing or unreadable.".to_owned())?;
        let key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|_| unmatched())?;
        rustls::sign::CertifiedKey::new(vec![cert], key)
            .keys_match()
            .map_err(|_| unmatched())?;
    }
    Ok(())
}

/// `invid-voice upgrade version <target> [installed]`, `upgrade data <folder>`
/// and `upgrade tree <folder>`, for the installer. Returns the exit code.
pub fn command(args: &[String]) -> u8 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let checked = match words.as_slice() {
        ["version", target] => check_versions(None, target),
        ["version", target, installed] => check_versions(Some(installed), target),
        ["data", folder] => check_data(Path::new(folder)),
        ["tree", folder] => check_tree(Path::new(folder)),
        _ => Err("Unknown upgrade check.".into()),
    };
    match checked {
        Ok(()) => 0,
        Err(problem) => {
            eprintln!("{problem}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_cannot_skip_the_bridge_or_go_back() {
        assert_eq!(check_versions(None, "1.1.0"), Ok(()));
        assert_eq!(check_versions(None, "1.2.3"), Ok(()));
        assert_eq!(check_versions(None, "1.1.0-dev"), Ok(()));
        assert!(check_versions(None, "1.0.0").is_err());
        assert_eq!(check_versions(Some("1.0.0"), "1.1.0"), Ok(()));
        assert_eq!(check_versions(Some("1.1.0"), "1.1.0"), Ok(()));
        assert_eq!(check_versions(Some("1.1.0"), "1.1.1"), Ok(()));
        assert_eq!(
            check_versions(Some("0.5.4"), "1.1.0"),
            Err("Install Invid Voice Server 1.0.0 before upgrading to the native server.".into())
        );
        assert_eq!(
            check_versions(Some("1.1.1"), "1.1.0"),
            Err("Refusing an in-place downgrade.".into())
        );
        assert_eq!(
            check_versions(Some("1.1.0"), "1.0.0"),
            Err("Refusing an in-place downgrade.".into())
        );
        assert!(check_versions(Some(""), "1.1.0").is_err());
        assert!(check_versions(Some("garbage"), "1.1.0").is_err());
        assert!(check_versions(Some("1.0.0"), "1.1").is_err());
    }

    #[test]
    fn the_data_check_is_read_only_and_refuses_broken_identities_and_links() {
        let dir =
            std::env::temp_dir().join(format!("invid-upgrade-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("voice.db");
        assert!(check_data(&dir).is_err());
        let db = crate::store::open(&path).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE")
            .unwrap();
        drop(db);
        let original = std::fs::read(&path).unwrap();
        assert_eq!(
            check_data(&dir),
            Err("The server's certificate is missing or unreadable.".into())
        );
        std::fs::create_dir(dir.join("tls")).unwrap();
        let (pair, other) = (
            crate::certificate::make_self_signed(&[]).unwrap(),
            crate::certificate::make_self_signed(&[]).unwrap(),
        );
        std::fs::write(dir.join("tls/self-signed.crt"), &pair.0).unwrap();
        std::fs::write(dir.join("tls/self-signed.key"), &other.1).unwrap();
        assert_eq!(
            check_data(&dir),
            Err("Server certificate and private key do not match.".into())
        );
        std::fs::write(dir.join("tls/self-signed.key"), &pair.1).unwrap();
        assert_eq!(check_data(&dir), Ok(()));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        // A database from a later server, or one with no identity, is refused.
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DELETE FROM settings WHERE key='serverId'")
            .unwrap();
        drop(db);
        assert_eq!(check_data(&dir), Err("Missing server ID.".into()));
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version=99")
            .unwrap();
        assert_eq!(
            check_data(&dir),
            Err("Unsupported database version.".into())
        );
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!(
                "PRAGMA user_version={}",
                crate::store::SCHEMA_VERSION
            ))
            .unwrap();
        #[cfg(unix)]
        {
            std::fs::hard_link(dir.join("tls/self-signed.key"), dir.join("duplicate")).unwrap();
            assert_eq!(
                check_tree(&dir),
                Err("Upgrade requires ordinary data files without links.".into())
            );
            std::fs::remove_file(dir.join("duplicate")).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", dir.join("linked")).unwrap();
            assert_eq!(
                check_tree(&dir),
                Err("Upgrade requires ordinary data files without links.".into())
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
