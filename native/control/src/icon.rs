//! The server's own icon: a picture the app shows for the server in place
//! of its initials. The picture is kept in the files folder and described
//! by one settings row, which an older server does not read.
use crate::{
    admin::{Actor, Applied, audit, failed},
    device::Refused,
    permissions::Permission,
};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde_json::{Value, json};

/// The settings row: `version`, which goes up with every upload so no copy
/// kept by an app is ever stale, and `file`, `type` and `size` while there
/// is an icon.
const KEY: &str = "serverIcon";
pub(super) const NONE: &str = "This server has no icon.";

fn row(db: &Connection) -> rusqlite::Result<Value> {
    let stored: Option<String> = db
        .prepare_cached("SELECT value FROM settings WHERE key=?1")?
        .query_row([KEY], |r| r.get(0))
        .optional()?;
    Ok(stored
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null))
}

/// The stored picture: its file, size in bytes and type.
pub(super) fn stored(db: &Connection) -> rusqlite::Result<Option<(String, i64, String)>> {
    let row = row(db)?;
    let text = |field: &str| row[field].as_str().map(str::to_owned);
    Ok(text("file")
        .zip(text("type"))
        .map(|(file, kind)| (file, row["size"].as_i64().unwrap_or(0), kind)))
}

fn path(row: &Value) -> Value {
    match row["file"].is_string() {
        true => format!(
            "/api/server-icon?v={}",
            row["version"].as_i64().unwrap_or(0)
        )
        .into(),
        false => Value::Null,
    }
}

/// `icon` as apps are told of it: the path to fetch it at, or null.
pub(super) fn current(db: &Connection) -> rusqlite::Result<Value> {
    Ok(path(&row(db)?))
}

/// Sets the icon to the picture already checked and stored under `file`, or
/// takes it away when there is none. With `check`, only says whether the
/// person may.
pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    record: &Value,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageServer)?;
    if record["check"] == true {
        return Ok(());
    }
    let previous = row(tx).map_err(failed)?;
    let version = previous["version"].as_i64().unwrap_or(0);
    let had = previous["file"].as_str();
    let next = match record["file"].as_str() {
        Some(file) => {
            json!({"version":version + 1,"file":file,"type":record["type"],"size":record["size"]})
        }
        None => json!({"version":version}),
    };
    out.reply.insert("icon".into(), path(&next));
    if had.is_none() && !next["file"].is_string() {
        return Ok(());
    }
    crate::store::set(tx, KEY, &next.to_string()).map_err(failed)?;
    out.remove.extend(had.map(str::to_owned));
    let what = if next["file"].is_string() {
        "set"
    } else {
        "removed"
    };
    audit(tx, actor, "server.icon", what)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::Grants;

    #[test]
    fn an_icon_is_set_replaced_and_removed_by_whoever_may_manage_the_server() {
        let (dir, mut db) = crate::admin::tests::server();
        let mut change = |admin: bool, record: Value| {
            let tx = db.transaction().unwrap();
            let actor = Actor {
                name: "ana",
                admin,
                highest: 0,
                server: if admin {
                    Grants::all()
                } else {
                    Grants::default()
                },
            };
            let mut out = Applied::default();
            let done = apply(&tx, &actor, &record, &mut out);
            tx.commit().unwrap();
            done.map(|()| (out.reply["icon"].clone(), out.remove))
        };
        let picture = |file: &str| json!({"file":file,"type":"image/png","size":8});
        let at = |n: i64| json!(format!("/api/server-icon?v={n}"));
        assert_eq!(
            change(false, picture("no")).unwrap_err().0,
            "forbidden",
            "someone without server.manage"
        );
        // Taking away an icon there isn't is fine, and changes nothing.
        assert_eq!(change(true, json!({})).unwrap(), (Value::Null, vec![]));
        assert_eq!(change(true, picture("one")).unwrap(), (at(1), vec![]));
        assert_eq!(
            change(true, picture("two")).unwrap(),
            (at(2), vec!["one".to_owned()])
        );
        assert_eq!(
            change(true, json!({})).unwrap(),
            (Value::Null, vec!["two".to_owned()])
        );
        // The count goes on, so an old copy is never taken for the new one.
        assert_eq!(change(true, picture("three")).unwrap(), (at(3), vec![]));
        assert_eq!(
            stored(&db).unwrap(),
            Some(("three".into(), 8, "image/png".into()))
        );
        assert_eq!(current(&db).unwrap(), at(3));
        assert_eq!(
            crate::admin::tests::audited(&db),
            ["set", "set", "removed", "set"].map(|what| format!("ana|server.icon|{what}"))
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_row_that_cannot_be_read_is_no_icon() {
        let (dir, db) = crate::admin::tests::server();
        for text in ["", "null", "[]", "{", r#"{"version":4}"#, r#"{"file":7}"#] {
            crate::store::set(&db, KEY, text).unwrap();
            assert_eq!(current(&db).unwrap(), Value::Null, "{text}");
            assert_eq!(stored(&db).unwrap(), None, "{text}");
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
