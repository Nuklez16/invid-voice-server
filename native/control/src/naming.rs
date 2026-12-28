//! The server's name and the colour of names whose roles have none, changed
//! from an app (`server.update`). The panel's settings form saves the same two.
use crate::{
    admin::{Actor, Applied, audit, failed},
    device::Refused,
    permissions::Permission,
    store,
};
use rusqlite::Transaction;
use serde_json::{Map, Value};

/// What the request calls each setting, its key, and its name in the audit log.
const FIELDS: [(&str, &str, &str); 2] = [
    ("name", "serverName", "name"),
    ("nameColour", "nameColour", "name colour"),
];

/// Saves whichever of the two the request names, checked as the panel's are,
/// and answers both as they now stand.
pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    record: &Value,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageServer)?;
    let input: Map<String, Value> = (FIELDS.iter())
        .filter_map(|(field, key, _)| Some(((*key).to_owned(), record.get(field)?.clone())))
        .collect();
    if input.is_empty() {
        return Err(("invalid", "Give a name or a name colour to change.".into()));
    }
    let held = || -> Result<[String; 2], Refused> {
        let [name, colour] = FIELDS.map(|(_, key, _)| store::setting(tx, key).map_err(failed));
        Ok([name?, colour?])
    };
    let before = held()?;
    store::save_settings(tx, &input).map_err(|e| match e.is::<rusqlite::Error>() {
        true => failed(e),
        false => ("invalid", e.to_string()),
    })?;
    let after = held()?;
    let changed: Vec<String> = (FIELDS.iter().zip(before.iter().zip(&after)))
        .filter(|(_, (before, after))| before != after)
        .map(|((.., label), (_, after))| match after.is_empty() {
            true => format!("{label}: none"),
            false => format!("{label}: {after}"),
        })
        .collect();
    if !changed.is_empty() {
        audit(tx, actor, "server.update", &changed.join(", "))?;
    }
    let [name, colour] = after;
    out.reply.insert("name".into(), name.into());
    let colour = Some(colour).filter(|colour| !colour.is_empty());
    out.reply.insert("nameColour".into(), colour.into());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::Grants;
    use serde_json::json;

    #[test]
    fn whoever_may_manage_the_server_changes_its_name_and_name_colour() {
        let (dir, mut db) = crate::admin::tests::server();
        let mut change = |server: Grants, record: Value| {
            let tx = db.transaction().unwrap();
            let actor = Actor {
                name: "ana",
                admin: false,
                highest: 0,
                server,
            };
            let mut out = Applied::default();
            // A refused change is not committed, as in the database worker.
            apply(&tx, &actor, &record, &mut out)?;
            tx.commit().unwrap();
            Ok::<_, Refused>((out.reply["name"].clone(), out.reply["nameColour"].clone()))
        };
        let refused = change(Grants::default(), json!({"name":"No"})).unwrap_err();
        assert_eq!(refused.0, "forbidden");
        // Whether they may comes before what is wrong with the request.
        let refused = change(Grants::default(), json!({})).unwrap_err();
        assert_eq!(refused.0, "forbidden");

        let mut update = |record: Value| change(Grants::all(), record);
        let first = update(json!({"name":" The\u{202e} Den\n","nameColour":"#3E63DD"})).unwrap();
        assert_eq!(first, (json!("The Den"), json!("#3e63dd")));
        // The same again is fine, and changes nothing.
        assert_eq!(update(json!({"name":"The Den"})).unwrap(), first);
        assert_eq!(update(json!({"nameColour":"#3e63DD"})).unwrap(), first);
        // One left out stays as it is.
        assert_eq!(
            update(json!({"nameColour":null})).unwrap(),
            (json!("The Den"), Value::Null)
        );
        assert_eq!(
            update(json!({"name":"é".repeat(60),"nameColour":""})).unwrap(),
            (json!("é".repeat(60)), Value::Null)
        );
        update(json!({"name":"Den"})).unwrap();

        let name = "The server name must be 1 to 60 characters.";
        let colour = "The name colour must be #rrggbb, or empty for none.";
        for (record, message) in [
            (json!({}), "Give a name or a name colour to change."),
            (
                json!({"serverName":"Den 2","maxUsers":1}),
                "Give a name or a name colour to change.",
            ),
            (json!({"name":null}), name),
            (json!({"name":7}), name),
            (json!({"name":["Den 2"]}), name),
            (json!({"name":" \u{0}\u{200b}"}), name),
            (json!({"name":"x".repeat(61)}), name),
            // Counted in UTF-16 units: 31 of these are 62.
            (json!({"name":"\u{1f600}".repeat(31)}), name),
            (json!({"nameColour":"red"}), colour),
            (json!({"nameColour":"#12345"}), colour),
            (json!({"nameColour":123456}), colour),
            (json!({"nameColour":false}), colour),
            (json!({"nameColour":["#123456"]}), colour),
            // One that is wrong keeps the other from being saved.
            (json!({"name":"Den 2","nameColour":"red"}), colour),
            (json!({"name":"","nameColour":"#123456"}), name),
        ] {
            let refused = update(record.clone()).unwrap_err();
            assert_eq!(refused, ("invalid", message.to_owned()), "{record}");
        }
        assert_eq!(store::setting(&db, "serverName").unwrap(), "Den");
        assert_eq!(store::setting(&db, "nameColour").unwrap(), "");
        assert_eq!(
            crate::admin::tests::audited(&db),
            [
                "name: The Den, name colour: #3e63dd".to_owned(),
                "name colour: none".to_owned(),
                format!("name: {}", "é".repeat(60)),
                "name: Den".to_owned(),
            ]
            .map(|what| format!("ana|server.update|{what}"))
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
