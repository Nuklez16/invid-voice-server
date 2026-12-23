//! Nicknames (feature `member.nickname`): what one person is called on this
//! server, beside their account name. Anyone may set their own; someone
//! else's takes `nickname.manage` and a higher role.
use crate::{
    admin::{Actor, Applied, Request, audit, failed, known, member, now},
    device::{Refused, snapshot},
    permissions::{Permission, read_access},
    structure::name_text,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

const LONGEST: usize = 32;
/// Changes one person may make, to any nickname, in a window (ms).
const BURST: usize = 5;
const WINDOW: i64 = 60_000;

/// When each person last changed a nickname.
pub(super) type Recent = HashMap<i64, Vec<i64>>;

pub(super) fn handles(op: &str) -> bool {
    op == "nickname.set"
}

/// Someone's nickname, if they have one.
pub(super) fn of(db: &Connection, id: i64) -> rusqlite::Result<Option<String>> {
    db.prepare_cached("SELECT name FROM nicknames WHERE user_id=?1")?
        .query_row([id], |r| r.get(0))
        .optional()
}

/// The name asked for, or None to remove it.
fn wanted(record: &Value) -> Result<Option<String>, Refused> {
    match record.get("name") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(name)) if name.is_empty() => Ok(None),
        Some(name @ Value::String(_)) => name_text(name, LONGEST, "A nickname").map(Some),
        _ => Err((
            "invalid",
            "A nickname is text, or null to remove it.".into(),
        )),
    }
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    recent: &mut Recent,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let at = now();
    let me = i64::try_from(request.actor).map_err(failed)?;
    let own = json!(request.actor);
    let (target, username) = match &request.record["userId"] {
        Value::Null => member(tx, &own)?,
        id if *id == own => member(tx, id)?,
        id => {
            actor.require(Permission::ManageNicknames)?;
            let (id, name) = member(tx, id)?;
            if !actor.admin && read_access(tx, id).map_err(failed)?.highest() >= actor.highest {
                return Err((
                    "forbidden",
                    format!("{name}'s role is as high as yours or higher."),
                ));
            }
            (id, name)
        }
    };
    let mut stop = |code, message: &str, extra: Value| {
        let extra = extra.as_object().cloned().unwrap_or_else(Map::new);
        out.refusal = Some((code, message.to_owned(), extra));
        Ok(())
    };
    if target == me {
        let until: Option<i64> = tx
            .query_row("SELECT timeout_until FROM members WHERE id=?1", [me], |r| {
                r.get(0)
            })
            .map_err(failed)?;
        if let Some(until) = until.filter(|until| *until > at) {
            return stop(
                "timed_out",
                "You are timed out and can't change your nickname for now.",
                json!({"timeoutUntil":until,"retryAfter":until - at}),
            );
        }
    }
    let name = wanted(&request.record)?;
    if of(tx, target).map_err(failed)? == name {
        return Ok(());
    }
    recent.retain(|_, times| {
        times.retain(|time| at - time < WINDOW);
        !times.is_empty()
    });
    let times = recent.entry(me).or_default();
    if times.len() >= BURST {
        return stop(
            "slow_down",
            "You're changing nicknames too quickly.",
            json!({"retryAfter":times[0] + WINDOW - at}),
        );
    }
    times.push(at);
    match &name {
        Some(name) => tx.execute(
            "INSERT INTO nicknames (user_id,name,set_by,set_at) VALUES (?1,?2,?3,?4)
            ON CONFLICT (user_id) DO UPDATE SET name=excluded.name, set_by=excluded.set_by, set_at=excluded.set_at",
            params![target, name, me, at],
        ),
        None => tx.execute("DELETE FROM nicknames WHERE user_id=?1", [target]),
    }
    .map_err(failed)?;
    if target != me {
        let what = match &name {
            Some(name) => format!("{username}: \"{name}\""),
            None => format!("{username}: removed"),
        };
        audit(tx, actor, "nickname.set", &what)?;
    }
    out.everyone.extend(known(tx, target)?);
    // Their sessions take the new name up for `presence`.
    let user = u64::try_from(target).map_err(failed)?;
    if request.online.contains(&user) {
        out.states
            .insert(user, snapshot(tx, target).map_err(failed)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::tests::{ask, audited, server};
    use crate::messages::State;

    #[test]
    fn a_nickname_is_trimmed_checked_and_removed() {
        let (dir, mut db) = server();
        let mut state = State::default();
        let mut set = |name: Value| {
            // The rate limit has its own test.
            state.nicknames.clear();
            ask(
                &mut db,
                &mut state,
                3,
                json!({"op":"nickname.set","name":name}),
            )
            .map(|done| done.everyone.first().map(|e| e["member"].clone()))
        };
        let shown = set(json!("  Cy the\u{202e} Great ")).unwrap().unwrap();
        assert_eq!(
            (&shown["name"], &shown["nickname"]),
            (&json!("cy"), &json!("Cy the Great"))
        );
        // Control characters and line breaks never reach anyone.
        let shown = set(json!("Cy\n\u{7}!")).unwrap().unwrap();
        assert_eq!(shown["nickname"], "Cy!");
        assert!(set(json!("n".repeat(32))).is_ok());
        assert!(set(json!("\u{1f600}".repeat(16))).is_ok());
        for bad in [
            json!("n".repeat(33)),
            json!("\u{1f600}".repeat(17)),
            json!("  "),
            json!("\n\u{200b}"),
            json!(5),
            json!(["Cy"]),
        ] {
            assert_eq!(set(bad.clone()).unwrap_err().0, "invalid", "{bad}");
        }
        // Removed by null or "", and then left out rather than null.
        for none in [Value::Null, json!("")] {
            set(json!("Cy")).unwrap();
            let shown = set(none.clone()).unwrap().unwrap();
            assert!(shown.get("nickname").is_none(), "{none}");
            // Nothing to change, so nobody is told.
            assert_eq!(set(none).unwrap(), None);
        }
        let missing = ask(&mut db, &mut state, 3, json!({"op":"nickname.set"}));
        assert_eq!(missing.unwrap_err().0, "invalid");
        // Your own is your business: no audit entry.
        assert!(audited(&db).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn someone_elses_takes_the_permission_and_a_higher_role() {
        let (dir, mut db) = server();
        let mut state = State::default();
        let mut set = |who: i64, target: Value, name: Value| {
            state.nicknames.clear();
            let record = json!({"op":"nickname.set","userId":target,"name":name});
            ask(&mut db, &mut state, who, record).map(|_| ())
        };
        // Cy has no such permission, but may name themselves by id.
        assert_eq!(
            set(3, json!(4), json!("Dd")).unwrap_err(),
            ("forbidden", "You don't have permission to do that.".into())
        );
        set(3, json!(3), json!("Cc")).unwrap();
        // Ben (a moderator) may name those below, not equals or an Admin.
        set(2, json!(3), json!("Sea")).unwrap();
        set(2, json!(2), json!("Benny")).unwrap();
        for (above, name) in [(5, "eve"), (1, "ana")] {
            assert_eq!(
                set(2, json!(above), json!("Nope")).unwrap_err(),
                (
                    "forbidden",
                    format!("{name}'s role is as high as yours or higher.")
                )
            );
        }
        // An Admin outranks everyone.
        set(1, json!(2), json!("Benjamin")).unwrap();
        set(1, json!(2), Value::Null).unwrap();
        for unknown in [json!(99), json!("3"), json!(-1), json!(0.5)] {
            assert_eq!(set(1, unknown, json!("Who")).unwrap_err().0, "not_found");
        }
        assert_eq!(
            audited(&db),
            [
                "ben|nickname.set|cy: \"Sea\"",
                "ana|nickname.set|ben: \"Benjamin\"",
                "ana|nickname.set|ben: removed"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn timed_out_people_keep_theirs_and_five_changes_a_minute_is_the_most() {
        let (dir, mut db) = server();
        let mut state = State::default();
        let set = |name: String| json!({"op":"nickname.set","name":name});
        db.execute("UPDATE members SET timeout_until=9e15 WHERE id=3", [])
            .unwrap();
        assert_eq!(
            ask(&mut db, &mut state, 3, set("Cc".into())).unwrap_err().0,
            "timed_out"
        );
        // A moderator can still change it.
        let other = json!({"op":"nickname.set","userId":3,"name":"Cc"});
        ask(&mut db, &mut state, 2, other).unwrap();
        for n in 0..4 {
            ask(&mut db, &mut state, 2, set(format!("Ben {n}"))).unwrap();
        }
        // Naming others and oneself share the allowance; no change costs none.
        ask(&mut db, &mut state, 2, set("Ben 3".into())).unwrap();
        assert_eq!(
            ask(&mut db, &mut state, 2, set("Ben 4".into()))
                .unwrap_err()
                .0,
            "slow_down"
        );
        assert_eq!(of(&db, 2).unwrap().as_deref(), Some("Ben 3"));
        // Each person has their own, and it comes back.
        ask(&mut db, &mut state, 4, set("Dd".into())).unwrap();
        for time in state.nicknames.get_mut(&2).unwrap() {
            *time -= WINDOW;
        }
        ask(&mut db, &mut state, 2, set("Ben 4".into())).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
