//! Bots (feature `bot`): programs that take part as members of this server
//! alone. A bot signs in with a token, which is told once and kept only as a
//! hash, registers a device and holds its own text keys like anyone's; the
//! server holds none for it. Its row in `members` has its id, one of the
//! server's own as a webhook's is. That row stays when the bot is deleted, so
//! its messages keep their author.
use crate::{
    admin::{Actor, Applied, Request, audit, failed, known, now},
    device::{Refused, snapshot},
    pass::{Identity, RESERVED},
    permissions::{Permission, read_access},
    structure::name_text,
    webhook::{matches, new_token, next_id},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};

/// The longest name, in UTF-16 units: as long as an account's.
const LONGEST: usize = 64;
/// Bots the server may have. Each sign-in is compared with all their tokens.
const TOTAL: i64 = 50;
/// Devices one bot may have registered.
pub(super) const DEVICES: i64 = 2;

/// The members `m` whose sight of a channel counts: a webhook sees nothing,
/// nor does a bot that was deleted.
pub(super) const READS: &str =
    "m.kind!='webhook' AND NOT (m.kind='bot' AND m.left_server_at IS NOT NULL)";

/// Whether someone signed in, or in the member list, is a bot. No account has
/// an id this high, and webhooks, which do, are neither.
pub(super) fn is(user: u64) -> bool {
    user >= RESERVED
}

pub(super) fn handles(op: &str) -> bool {
    changes(op) || op == "bot.list"
}

/// The requests that change something, which each person may only make so often.
pub(super) fn changes(op: &str) -> bool {
    matches!(op, "bot.create" | "bot.update" | "bot.delete" | "bot.token")
}

/// What no bot may ask for, whatever its roles: to manage bots or webhooks,
/// which would outlive its own token, to become an Admin with a key, or to
/// leave, which deleting it does.
pub(super) fn barred(op: &str) -> bool {
    handles(op) || crate::webhook::handles(op) || matches!(op, "key.redeem" | "member.leave")
}

/// Why a bot's sessions end, as it is told in `closing`.
#[derive(Clone, Copy)]
pub(super) enum End {
    Deleted,
    Token,
}

/// What a change to a bot means for its sessions.
pub(super) enum Change {
    Renamed(u64, String),
    Ended(u64, End),
}

/// `bot.check`: the bot whose token has `hash`, if there is one. It is
/// compared with every bot's, so the time says nothing about any of them.
pub(super) fn check(tx: &Transaction<'_>, record: &Value) -> Result<Value, Refused> {
    let bots: Vec<(String, Value)> = tx
        .prepare_cached("SELECT token_hash,id,name,avatar FROM bots WHERE deleted_at IS NULL")
        .and_then(|mut s| {
            s.query_map([], |r| {
                let bot = json!({"id":r.get::<_,i64>(1)?,"name":r.get::<_,String>(2)?,
                    "avatar":r.get::<_,Option<String>>(3)?});
                Ok((r.get(0)?, bot))
            })?
            .collect()
        })
        .map_err(failed)?;
    let mut found = Value::Null;
    for (hash, bot) in bots {
        if matches(Some(&hash), &record["hash"]) {
            found = bot;
        }
    }
    Ok(found)
}

/// Who `bot.check` found.
pub(super) fn identity(found: &Value) -> Option<Identity> {
    Some(Identity {
        id: found["id"].as_u64()?,
        username: found["name"].as_str()?.to_owned(),
        avatar: found["avatar"].as_str().map(str::to_owned),
    })
}

/// The name of a bot that is not deleted, for its sign-in.
pub(super) fn name(tx: &Transaction<'_>, id: i64) -> rusqlite::Result<Option<String>> {
    tx.prepare_cached("SELECT name FROM bots WHERE id=?1 AND deleted_at IS NULL")?
        .query_row([id], |r| r.get(0))
        .optional()
}

/// The bot a request names, by id and name, if the person asking may manage
/// it. Whoever has its token has its roles, so those must be below theirs, as
/// for a kick; one without roles is anyone's who may manage bots.
fn named(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
) -> Result<(i64, String), Refused> {
    let gone = || ("not_found", "That bot no longer exists.".to_owned());
    let id = request.record["botId"]
        .as_u64()
        .and_then(|id| i64::try_from(id).ok())
        .ok_or_else(gone)?;
    let name = name(tx, id).map_err(failed)?.ok_or_else(gone)?;
    let rank = read_access(tx, id).map_err(failed)?.highest();
    if !actor.admin && rank > 0 && rank >= actor.highest {
        return Err((
            "forbidden",
            format!("{name}'s role is as high as yours or higher."),
        ));
    }
    Ok((id, name))
}

/// Bots as applications are told of them, oldest first: all that are not
/// deleted, or `only` one.
fn list(tx: &Transaction<'_>, only: Option<i64>) -> Result<Vec<Value>, Refused> {
    tx.prepare_cached(
        "SELECT b.id,b.name,b.avatar,b.creator,COALESCE(m.username,''),b.created_at
        FROM bots b LEFT JOIN members m ON m.id=b.creator
        WHERE b.deleted_at IS NULL AND (?1 IS NULL OR b.id=?1) ORDER BY b.id",
    )
    .and_then(|mut s| {
        s.query_map([only], |r| {
            Ok(json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,
                "avatar":r.get::<_,Option<String>>(2)?,
                "creator":{"id":r.get::<_,i64>(3)?,"username":r.get::<_,String>(4)?},
                "createdAt":r.get::<_,i64>(5)?}))
        })?
        .collect()
    })
    .map_err(failed)
}

/// Puts the bot as it is now in the reply.
fn answer(tx: &Transaction<'_>, id: i64, out: &mut Applied) -> Result<(), Refused> {
    out.reply
        .insert("bot".into(), list(tx, Some(id))?.pop().into());
    Ok(())
}

fn create(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let name = name_text(&request.record["name"], LONGEST, "A bot's name")?;
    let total: i64 = tx
        .query_row(
            "SELECT count(*) FROM bots WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .map_err(failed)?;
    if total >= TOTAL {
        return Err((
            "limit",
            format!("This server can have up to {TOTAL} bots. Delete one first."),
        ));
    }
    let (id, at, (token, hash)) = (next_id(tx)?, now(), new_token()?);
    tx.execute(
        "INSERT INTO members (id,username,first_seen,last_seen,left_at,kind) VALUES (?1,?2,?3,?3,?3,'bot')",
        params![id, name, at],
    )
    .map_err(failed)?;
    tx.execute(
        "INSERT INTO bots (id,name,token_hash,creator,created_at) VALUES (?1,?2,?3,?4,?5)",
        params![
            id,
            name,
            hash,
            i64::try_from(request.actor).map_err(failed)?,
            at
        ],
    )
    .map_err(failed)?;
    // The token itself stays out of the audit log: whoever holds it is the bot.
    audit(tx, actor, "bot.create", &name)?;
    // In the member list from now on. No key is remade: it has no device yet,
    // and asks for the keys there are when it registers one, as anyone does.
    out.everyone.extend(known(tx, id)?);
    out.reply.insert("token".into(), token.into());
    answer(tx, id, out)
}

fn rename(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let (id, old) = named(tx, actor, request)?;
    let name = name_text(&request.record["name"], LONGEST, "A bot's name")?;
    if name != old {
        for sql in [
            "UPDATE bots SET name=?1 WHERE id=?2",
            "UPDATE members SET username=?1 WHERE id=?2",
        ] {
            tx.execute(sql, params![name, id]).map_err(failed)?;
        }
        audit(
            tx,
            actor,
            "bot.update",
            &format!("{old}: renamed to {name}"),
        )?;
        out.everyone.extend(known(tx, id)?);
        let user = u64::try_from(id).map_err(failed)?;
        if request.online.contains(&user) {
            // Its own `me` says so too.
            out.states.insert(user, snapshot(tx, id).map_err(failed)?);
        }
        out.bot = Some(Change::Renamed(user, name));
    }
    answer(tx, id, out)
}

/// Everything that let it take part goes; its messages and their author stay.
fn delete(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let (id, name) = named(tx, actor, request)?;
    let at = now();
    tx.execute(
        "UPDATE bots SET deleted_at=?1,token_hash='' WHERE id=?2",
        params![at, id],
    )
    .map_err(failed)?;
    // Without `invite::leaving`, so invites it made stop working with it.
    for sql in [
        "DELETE FROM member_roles WHERE member_id=?1",
        "DELETE FROM epoch_wraps WHERE device_id IN (SELECT device_id FROM devices WHERE user_id=?1)",
    ] {
        tx.execute(sql, [id]).map_err(failed)?;
    }
    let devices = tx
        .execute("DELETE FROM devices WHERE user_id=?1", [id])
        .map_err(failed)?;
    tx.execute(
        "UPDATE members SET left_server_at=?1,left_at=?1 WHERE id=?2",
        params![at, id],
    )
    .map_err(failed)?;
    audit(tx, actor, "bot.delete", &name)?;
    out.everyone
        .push(json!({"event":"member.forgotten","userId":id}));
    if devices > 0 {
        let devices = crate::device::bundles(tx).map_err(failed)?;
        out.everyone
            .push(json!({"event":"devices","devices":devices}));
        // It may have held the key of any channel. Without a device, of none.
        out.rekey = Some(None);
    }
    out.bot = Some(Change::Ended(
        u64::try_from(id).map_err(failed)?,
        End::Deleted,
    ));
    Ok(())
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageServer)?;
    match request.record["op"].as_str() {
        Some("bot.create") => create(tx, actor, request, out),
        Some("bot.update") => rename(tx, actor, request, out),
        Some("bot.delete") => delete(tx, actor, request, out),
        // A new token, which ends the one before it and what it signed in.
        // The bot's devices stay: it goes on with the keys it has.
        Some("bot.token") => {
            let (id, name) = named(tx, actor, request)?;
            let (token, hash) = new_token()?;
            tx.execute(
                "UPDATE bots SET token_hash=?1 WHERE id=?2",
                params![hash, id],
            )
            .map_err(failed)?;
            audit(tx, actor, "bot.token", &name)?;
            out.bot = Some(Change::Ended(
                u64::try_from(id).map_err(failed)?,
                End::Token,
            ));
            out.reply.insert("token".into(), token.into());
            answer(tx, id, out)
        }
        _ => {
            out.reply.insert("bots".into(), list(tx, None)?.into());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::BOT;
    use crate::admin::tests::{Done, ask, audited, server};
    use crate::messages::State;
    use rusqlite::Connection;

    const FIRST: i64 = 1 << 52;

    fn did(db: &mut Connection, who: i64, record: Value) -> Result<Done, Refused> {
        ask(db, &mut State::default(), who, record)
    }

    fn make(db: &mut Connection, who: i64, name: &str) -> Result<Done, Refused> {
        did(db, who, json!({"op":"bot.create","name":name}))
    }

    fn about(db: &mut Connection, who: i64, op: &str) -> Result<Done, Refused> {
        did(db, who, json!({"op":op,"botId":FIRST,"name":"Other"}))
    }

    /// Who a token belongs to, as a sign-in asks.
    fn found(db: &mut Connection, token: &Value) -> Option<Identity> {
        let hash = crate::webhook::hashed(token.as_str().unwrap());
        let tx = db.transaction().unwrap();
        identity(&check(&tx, &json!({"hash":hash})).unwrap())
    }

    /// Lets ben (2) and eve (5) manage the server, and with it bots.
    fn allow_mods(db: &Connection) {
        db.execute_batch(
            "UPDATE roles SET permissions='[\"server.manage\",\"role.manage\",\"webhook.manage\"]' WHERE id='mods'",
        )
        .unwrap();
    }

    fn give(db: &mut Connection, who: i64, roles: &[&str]) -> Result<Done, Refused> {
        did(
            db,
            who,
            json!({"op":"member.roles","userId":FIRST,"roleIds":roles}),
        )
    }

    #[test]
    fn a_bot_is_made_renamed_and_deleted_and_its_token_told_once() {
        let (dir, mut db) = server();
        let made = make(&mut db, 1, " Help\u{202e}er\n").unwrap();
        let (bot, token) = (made.reply["bot"].clone(), made.reply["token"].clone());
        assert_eq!(
            bot,
            json!({"id":FIRST,"name":"Helper","avatar":null,"creator":{"id":1,"username":"ana"},
                "createdAt":bot["createdAt"]})
        );
        assert_eq!(token.as_str().unwrap().len(), 43);
        assert_eq!(made.everyone[0]["event"], "member.known");
        assert_eq!(made.everyone[0]["member"]["kind"], "bot");
        let who = found(&mut db, &token).unwrap();
        assert_eq!((who.id, who.username.as_str()), (FIRST as u64, "Helper"));
        assert!(found(&mut db, &json!("x".repeat(43))).is_none());

        let renamed = about(&mut db, 1, "bot.update").unwrap();
        assert_eq!(renamed.reply["bot"]["name"], "Other");
        assert!(!renamed.reply.contains_key("token"));
        assert_eq!(renamed.everyone[0]["member"]["name"], "Other");
        let again = about(&mut db, 1, "bot.token").unwrap().reply["token"].clone();
        assert!(found(&mut db, &token).is_none() && found(&mut db, &again).is_some());

        give(&mut db, 1, &["mods"]).unwrap();
        let gone = about(&mut db, 1, "bot.delete").unwrap();
        assert_eq!(
            gone.everyone,
            [json!({"event":"member.forgotten","userId":FIRST})]
        );
        assert!(found(&mut db, &again).is_none());
        for op in ["bot.update", "bot.token", "bot.delete"] {
            assert_eq!(about(&mut db, 1, op).unwrap_err().0, "not_found");
        }
        assert_eq!(give(&mut db, 1, &[]).unwrap_err().0, "not_found");
        let left: (String, i64) = db
            .query_row(
                "SELECT username,(SELECT count(*) FROM member_roles WHERE member_id=m.id) FROM members m WHERE kind='bot'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(left, ("Other".to_owned(), 0));
        // Its number is not used again, by a webhook either.
        assert_eq!(
            make(&mut db, 1, "Next").unwrap().reply["bot"]["id"],
            FIRST + 1
        );
        let log = audited(&db);
        assert_eq!(
            log.iter()
                .filter(|l| l.contains("|bot."))
                .collect::<Vec<_>>(),
            [
                "ana|bot.create|Helper",
                "ana|bot.update|Helper: renamed to Other",
                "ana|bot.token|Other",
                "ana|bot.delete|Other",
                "ana|bot.create|Next"
            ]
        );
        for secret in [&token, &again] {
            assert!(!log.iter().any(|l| l.contains(secret.as_str().unwrap())));
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bot_is_managed_by_those_above_it_with_the_permission() {
        let (dir, mut db) = server();
        for name in [json!(null), json!(""), json!(" \n"), json!("n".repeat(65))] {
            let refused = did(&mut db, 1, json!({"op":"bot.create","name":name}));
            assert_eq!(refused.unwrap_err().0, "invalid");
        }
        assert_eq!(make(&mut db, 2, "No").unwrap_err().0, "forbidden");
        allow_mods(&db);
        make(&mut db, 2, "Helper").unwrap();
        // One without roles is anyone's who may manage bots.
        for op in ["bot.update", "bot.token"] {
            about(&mut db, 5, op).unwrap();
        }
        // Its token would make them as high as it is.
        for role in ["mods", "admin"] {
            give(&mut db, 1, &[role]).unwrap();
            for op in ["bot.update", "bot.token", "bot.delete"] {
                assert_eq!(about(&mut db, 2, op).unwrap_err().0, "forbidden");
            }
        }
        about(&mut db, 1, "bot.token").unwrap();
        for n in 1..TOTAL {
            make(&mut db, 1, &format!("Bot {n}")).unwrap();
        }
        assert_eq!(make(&mut db, 1, "More").unwrap_err().0, "limit");
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bot_is_barred_from_what_its_roles_would_allow() {
        let (dir, mut db) = server();
        make(&mut db, 1, "Helper").unwrap();
        give(&mut db, 1, &["admin"]).unwrap();
        for op in [
            "bot.create",
            "bot.list",
            "bot.update",
            "bot.delete",
            "bot.token",
            "webhook.create",
            "webhook.list",
            "webhook.update",
            "webhook.delete",
            "webhook.token",
            "key.redeem",
            "member.leave",
        ] {
            assert_eq!(
                about(&mut db, FIRST, op).unwrap_err(),
                ("forbidden", "A bot can't do that.".to_owned()),
                "{op}"
            );
        }
        // What its roles are for, it does.
        did(
            &mut db,
            FIRST,
            json!({"op":"nickname.set","userId":3,"name":"Cyan"}),
        )
        .unwrap();
        // None of these is for a bot.
        let refused = did(
            &mut db,
            1,
            json!({"op":"nickname.set","userId":FIRST,"name":"x"}),
        );
        assert_eq!(refused.unwrap_err(), ("invalid", BOT.to_owned()));
        let refused = did(&mut db, FIRST, json!({"op":"nickname.set","name":"x"}));
        assert_eq!(refused.unwrap_err().0, "invalid");
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
