//! Bots (feature `bot`): programs that take part as members of this server
//! alone. A bot signs in with a token, which is told once and kept only as a
//! hash, registers a device and holds its own text keys like anyone's; the
//! server holds none for it. Its row in `members` has its id, one of the
//! server's own as a webhook's is. That row stays when the bot is deleted, so
//! its messages keep their author.
use crate::{
    admin::{Actor, Applied, Request, audit, failed, known, now},
    device::{Refused, snapshot},
    messages::ANTI_SPAM,
    pass::{Identity, RESERVED},
    permissions::{Beyond, Permission, Policy, read_access},
    structure::name_text,
    webhook::{matches, new_token, next_id},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, hash_map::Entry};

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

/// Who did something, as the audit log says it: a bot is marked as one.
pub(super) fn label(user: u64, name: &str) -> String {
    match is(user) {
        true => format!("{name} (bot)"),
        false => name.to_owned(),
    }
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

/// What each bot whose token works may do that whoever was told the token may
/// not, by the bot's id.
pub(super) type Standing = HashMap<i64, Beyond>;

/// The requests that can change who may do what, or who stands above whom, so
/// that a token may end with them. A ban and `members.prune` see to it themselves.
pub(super) fn moves_rights(op: &str) -> bool {
    matches!(
        op,
        "member.roles"
            | "member.admin"
            | "member.leave"
            | "key.redeem"
            | "channel.create"
            | "channel.permissions"
            | "role.create"
            | "role.update"
            | "role.delete"
            | "role.reorder"
    )
}

/// The bots whose tokens work: id, name and who was told the token.
fn tokens(tx: &Transaction<'_>) -> Result<Vec<(i64, String, i64)>, Refused> {
    tx.prepare_cached(
        "SELECT id,name,token_by FROM bots WHERE deleted_at IS NULL AND token_hash!='' ORDER BY id",
    )
    .and_then(|mut s| {
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
    })
    .map_err(failed)
}

/// What each of the bots may do beyond whoever was told its token, and which
/// of those people may manage the server.
fn measure(
    tx: &Transaction<'_>,
    bots: &[(i64, String, i64)],
) -> Result<(Standing, HashSet<i64>), Refused> {
    let (mut standing, mut managers) = (Standing::new(), HashSet::new());
    if bots.is_empty() {
        return Ok((standing, managers));
    }
    let policy = Policy::of_channels(tx).map_err(failed)?;
    let mut holders = HashMap::new();
    for (id, _, by) in bots {
        let holder = match holders.entry(*by) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => new.insert(policy.access(*by).map_err(failed)?),
        };
        if holder.server().contains(Permission::ManageServer) {
            managers.insert(*by);
        }
        let mut bot = policy.access(*id).map_err(failed)?;
        standing.insert(*id, bot.beyond(holder));
    }
    Ok((standing, managers))
}

/// Asked before anything that changes who may do what, for `settle` after it.
pub(super) fn standing(tx: &Transaction<'_>) -> Result<Standing, Refused> {
    Ok(measure(tx, &tokens(tx)?)?.0)
}

/// Whoever was told a bot's token may have kept it, and can act as the bot. So
/// a token stops working once that person may no longer manage the server, or
/// once the bot may do something they may not that it could not before, or
/// comes to stand as high as they do, unless they brought that about themselves (`actor`). The bot stays, and
/// needs a new token. Gives those whose token ended, by id and name.
pub(super) fn settle(
    tx: &Transaction<'_>,
    before: &Standing,
    actor: Option<i64>,
    who: &str,
) -> Result<Vec<(u64, String)>, Refused> {
    let mut ended = Vec::new();
    let bots = tokens(tx)?;
    let (after, managers) = measure(tx, &bots)?;
    let nothing = Beyond::default();
    for (id, name, by) in bots {
        let here = tx
            .prepare_cached(
                "SELECT 1 FROM members WHERE id=?1 AND left_server_at IS NULL
                AND id NOT IN (SELECT member_id FROM bans)",
            )
            .and_then(|mut s| s.exists([by]))
            .map_err(failed)?;
        let manages = here && managers.contains(&by);
        let gained =
            (after.get(&id)).is_some_and(|now| now.grew(before.get(&id).unwrap_or(&nothing)));
        let why = match (manages, gained && actor != Some(by)) {
            (false, _) => "whoever had it may no longer manage the server",
            (_, true) => "the bot may now do more than whoever had it",
            _ => continue,
        };
        tx.execute("UPDATE bots SET token_hash='' WHERE id=?1", [id])
            .map_err(failed)?;
        tx.execute(
            "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,'bot.token',?3)",
            params![now(), who, format!("{name}: stopped working, as {why}")],
        )
        .map_err(failed)?;
        ended.push((u64::try_from(id).map_err(failed)?, name));
    }
    Ok(ended)
}

/// The bots whose tokens ended, as a reply names them.
pub(super) fn need_tokens(ended: &[(u64, String)]) -> Value {
    (ended.iter())
        .map(|(id, name)| json!({"id":id,"name":name}))
        .collect()
}

/// Whether someone who asks for a bot's token may do all that the bot may:
/// as with a role's permissions, one can only pass on what one holds.
fn holds_all(tx: &Transaction<'_>, actor: i64, id: i64, name: &str) -> Result<(), Refused> {
    let policy = Policy::of_channels(tx).map_err(failed)?;
    let mut bot = policy.access(id).map_err(failed)?;
    let mut person = policy.access(actor).map_err(failed)?;
    match bot.beyond(&mut person).nothing() {
        true => Ok(()),
        false => Err((
            "forbidden",
            format!(
                "{name} may do things here that you may not, or see channels that you can't, so you can't have its token."
            ),
        )),
    }
}

/// The name of a bot whose token still has `hash`.
pub(super) fn signed_in(
    tx: &Transaction<'_>,
    id: i64,
    hash: Option<&str>,
) -> rusqlite::Result<Option<String>> {
    let found: Option<(String, String)> = tx
        .prepare_cached("SELECT name,token_hash FROM bots WHERE id=?1 AND deleted_at IS NULL")?
        .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(found
        .filter(|(_, kept)| matches(Some(kept), &json!(hash)))
        .map(|(name, _)| name))
}

/// The name of a bot that is not deleted.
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
    below(tx, actor, id, &name)?;
    Ok((id, name))
}

/// Refuses someone whose roles are not above a bot's.
pub(super) fn below(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    id: i64,
    name: &str,
) -> Result<(), Refused> {
    let rank = read_access(tx, id).map_err(failed)?.highest();
    if !actor.admin && rank > 0 && rank >= actor.highest {
        return Err((
            "forbidden",
            format!("{name}'s role is as high as yours or higher."),
        ));
    }
    Ok(())
}

/// Bots as applications are told of them, oldest first: all that are not
/// deleted, or `only` one.
fn list(tx: &Transaction<'_>, request: &Request, only: Option<i64>) -> Result<Vec<Value>, Refused> {
    let mut bots: Vec<Value> = tx
        .prepare_cached(
            "SELECT b.id,b.name,b.avatar,b.creator,COALESCE(m.username,''),b.created_at,
            b.token_by,COALESCE(t.username,''),b.token_hash=''
        FROM bots b LEFT JOIN members m ON m.id=b.creator LEFT JOIN members t ON t.id=b.token_by
        WHERE b.deleted_at IS NULL AND (?1 IS NULL OR b.id=?1) ORDER BY b.id",
        )
        .and_then(|mut s| {
            s.query_map([only], |r| {
                Ok(json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,
                "avatar":r.get::<_,Option<String>>(2)?,
                "creator":{"id":r.get::<_,i64>(3)?,"username":r.get::<_,String>(4)?},
                "createdAt":r.get::<_,i64>(5)?,
                "tokenBy":{"id":r.get::<_,i64>(6)?,"username":r.get::<_,String>(7)?},
                "needsToken":r.get::<_,bool>(8)?}))
            })?
            .collect()
        })
        .map_err(failed)?;
    for bot in &mut bots {
        let devices: Vec<Value> = tx
            .prepare_cached(
                "SELECT device_id,created_at,last_seen FROM devices WHERE user_id=?1 ORDER BY created_at,device_id",
            )
            .and_then(|mut s| {
                s.query_map([bot["id"].as_i64()], |r| {
                    let id: String = r.get(0)?;
                    let connected = request.devices.iter().any(|(device, _)| *device == id);
                    Ok(json!({"id":id,"createdAt":r.get::<_,i64>(1)?,
                        "lastSeen":r.get::<_,i64>(2)?,"connected":connected}))
                })?
                .collect()
            })
            .map_err(failed)?;
        bot["devices"] = devices.into();
    }
    Ok(bots)
}

/// Puts the bot as it is now in the reply.
fn answer(
    tx: &Transaction<'_>,
    request: &Request,
    id: i64,
    out: &mut Applied,
) -> Result<(), Refused> {
    out.reply
        .insert("bot".into(), list(tx, request, Some(id))?.pop().into());
    Ok(())
}

/// A bot's name as asked for, unless it would pass for someone else: what
/// acts by itself in the audit log, or a member or another bot.
fn free_name(tx: &Transaction<'_>, value: &Value, own: Option<i64>) -> Result<String, Refused> {
    let name = name_text(value, LONGEST, "A bot's name")?;
    let plain = name.to_lowercase();
    let mut taken = [
        crate::panel::ACTOR,
        crate::afk::ACTOR,
        ANTI_SPAM,
        "server",
        "system",
    ]
    .iter()
    .any(|actor| actor.to_lowercase() == plain);
    let mut names = tx
        .prepare_cached(
            "SELECT m.username FROM members m WHERE m.kind!='webhook' AND m.left_server_at IS NULL AND m.id IS NOT ?1
            UNION ALL SELECT n.name FROM nicknames n JOIN members m ON m.id=n.user_id WHERE m.left_server_at IS NULL",
        )
        .map_err(failed)?;
    let mut rows = names.query([own]).map_err(failed)?;
    while let Some(row) = rows.next().map_err(failed)? {
        taken |= row.get::<_, String>(0).map_err(failed)?.to_lowercase() == plain;
    }
    match taken {
        true => Err((
            "invalid",
            format!("{name} is taken by someone here. Give the bot another name."),
        )),
        false => Ok(name),
    }
}

fn create(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let name = free_name(tx, &request.record["name"], None)?;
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
        "INSERT INTO bots (id,name,token_hash,creator,token_by,created_at) VALUES (?1,?2,?3,?4,?4,?5)",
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
    answer(tx, request, id, out)
}

fn rename(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let (id, old) = named(tx, actor, request)?;
    let name = free_name(tx, &request.record["name"], Some(id))?;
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
        out.bots.push(Change::Renamed(user, name));
    }
    answer(tx, request, id, out)
}

/// Takes away a bot's devices and the keys wrapped for them.
fn forget_devices(tx: &Transaction<'_>, id: i64, out: &mut Applied) -> Result<(), Refused> {
    tx.execute(
        "DELETE FROM epoch_wraps WHERE device_id IN (SELECT device_id FROM devices WHERE user_id=?1)",
        [id],
    )
    .map_err(failed)?;
    let devices = tx
        .execute("DELETE FROM devices WHERE user_id=?1", [id])
        .map_err(failed)?;
    if devices > 0 {
        // It may have held the key of any channel. Without a device, of none.
        out.rekey = Some(None);
        tell_devices(tx, out)?;
    }
    Ok(())
}

/// Everyone's devices, for everyone. Also once a token ends: a device that was
/// registered with it just before is not told by a session that is gone.
pub(super) fn tell_devices(tx: &Transaction<'_>, out: &mut Applied) -> Result<(), Refused> {
    let devices = crate::device::bundles(tx).map_err(failed)?;
    out.everyone
        .push(json!({"event":"devices","devices":devices}));
    Ok(())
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
    tx.execute("DELETE FROM member_roles WHERE member_id=?1", [id])
        .map_err(failed)?;
    tx.execute(
        "UPDATE members SET left_server_at=?1,left_at=?1 WHERE id=?2",
        params![at, id],
    )
    .map_err(failed)?;
    audit(tx, actor, "bot.delete", &name)?;
    out.everyone
        .push(json!({"event":"member.forgotten","userId":id}));
    forget_devices(tx, id, out)?;
    out.bots.push(Change::Ended(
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
        // The bot's devices stay, and it goes on with the keys it has, unless
        // they are to go too: whoever had the old one may have made one.
        Some("bot.token") => {
            let (id, name) = named(tx, actor, request)?;
            let by = i64::try_from(request.actor).map_err(failed)?;
            holds_all(tx, by, id, &name)?;
            let (token, hash) = new_token()?;
            tx.execute(
                "UPDATE bots SET token_hash=?1,token_by=?2 WHERE id=?3",
                params![hash, by, id],
            )
            .map_err(failed)?;
            let remove = match &request.record["removeDevices"] {
                Value::Null => false,
                Value::Bool(remove) => *remove,
                _ => return Err(("invalid", "removeDevices is true or false.".into())),
            };
            let what = if remove { ": devices removed" } else { "" };
            audit(tx, actor, "bot.token", &format!("{name}{what}"))?;
            if remove {
                forget_devices(tx, id, out)?;
            }
            tell_devices(tx, out)?;
            out.bots.push(Change::Ended(
                u64::try_from(id).map_err(failed)?,
                End::Token,
            ));
            out.reply.insert("token".into(), token.into());
            answer(tx, request, id, out)?;
            // The old token's sessions end with this.
            for device in (out.reply["bot"]["devices"].as_array_mut())
                .into_iter()
                .flatten()
            {
                device["connected"] = false.into();
            }
            Ok(())
        }
        _ => {
            out.reply
                .insert("bots".into(), list(tx, request, None)?.into());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::BOT;
    use crate::admin::tests::{Done, ask, audited, from_panel, server};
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
                "createdAt":bot["createdAt"],"tokenBy":{"id":1,"username":"ana"},"needsToken":false,"devices":[]})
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

    /// Ben is a Chief, who may manage the server and roles, above the Mods,
    /// who may ban and whom eve is one of.
    fn chiefs(db: &Connection) {
        db.execute_batch(
            "INSERT INTO roles (id,name,permissions,position) VALUES
            ('chiefs','Chiefs','[\"server.manage\",\"role.manage\"]',2);
            UPDATE roles SET permissions='[\"member.ban\"]' WHERE id='mods';
            UPDATE roles SET position=3 WHERE id='admin';
            DELETE FROM member_roles WHERE member_id=2;
            INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (2,'chiefs',0,'test');",
        )
        .unwrap();
    }

    fn lobby(db: &Connection) -> String {
        db.query_row("SELECT id FROM channels WHERE name='Lobby'", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn permit(db: &mut Connection, target: &str, allow: &[&str], deny: &[&str]) -> Done {
        let record = json!({"op":"channel.permissions","channelId":lobby(db),"target":target,
            "allow":allow,"deny":deny});
        did(db, 1, record).unwrap()
    }

    fn allow(db: &mut Connection, role: &str, keys: &[&str]) -> Done {
        did(
            db,
            1,
            json!({"op":"role.update","roleId":role,"permissions":keys}),
        )
        .unwrap()
    }

    fn token(done: &Done) -> Value {
        done.reply["token"].clone()
    }

    #[test]
    fn a_new_token_is_for_someone_who_holds_all_the_bot_does() {
        let (dir, mut db) = server();
        chiefs(&db);
        make(&mut db, 1, "Helper").unwrap();
        give(&mut db, 1, &["mods"]).unwrap();
        // Below ben, but it may ban and he may not.
        assert_eq!(about(&mut db, 2, "bot.token").unwrap_err().0, "forbidden");
        about(&mut db, 2, "bot.update").unwrap();
        let all = ["server.manage", "role.manage", "member.ban"];
        allow(&mut db, "chiefs", &all);
        about(&mut db, 2, "bot.token").unwrap();
        // It sees a channel that he doesn't.
        permit(&mut db, "everyone", &[], &["channel.view"]);
        permit(&mut db, "mods", &["channel.view"], &[]);
        assert_eq!(about(&mut db, 2, "bot.token").unwrap_err().0, "forbidden");
        permit(&mut db, "chiefs", &["channel.view"], &[]);
        about(&mut db, 2, "bot.token").unwrap();
        about(&mut db, 2, "bot.delete").unwrap();
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_channel_opened_to_a_bot_counts_though_it_may_view_others_already() {
        let (dir, mut db) = server();
        chiefs(&db);
        let old = token(&make(&mut db, 2, "Helper").unwrap());
        // It may view channels as a rule, which its token's holder may not,
        // but for this one.
        db.execute_batch("UPDATE roles SET permissions='[]' WHERE id='everyone'")
            .unwrap();
        db.execute_batch("UPDATE roles SET permissions='[\"channel.view\"]' WHERE id='mods'")
            .unwrap();
        permit(&mut db, "mods", &[], &["channel.view"]);
        db.execute(
            "INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (?1,'mods',0,'test')",
            [FIRST],
        )
        .unwrap();
        let done = permit(&mut db, "mods", &[], &[]);
        assert!(done.reply.contains_key("botsNeedToken"));
        assert!(found(&mut db, &old).is_none());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_token_ends_when_the_bot_gets_more_than_whoever_had_it_told() {
        let told = json!([{"id":FIRST,"name":"Helper"}]);
        type Change = fn(&mut Connection) -> Done;
        let raised: [(&str, Change); 5] = [
            ("a role", |db| give(db, 1, &["mods"]).unwrap()),
            ("Admin", |db| {
                let record = json!({"op":"member.admin","userId":FIRST,"admin":true});
                did(db, 1, record).unwrap()
            }),
            ("a permission", |db| {
                allow(db, "mods", &[]);
                assert!(
                    !give(db, 1, &["mods"])
                        .unwrap()
                        .reply
                        .contains_key("botsNeedToken")
                );
                allow(db, "mods", &["member.kick"])
            }),
            ("a channel", |db| {
                allow(db, "mods", &[]);
                give(db, 1, &["mods"]).unwrap();
                permit(db, "mods", &["channel.view"], &[]);
                permit(db, "everyone", &[], &["channel.view"])
            }),
            ("its maker's demotion", |db| {
                did(
                    db,
                    1,
                    json!({"op":"member.roles","userId":2,"roleIds":["mods"]}),
                )
                .unwrap()
            }),
        ];
        for (what, change) in raised {
            let (dir, mut db) = server();
            chiefs(&db);
            let old = token(&make(&mut db, 2, "Helper").unwrap());
            assert!(found(&mut db, &old).is_some());
            let done = change(&mut db);
            assert_eq!(done.reply.get("botsNeedToken"), Some(&told), "{what}");
            assert!(found(&mut db, &old).is_none(), "{what}");
            let noted = audited(&db);
            assert!(
                noted
                    .iter()
                    .any(|l| l.starts_with("ana|bot.token|Helper: ")),
                "{noted:?}"
            );
            // Said once, and an Admin's token stays whatever the bot gets.
            let new = token(&about(&mut db, 1, "bot.token").unwrap());
            for roles in [&[][..], &["admin"], &["mods"]] {
                let done = give(&mut db, 1, roles).unwrap();
                assert!(!done.reply.contains_key("botsNeedToken"), "{what}");
            }
            assert!(found(&mut db, &new).is_some(), "{what}");
            drop(db);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_token_stays_when_nothing_was_gained_or_its_holder_gave_it() {
        let (dir, mut db) = server();
        chiefs(&db);
        let old = token(&make(&mut db, 2, "Helper").unwrap());
        // Ben gives it a role himself, which he may.
        give(&mut db, 2, &["mods"]).unwrap();
        // What else changes gives it nothing more.
        did(
            &mut db,
            1,
            json!({"op":"channel.create","name":"New","kind":"text"}),
        )
        .unwrap();
        did(&mut db, 1, json!({"op":"role.create","name":"Other"})).unwrap();
        permit(&mut db, "everyone", &[], &["channel.view"]);
        give(&mut db, 1, &["mods"]).unwrap();
        assert!(found(&mut db, &old).is_some());
        // Leaving the server is losing the right to manage it.
        let left = did(&mut db, 2, json!({"op":"member.leave"})).unwrap();
        assert!(left.reply.contains_key("botsNeedToken"));
        assert!(found(&mut db, &old).is_none());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn registered(db: &Connection, id: &str, user: i64) {
        db.execute(
            "INSERT INTO devices (device_id,user_id,bundle,created_at,last_seen) VALUES (?1,?2,'{}',5,6)",
            params![id, user],
        )
        .unwrap();
    }

    #[test]
    fn a_bots_devices_are_listed_and_can_go_with_its_token() {
        let (dir, mut db) = server();
        chiefs(&db);
        make(&mut db, 2, "Helper").unwrap();
        registered(&db, "one", FIRST);
        registered(&db, "mine", 2);
        let listed = |done: Done| done.reply["bots"][0].clone();
        let list = did(&mut db, 2, json!({"op":"bot.list"})).unwrap();
        let bot = listed(list);
        assert_eq!(
            bot["devices"],
            json!([{"id":"one","createdAt":5,"lastSeen":6,"connected":false}])
        );
        assert_eq!(bot["tokenBy"], json!({"id":2,"username":"ben"}));
        assert_eq!(bot["needsToken"], false);
        // Whoever may not make a token for it may not take a device from it.
        let remove = json!({"op":"device.remove","deviceId":"one"});
        give(&mut db, 1, &["admin"]).unwrap();
        assert_eq!(did(&mut db, 2, remove.clone()).unwrap_err().0, "forbidden");
        assert_eq!(did(&mut db, 5, remove.clone()).unwrap_err().0, "forbidden");
        give(&mut db, 1, &[]).unwrap();
        did(&mut db, 2, remove).unwrap();
        registered(&db, "two", FIRST);
        let kept = about(&mut db, 1, "bot.token").unwrap();
        assert_eq!(kept.reply["bot"]["devices"][0]["id"], "two");
        let record = json!({"op":"bot.token","botId":FIRST,"removeDevices":true});
        let gone = did(&mut db, 1, record).unwrap();
        assert_eq!(gone.reply["bot"]["devices"], json!([]));
        assert_eq!(gone.everyone.last().unwrap()["event"], "devices");
        let left: String = db
            .query_row("SELECT group_concat(device_id) FROM devices", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(left, "mine");
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bot_has_no_name_that_passes_for_someone_else() {
        let (dir, mut db) = server();
        for name in [
            "panel",
            " PANEL\n",
            "Anti-Spam",
            "afk timeout",
            "Ana",
            "b\u{202e}en",
        ] {
            assert_eq!(make(&mut db, 1, name).unwrap_err().0, "invalid", "{name}");
        }
        make(&mut db, 1, "Helper").unwrap();
        assert_eq!(make(&mut db, 1, "HELPER").unwrap_err().0, "invalid");
        let rename = |db: &mut Connection, name: &str| {
            did(db, 1, json!({"op":"bot.update","botId":FIRST,"name":name}))
        };
        assert_eq!(rename(&mut db, "Panel").unwrap_err().0, "invalid");
        rename(&mut db, "helper").unwrap();
        // The log says that it was a bot.
        give(&mut db, 1, &["admin"]).unwrap();
        let record = json!({"op":"nickname.set","userId":3,"name":"Cyan"});
        did(&mut db, FIRST, record).unwrap();
        assert!(
            audited(&db)
                .last()
                .unwrap()
                .starts_with("helper (bot)|nickname.set|")
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Whether Ben's token for the bot still works after `change`, which is
    /// made once `ready` has been, and what the reply said of it.
    fn lives(ready: fn(&mut Connection), change: fn(&mut Connection) -> Done) -> bool {
        let (dir, mut db) = server();
        chiefs(&db);
        let old = token(&make(&mut db, 2, "Helper").unwrap());
        ready(&mut db);
        assert!(found(&mut db, &old).is_some());
        let done = change(&mut db);
        let lives = found(&mut db, &old).is_some();
        assert_eq!(done.reply.contains_key("botsNeedToken"), !lives);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
        lives
    }

    fn sql(db: &Connection, text: &str) {
        db.execute_batch(text).unwrap();
    }

    #[test]
    fn a_bot_that_comes_to_stand_as_high_as_its_tokens_holder_ends_the_token() {
        let nothing_more = |db: &mut Connection| {
            sql(
                db,
                "UPDATE roles SET position=4 WHERE id='admin';
                INSERT INTO roles (id,name,permissions,position) VALUES ('tops','Tops','[]',3);
                UPDATE roles SET permissions='[]' WHERE id='mods'",
            );
            give(db, 2, &["mods"]).unwrap();
        };
        assert!(!lives(nothing_more, |db| give(db, 1, &["tops"]).unwrap()));
        assert!(!lives(nothing_more, |db| give(db, 1, &["chiefs"]).unwrap()));
        assert!(!lives(nothing_more, |db| {
            let order = json!({"op":"role.reorder","roleIds":["chiefs","mods","tops"]});
            did(db, 1, order).unwrap()
        }));
        // The two others may be moved about.
        assert!(lives(nothing_more, |db| {
            let order = json!({"op":"role.reorder","roleIds":["mods","tops","chiefs"]});
            did(db, 1, order).unwrap()
        }));
        // Ben keeps his permissions, through a role below the bot's.
        assert!(!lives(
            |db| {
                sql(
                    db,
                    "UPDATE roles SET position=position+1 WHERE position>0;
                    INSERT INTO roles (id,name,permissions,position)
                    SELECT 'low','Low',permissions,1 FROM roles WHERE id='chiefs';
                    UPDATE roles SET permissions='[]' WHERE id='mods'",
                );
                give(db, 2, &["mods"]).unwrap();
            },
            |db| {
                let record = json!({"op":"member.roles","userId":2,"roleIds":["low"]});
                did(db, 1, record).unwrap()
            }
        ));
    }

    /// Cy may only manage channels, and has hidden one from all but the bot's role.
    fn hide(db: &mut Connection) -> Done {
        sql(
            db,
            "INSERT INTO roles (id,name,permissions,position) VALUES ('keepers','Keepers','[\"channel.manage\"]',9);
            INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (3,'keepers',0,'test');",
        );
        permit(db, "mods", &["channel.view"], &[]);
        let record = json!({"op":"channel.permissions","channelId":lobby(db),"target":"everyone",
            "allow":[],"deny":["channel.view"]});
        did(db, 3, record).unwrap()
    }

    #[test]
    fn a_hidden_channel_ends_a_token_unless_its_holder_manages_channels() {
        let plain = |db: &mut Connection| {
            sql(db, "UPDATE roles SET permissions='[]' WHERE id='mods'");
            give(db, 2, &["mods"]).unwrap();
        };
        assert!(!lives(plain, |db| {
            let done = hide(db);
            assert_eq!(about(db, 2, "bot.token").unwrap_err().0, "forbidden");
            done
        }));
        assert!(lives(
            |db| {
                sql(
                    db,
                    "UPDATE roles SET permissions='[]' WHERE id='mods';
                    UPDATE roles SET permissions='[\"server.manage\",\"role.manage\",\"channel.manage\"]' WHERE id='chiefs'",
                );
                give(db, 2, &["mods"]).unwrap();
            },
            hide
        ));
    }

    #[test]
    fn whoever_manages_channels_may_have_the_token_of_a_bot_in_a_hidden_one() {
        let (dir, mut db) = server();
        chiefs(&db);
        make(&mut db, 1, "Helper").unwrap();
        sql(&db, "UPDATE roles SET permissions='[]' WHERE id='mods'");
        give(&mut db, 1, &["mods"]).unwrap();
        hide(&mut db);
        assert_eq!(about(&mut db, 2, "bot.token").unwrap_err().0, "forbidden");
        let more = ["server.manage", "role.manage", "channel.manage"];
        allow(&mut db, "chiefs", &more);
        about(&mut db, 2, "bot.token").unwrap();
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_new_channel_ends_no_token() {
        // The bot may view channels, and he may not.
        assert!(lives(
            |db| {
                sql(
                    db,
                    "UPDATE roles SET permissions='[\"text.send\"]' WHERE id='everyone';
                    UPDATE roles SET permissions='[\"channel.view\"]' WHERE id='mods'",
                );
                give(db, 2, &["mods"]).unwrap();
            },
            |db| {
                let record = json!({"op":"channel.create","name":"New","kind":"text"});
                did(db, 1, record).unwrap()
            }
        ));
    }

    #[test]
    fn whatever_raises_a_bot_ends_its_token() {
        // A role that gave him what the bot has is deleted.
        assert!(!lives(
            |db| {
                sql(
                    db,
                    "UPDATE roles SET position=position+1 WHERE position>0;
                    INSERT INTO roles (id,name,permissions,position) VALUES ('extra','Extra','[\"member.ban\"]',1);
                    INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (2,'extra',0,'test')",
                );
                give(db, 2, &["mods"]).unwrap();
            },
            |db| did(db, 1, json!({"op":"role.delete","roleId":"extra"})).unwrap()
        ));
        // Everyone loses what the bot has through its role.
        assert!(!lives(
            |db| {
                sql(
                    db,
                    "UPDATE roles SET permissions='[\"text.react\"]' WHERE id='mods'",
                );
                give(db, 2, &["mods"]).unwrap();
            },
            |db| allow(db, "everyone", &["channel.view", "text.send"])
        ));
        // From the panel, and as inactive people are removed there.
        assert!(!lives(
            |_| (),
            |db| {
                let roles = json!({"op":"member.roles","userId":FIRST,"roleIds":["mods"]});
                let done = from_panel(db, roles).unwrap();
                let log = audited(db);
                assert!(log.last().unwrap().starts_with("panel|bot.token|Helper: "));
                done
            }
        ));
        assert!(!lives(
            |_| (),
            |db| from_panel(db, json!({"op":"members.prune","days":30})).unwrap()
        ));
    }

    #[test]
    fn every_bot_of_someone_who_is_demoted_needs_a_token() {
        let (dir, mut db) = server();
        chiefs(&db);
        for (who, name) in [(2, "One"), (1, "Mine"), (2, "Two")] {
            make(&mut db, who, name).unwrap();
        }
        let demoted = json!({"op":"member.roles","userId":2,"roleIds":[]});
        let done = did(&mut db, 1, demoted).unwrap();
        assert_eq!(
            done.reply["botsNeedToken"],
            json!([{"id":FIRST,"name":"One"},{"id":FIRST + 2,"name":"Two"}])
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
