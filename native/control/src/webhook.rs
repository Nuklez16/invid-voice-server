//! Webhooks (feature `webhook`): names a program outside can post under, each
//! in one channel, with a token that is told once and kept only as a hash.
//! This is their upkeep; webhook_device.rs posts. A webhook has a row in `members` under
//! its own id, because a message's author is a member. That row stays when the
//! webhook is deleted, so its messages keep their author.
use crate::{
    admin::{Actor, Applied, Request, audit, failed, now},
    device::Refused,
    pass::RESERVED,
    permissions::{Access, Permission, read_access},
    structure::name_text,
};
use aws_lc_rs::digest::{SHA256, digest};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::collections::HashMap;

/// The longest name, in UTF-16 units.
const LONGEST: usize = 80;
/// Webhooks one channel, and the whole server, may have.
const EACH: i64 = 15;
const TOTAL: i64 = 500;
/// The highest id a webhook or a bot may have. Past 2^53 - 1 a number is not the same
/// in every application, and 2^53 - 1 itself is kept free for the server.
const LAST: i64 = (1 << 53) - 2;

pub(super) fn handles(op: &str) -> bool {
    changes(op) || op == "webhook.list"
}

/// The requests that change something, which each person may only make so often.
pub(super) fn changes(op: &str) -> bool {
    matches!(
        op,
        "webhook.create" | "webhook.update" | "webhook.delete" | "webhook.token"
    )
}

/// A new token, and what is kept of it.
pub(super) fn new_token() -> Result<(String, String), Refused> {
    let token = crate::store::token(32).map_err(failed)?;
    let hash = hashed(&token);
    Ok((token, hash))
}

/// The hash of a token, as it is kept: SHA-256 in hexadecimal.
pub(super) fn hashed(token: &str) -> String {
    (digest(&SHA256, token.as_bytes()).as_ref().iter())
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `webhook.check`: whether `hash` is that of the webhook's token. An id that
/// is no webhook's takes the same steps as a wrong token, and says the same.
pub(super) fn check(tx: &Transaction<'_>, record: &Value) -> Result<bool, Refused> {
    let kept: Option<String> = tx
        .prepare_cached("SELECT token_hash FROM webhooks WHERE id=?1 AND deleted_at IS NULL")
        .and_then(|mut s| {
            s.query_row([record["webhookId"].as_i64().unwrap_or(0)], |r| r.get(0))
                .optional()
        })
        .map_err(failed)?;
    Ok(matches(kept.as_deref(), &record["hash"]))
}

/// Whether `given` is the hash kept, in the same time also when none is.
pub(super) fn matches(kept: Option<&str>, given: &Value) -> bool {
    let nobody = "0".repeat(64);
    let known = kept.filter(|hash| hash.len() == nobody.len());
    let given = given.as_str().unwrap_or("");
    let same = crate::password::same(given.as_bytes(), known.unwrap_or(&nobody).as_bytes());
    same & known.is_some()
}

/// Which channels the person asking can see: all of them for the panel.
struct Sight(Option<Access>);

impl Sight {
    fn of(tx: &Transaction<'_>, request: &Request) -> Result<Self, Refused> {
        if request.panel {
            return Ok(Self(None));
        }
        let me = i64::try_from(request.actor).map_err(failed)?;
        read_access(tx, me).map(Some).map(Self).map_err(failed)
    }

    fn sees(&mut self, channel: &str) -> bool {
        self.0.as_mut().is_none_or(|access| {
            (access.channel(channel)).is_some_and(|grants| grants.contains(Permission::View))
        })
    }

    /// Whoever may not write in a channel gets no token that can.
    fn writes(&mut self, channel: &str, name: &str) -> Result<(), Refused> {
        let may = self.0.as_mut().is_none_or(|access| {
            (access.channel(channel)).is_some_and(|grants| grants.contains(Permission::Send))
        });
        match may {
            true => Ok(()),
            false => Err((
                "forbidden",
                format!(
                    "You can't send messages in {name}, so you can't make a webhook post there."
                ),
            )),
        }
    }
}

struct Webhook {
    id: i64,
    name: String,
    channel: String,
    /// The channel's name.
    place: String,
}

/// The webhook a request names, in a channel the person asking can see.
fn named(tx: &Transaction<'_>, sight: &mut Sight, id: &Value) -> Result<Webhook, Refused> {
    let gone = || ("not_found", "That webhook no longer exists.".to_owned());
    let id = id
        .as_u64()
        .and_then(|id| i64::try_from(id).ok())
        .ok_or_else(gone)?;
    tx.query_row(
        "SELECT w.id,w.name,w.channel_id,c.name FROM webhooks w JOIN channels c ON c.id=w.channel_id
        WHERE w.id=?1 AND w.deleted_at IS NULL",
        [id],
        |r| {
            Ok(Webhook {
                id: r.get(0)?,
                name: r.get(1)?,
                channel: r.get(2)?,
                place: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(failed)?
    .filter(|webhook| sight.sees(&webhook.channel))
    .ok_or_else(gone)
}

/// The channel a webhook is to post in, by id and name: a text channel, or a
/// voice channel for its chat, that the person asking can write in, with room
/// for one more webhook.
fn place(tx: &Transaction<'_>, sight: &mut Sight, id: &Value) -> Result<(String, String), Refused> {
    let gone = || ("not_found", "That channel no longer exists.".to_owned());
    let id = id
        .as_str()
        .filter(|id| sight.sees(id))
        .ok_or_else(gone)?
        .to_owned();
    let (name, kind): (String, String) = tx
        .query_row("SELECT name,kind FROM channels WHERE id=?1", [&id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(failed)?
        .ok_or_else(gone)?;
    if kind == "thread" {
        return Err((
            "invalid",
            "A thread can't have webhooks. Make one for its channel.".into(),
        ));
    }
    sight.writes(&id, &name)?;
    let here: i64 = tx
        .query_row(
            "SELECT count(*) FROM webhooks WHERE channel_id=?1 AND deleted_at IS NULL",
            [&id],
            |r| r.get(0),
        )
        .map_err(failed)?;
    if here >= EACH {
        return Err((
            "limit",
            format!("A channel can have up to {EACH} webhooks. Delete one first."),
        ));
    }
    Ok((id, name))
}

/// Webhooks as applications are told of them, oldest first: all that are not
/// deleted, or `only` one.
fn list(tx: &Transaction<'_>, sight: &mut Sight, only: Option<i64>) -> Result<Vec<Value>, Refused> {
    let found: Vec<(String, Value)> = tx
        .prepare_cached(
            "SELECT w.id,w.name,w.avatar,w.channel_id,w.creator,COALESCE(m.username,''),w.created_at,w.last_used
            FROM webhooks w LEFT JOIN members m ON m.id=w.creator
            WHERE w.deleted_at IS NULL AND (?1 IS NULL OR w.id=?1) ORDER BY w.id",
        )
        .and_then(|mut s| {
            s.query_map([only], |r| {
                let channel: String = r.get(3)?;
                let webhook = json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,
                    "avatar":r.get::<_,Option<String>>(2)?,"channelId":channel,
                    "creator":{"id":r.get::<_,i64>(4)?,"username":r.get::<_,String>(5)?},
                    "createdAt":r.get::<_,i64>(6)?,"lastUsed":r.get::<_,Option<i64>>(7)?});
                Ok((channel, webhook))
            })?
            .collect()
        })
        .map_err(failed)?;
    let mut webhooks = Vec::new();
    // Whether a post in each channel can be sealed now.
    let device = crate::webhook_device::keys(tx)?;
    let mut ready: HashMap<String, bool> = HashMap::new();
    for (channel, mut webhook) in found {
        if sight.sees(&channel) {
            if !ready.contains_key(&channel) {
                let key = match &device {
                    Some(device) => crate::webhook_device::newest(tx, device, &channel)?,
                    None => None,
                };
                ready.insert(channel.clone(), key.is_some());
            }
            webhook["ready"] = ready[&channel].into();
            webhooks.push(webhook);
        }
    }
    Ok(webhooks)
}

/// Puts the webhook as it is now in the reply.
fn answer(
    tx: &Transaction<'_>,
    sight: &mut Sight,
    id: i64,
    out: &mut Applied,
) -> Result<(), Refused> {
    let webhook = list(tx, sight, Some(id))?.pop();
    out.reply.insert("webhook".into(), webhook.into());
    Ok(())
}

/// The id of the next webhook or bot: they are numbered together. Rows in
/// `members` are never removed, so no id is used twice.
pub(super) fn next_id(tx: &Transaction<'_>) -> Result<i64, Refused> {
    let first = i64::try_from(RESERVED).map_err(failed)?;
    let id: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(id)+1,?1) FROM members WHERE id>=?1",
            [first],
            |r| r.get(0),
        )
        .map_err(failed)?;
    if id > LAST {
        return Err((
            "limit",
            "This server has made every webhook and bot it can number.".into(),
        ));
    }
    Ok(id)
}

fn create(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    sight: &mut Sight,
    out: &mut Applied,
) -> Result<(), Refused> {
    let record = &request.record;
    let name = name_text(&record["name"], LONGEST, "A webhook's name")?;
    let (channel, place) = place(tx, sight, &record["channelId"])?;
    let total: i64 = tx
        .query_row(
            "SELECT count(*) FROM webhooks WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )
        .map_err(failed)?;
    if total >= TOTAL {
        return Err((
            "limit",
            format!("This server can have up to {TOTAL} webhooks at once."),
        ));
    }
    let id = next_id(tx)?;
    let (at, (token, hash)) = (now(), new_token()?);
    tx.execute(
        "INSERT INTO members (id,username,first_seen,last_seen,left_at,kind) VALUES (?1,?2,?3,?3,?3,'webhook')",
        params![id, name, at],
    )
    .map_err(failed)?;
    tx.execute(
        "INSERT INTO webhooks (id,channel_id,name,token_hash,creator,created_at) VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            id,
            channel,
            name,
            hash,
            i64::try_from(request.actor).map_err(failed)?,
            at
        ],
    )
    .map_err(failed)?;
    // The token itself stays out of the audit log: whoever holds it can post.
    audit(tx, actor, "webhook.create", &format!("{name} in {place}"))?;
    crate::webhook_device::arrived(tx, request, &channel, out)?;
    out.reply.insert("token".into(), token.into());
    answer(tx, sight, id, out)
}

/// Changes a webhook's name, its channel or both; what is left out stays.
fn update(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    sight: &mut Sight,
    out: &mut Applied,
) -> Result<(), Refused> {
    let record = &request.record;
    let webhook = named(tx, sight, &record["webhookId"])?;
    let name = (record.get("name"))
        .map(|name| name_text(name, LONGEST, "A webhook's name"))
        .transpose()?;
    let channel = record.get("channelId");
    if name.is_none() && channel.is_none() {
        return Err(("invalid", "Say what to change: a name or a channel.".into()));
    }
    let mut changed = Vec::new();
    if let Some(name) = name.filter(|name| *name != webhook.name) {
        for sql in [
            "UPDATE webhooks SET name=?1 WHERE id=?2",
            // What its messages are shown under where they carry no name.
            "UPDATE members SET username=?1 WHERE id=?2",
        ] {
            tx.execute(sql, params![name, webhook.id]).map_err(failed)?;
        }
        changed.push(format!("renamed to {name}"));
    }
    if let Some(channel) = channel.filter(|id| **id != webhook.channel) {
        let (channel, place) = place(tx, sight, channel)?;
        tx.execute(
            "UPDATE webhooks SET channel_id=?1 WHERE id=?2",
            params![channel, webhook.id],
        )
        .map_err(failed)?;
        crate::webhook_device::departed(tx, &webhook.channel, out)?;
        crate::webhook_device::arrived(tx, request, &channel, out)?;
        changed.push(format!("moved to {place}"));
    }
    if !changed.is_empty() {
        let detail = format!("{}: {}", webhook.name, changed.join(", "));
        audit(tx, actor, "webhook.update", &detail)?;
    }
    answer(tx, sight, webhook.id, out)
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageWebhooks)?;
    let record = &request.record;
    let mut sight = Sight::of(tx, request)?;
    match record["op"].as_str() {
        Some("webhook.create") => create(tx, actor, request, &mut sight, out),
        Some("webhook.update") => update(tx, actor, request, &mut sight, out),
        Some("webhook.delete") => {
            let webhook = named(tx, &mut sight, &record["webhookId"])?;
            tx.execute(
                "UPDATE webhooks SET deleted_at=?1,token_hash='' WHERE id=?2",
                params![now(), webhook.id],
            )
            .map_err(failed)?;
            crate::webhook_device::departed(tx, &webhook.channel, out)?;
            let detail = format!("{} in {}", webhook.name, webhook.place);
            audit(tx, actor, "webhook.delete", &detail)
        }
        // A new token, which ends the one before it.
        Some("webhook.token") => {
            let webhook = named(tx, &mut sight, &record["webhookId"])?;
            sight.writes(&webhook.channel, &webhook.place)?;
            let (token, hash) = new_token()?;
            tx.execute(
                "UPDATE webhooks SET token_hash=?1 WHERE id=?2",
                params![hash, webhook.id],
            )
            .map_err(failed)?;
            let detail = format!("{} in {}", webhook.name, webhook.place);
            audit(tx, actor, "webhook.token", &detail)?;
            out.reply.insert("token".into(), token.into());
            answer(tx, &mut sight, webhook.id, out)
        }
        _ => {
            let webhooks = list(tx, &mut sight, None)?;
            out.reply.insert("webhooks".into(), webhooks.into());
            let port = crate::integrations::port(tx).map_err(failed)?;
            out.reply.insert("integrationsPort".into(), port.into());
            Ok(())
        }
    }
}

/// A channel is being deleted, and its webhooks with it. Its text epochs, and
/// every wrap of them, went with the channel, so there is nothing to rekey.
pub(super) fn channel_deleted(tx: &Transaction<'_>, channel: &str) -> Result<(), Refused> {
    tx.execute(
        "UPDATE webhooks SET deleted_at=?1,token_hash='' WHERE channel_id=?2 AND deleted_at IS NULL",
        params![now(), channel],
    )
    .map_err(failed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::tests::{Done, ask, audited, server};
    use crate::messages::State;
    use rusqlite::Connection;

    const FIRST: i64 = 1 << 52;

    fn did(db: &mut Connection, who: i64, record: Value) -> Result<Done, Refused> {
        ask(db, &mut State::default(), who, record)
    }

    fn channel(db: &Connection, name: &str) -> String {
        db.query_row("SELECT id FROM channels WHERE name=?1", [name], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn make(db: &mut Connection, who: i64, name: &str, place: &str) -> Result<Done, Refused> {
        let record = json!({"op":"webhook.create","name":name,"channelId":place});
        did(db, who, record)
    }

    fn listed(db: &mut Connection, who: i64) -> Result<Value, Refused> {
        did(db, who, json!({"op":"webhook.list"})).map(|done| done.reply["webhooks"].clone())
    }

    /// Lets ben (2) and eve (5) manage webhooks, and hides Gaming from them.
    fn allow_mods(db: &Connection) -> (String, String) {
        let (lobby, gaming) = (channel(db, "Lobby"), channel(db, "Gaming"));
        db.execute_batch("UPDATE roles SET permissions='[\"webhook.manage\"]' WHERE id='mods'")
            .unwrap();
        db.execute(
            "INSERT INTO channel_overrides (channel_id,target,allow,deny) VALUES (?1,'everyone','[]','[\"channel.view\"]')",
            [&gaming],
        )
        .unwrap();
        (lobby, gaming)
    }

    #[test]
    fn a_webhook_is_made_changed_and_deleted_and_its_token_told_once() {
        let (dir, mut db) = server();
        let (lobby, gaming) = (channel(&db, "Lobby"), channel(&db, "Gaming"));
        let made = make(&mut db, 1, " Git\u{202e}Hub\n", &lobby).unwrap();
        assert!(made.everyone.is_empty());
        let (webhook, token) = (made.reply["webhook"].clone(), made.reply["token"].clone());
        assert_eq!(
            webhook,
            json!({"id":FIRST,"name":"GitHub","avatar":null,"channelId":lobby,
                "creator":{"id":1,"username":"ana"},"createdAt":webhook["createdAt"],
                "lastUsed":null,"ready":false})
        );
        assert_eq!(token.as_str().unwrap().len(), 43);
        assert_eq!(listed(&mut db, 1).unwrap(), json!([webhook]));
        let hash = |db: &Connection| -> String {
            db.query_row("SELECT token_hash FROM webhooks", [], |r| r.get(0))
                .unwrap()
        };
        let kept = hash(&db);
        assert!(kept.len() == 64 && kept != token.as_str().unwrap());
        let again = did(&mut db, 1, json!({"op":"webhook.token","webhookId":FIRST})).unwrap();
        assert_eq!(again.reply["webhook"], webhook);
        assert!(again.reply["token"] != token && hash(&db) != kept);

        let change = |db: &mut Connection, change: Value| {
            let mut record = change;
            record["op"] = "webhook.update".into();
            record["webhookId"] = FIRST.into();
            did(db, 1, record).map(|done| done.reply["webhook"].clone())
        };
        let moved = change(&mut db, json!({"name":"CI","channelId":gaming})).unwrap();
        assert_eq!(
            (&moved["name"], &moved["channelId"]),
            (&json!("CI"), &json!(gaming))
        );
        let author: String = db
            .query_row("SELECT username FROM members WHERE id=?1", [FIRST], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(author, "CI");
        // Nothing new is nothing to write down.
        assert_eq!(
            change(&mut db, json!({"name":"CI","channelId":gaming})),
            Ok(moved)
        );
        for bad in [
            json!({}),
            json!({"name":null}),
            json!({"name":"  "}),
            json!({"name":"n".repeat(81)}),
        ] {
            assert_eq!(
                change(&mut db, bad.clone()).unwrap_err().0,
                "invalid",
                "{bad}"
            );
        }
        // Refused for one part, nothing of it is done.
        let nowhere = change(&mut db, json!({"name":"No","channelId":"ch_none"}));
        assert_eq!(nowhere.unwrap_err().0, "not_found");
        assert_eq!(listed(&mut db, 1).unwrap()[0]["name"], "CI");

        did(&mut db, 1, json!({"op":"webhook.delete","webhookId":FIRST})).unwrap();
        assert_eq!(listed(&mut db, 1).unwrap(), json!([]));
        // No token matches it any more.
        assert_eq!(hash(&db), "");
        for op in ["webhook.delete", "webhook.token", "webhook.update"] {
            let gone = did(&mut db, 1, json!({"op":op,"webhookId":FIRST,"name":"x"}));
            assert_eq!(gone.unwrap_err().0, "not_found", "{op}");
        }
        // Its author stays, so the next one gets another id.
        let next = make(&mut db, 1, "Next", &lobby).unwrap();
        assert_eq!(next.reply["webhook"]["id"], FIRST + 1);
        assert_eq!(
            audited(&db),
            [
                "ana|webhook.create|GitHub in Lobby",
                "ana|webhook.token|GitHub in Lobby",
                "ana|webhook.update|GitHub: renamed to CI, moved to Gaming",
                "ana|webhook.delete|CI in Gaming",
                "ana|webhook.create|Next in Lobby",
            ]
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_token_is_good_for_its_own_webhook_until_it_is_replaced() {
        let (dir, mut db) = server();
        let lobby = channel(&db, "Lobby");
        let mut made = |name: &str| {
            let done = make(&mut db, 1, name, &lobby).unwrap();
            done.reply["token"].as_str().unwrap().to_owned()
        };
        let (one, two) = (made("One"), made("Two"));
        let good = |db: &mut Connection, id: Value, hash: String| {
            let tx = db.transaction().unwrap();
            check(&tx, &json!({"webhookId":id,"hash":hash})).unwrap()
        };
        assert!(good(&mut db, FIRST.into(), hashed(&one)));
        assert!(good(&mut db, (FIRST + 1).into(), hashed(&two)));
        for (id, hash) in [
            (json!(FIRST), hashed(&two)),
            (json!(FIRST), one.clone()),
            (json!(FIRST), String::new()),
            (json!(FIRST + 2), hashed(&one)),
            (json!(FIRST + 2), "0".repeat(64)),
            (json!(0), hashed(&one)),
            (json!(null), "0".repeat(64)),
        ] {
            assert!(!good(&mut db, id, hash));
        }
        let new = did(&mut db, 1, json!({"op":"webhook.token","webhookId":FIRST})).unwrap();
        let new = hashed(new.reply["token"].as_str().unwrap());
        assert!(!good(&mut db, FIRST.into(), hashed(&one)));
        assert!(good(&mut db, FIRST.into(), new.clone()));
        did(&mut db, 1, json!({"op":"webhook.delete","webhookId":FIRST})).unwrap();
        for hash in [new, String::new()] {
            assert!(!good(&mut db, FIRST.into(), hash));
        }
        // Nobody asks for it over a connection.
        assert!(!handles("webhook.check"));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn it_takes_the_permission_and_a_channel_one_can_see() {
        let (dir, mut db) = server();
        let lobby = channel(&db, "Lobby");
        // Nobody but an Admin until a role is given it.
        assert_eq!(make(&mut db, 2, "No", &lobby).unwrap_err().0, "forbidden");
        assert_eq!(listed(&mut db, 2).unwrap_err().0, "forbidden");
        let (lobby, gaming) = allow_mods(&db);
        let hidden = make(&mut db, 1, "Hidden", &gaming).unwrap().reply["webhook"]["id"].clone();
        assert_eq!(make(&mut db, 2, "No", &gaming).unwrap_err().0, "not_found");
        let shown = make(&mut db, 2, "Shown", &lobby).unwrap().reply["webhook"].clone();
        // Someone else's too, but only where they can see it.
        assert_eq!(listed(&mut db, 5).unwrap(), json!([shown]));
        assert_eq!(listed(&mut db, 1).unwrap().as_array().unwrap().len(), 2);
        for op in ["webhook.delete", "webhook.token", "webhook.update"] {
            let record = json!({"op":op,"webhookId":hidden,"name":"x"});
            assert_eq!(did(&mut db, 5, record).unwrap_err().0, "not_found", "{op}");
        }
        let away = json!({"op":"webhook.update","webhookId":shown["id"],"channelId":gaming});
        assert_eq!(did(&mut db, 5, away).unwrap_err().0, "not_found");
        // Not in a thread, nor for an account that is no webhook.
        db.execute(
            "INSERT INTO channels (id,name,kind,position,parent_id,created_at,bitrate) VALUES ('th_1','Talk','thread',0,?1,0,64000)",
            [&lobby],
        )
        .unwrap();
        assert_eq!(make(&mut db, 1, "No", "th_1").unwrap_err().0, "invalid");
        let into = json!({"op":"webhook.update","webhookId":shown["id"],"channelId":"th_1"});
        assert_eq!(did(&mut db, 1, into).unwrap_err().0, "invalid");
        for id in [json!(1), json!("1"), json!(-1), json!(0.5), Value::Null] {
            let record = json!({"op":"webhook.delete","webhookId":id});
            assert_eq!(did(&mut db, 1, record).unwrap_err().0, "not_found");
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn it_takes_the_right_to_write_in_the_channel_as_well() {
        let (dir, mut db) = server();
        let (lobby, gaming) = allow_mods(&db);
        // Gaming becomes a channel the moderators can read and not write in.
        db.execute(
            "UPDATE channel_overrides SET deny='[\"text.send\"]' WHERE channel_id=?1",
            [&gaming],
        )
        .unwrap();
        let there = make(&mut db, 1, "News", &gaming).unwrap().reply["webhook"].clone();
        let here = make(&mut db, 2, "Chat", &lobby).unwrap().reply["webhook"].clone();
        let (there, here) = (&there["id"], &here["id"]);
        assert_eq!(make(&mut db, 2, "No", &gaming).unwrap_err().0, "forbidden");
        for refused in [
            json!({"op":"webhook.update","webhookId":here,"channelId":gaming}),
            json!({"op":"webhook.token","webhookId":there}),
        ] {
            assert_eq!(did(&mut db, 2, refused).unwrap_err().0, "forbidden");
        }
        assert_eq!(listed(&mut db, 2).unwrap()[1]["channelId"], json!(lobby));
        // What gives nobody a way to post there needs no more than before.
        for allowed in [
            json!({"op":"webhook.update","webhookId":there,"name":"Old news"}),
            json!({"op":"webhook.update","webhookId":there,"channelId":lobby}),
            json!({"op":"webhook.token","webhookId":there}),
            json!({"op":"webhook.delete","webhookId":there}),
        ] {
            did(&mut db, 2, allowed).unwrap();
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ids_end_before_numbers_stop_being_exact() {
        let (dir, mut db) = server();
        let lobby = channel(&db, "Lobby");
        db.execute(
            "INSERT INTO members (id,username,first_seen,last_seen,kind) VALUES (?1,'w',0,0,'webhook')",
            [LAST - 1],
        )
        .unwrap();
        let made = make(&mut db, 1, "Last", &lobby).unwrap();
        assert_eq!(made.reply["webhook"]["id"], LAST);
        assert_eq!(make(&mut db, 1, "More", &lobby).unwrap_err().0, "limit");
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_channel_takes_fifteen_and_deleting_it_deletes_them() {
        let (dir, mut db) = server();
        let (lobby, gaming) = (channel(&db, "Lobby"), channel(&db, "Gaming"));
        for n in 0..EACH {
            make(&mut db, 1, &format!("Hook {n}"), &gaming).unwrap();
        }
        assert_eq!(make(&mut db, 1, "More", &gaming).unwrap_err().0, "limit");
        let other = make(&mut db, 1, "Other", &lobby).unwrap().reply["webhook"].clone();
        let into = json!({"op":"webhook.update","webhookId":other["id"],"channelId":gaming});
        assert_eq!(did(&mut db, 1, into).unwrap_err().0, "limit");
        // One less is room for one more.
        did(&mut db, 1, json!({"op":"webhook.delete","webhookId":FIRST})).unwrap();
        make(&mut db, 1, "More", &gaming).unwrap();
        did(
            &mut db,
            1,
            json!({"op":"channel.delete","channelId":gaming}),
        )
        .unwrap();
        assert_eq!(listed(&mut db, 1).unwrap(), json!([other]));
        let kept: i64 = db
            .query_row(
                "SELECT count(*) FROM webhooks WHERE deleted_at IS NOT NULL AND token_hash=''",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, EACH + 1);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_server_has_a_most_as_well() {
        let (dir, mut db) = server();
        let lobby = channel(&db, "Lobby");
        for id in FIRST..FIRST + TOTAL {
            db.execute(
                "INSERT INTO members (id,username,first_seen,last_seen,kind) VALUES (?1,'w',0,0,'webhook')",
                [id],
            )
            .unwrap();
            db.execute(
                "INSERT INTO webhooks (id,channel_id,name,token_hash,creator,created_at) VALUES (?1,'ch_other','w','',1,0)",
                [id],
            )
            .unwrap();
        }
        assert_eq!(make(&mut db, 1, "More", &lobby).unwrap_err().0, "limit");
        db.execute("UPDATE webhooks SET deleted_at=1 WHERE id=?1", [FIRST])
            .unwrap();
        make(&mut db, 1, "More", &lobby).unwrap();
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_webhook_is_nobody_to_moderate_list_or_make_keys_for() {
        let (dir, mut db) = server();
        let lobby = channel(&db, "Lobby");
        db.execute(
            "INSERT INTO text_epochs (channel_id,epoch,sender,created_at,header) VALUES (?1,1,'',0,'{}')",
            [&lobby],
        )
        .unwrap();
        let readers = |db: &mut Connection| {
            let tx = db.transaction().unwrap();
            crate::keys::readers(&tx).unwrap()
        };
        let before = readers(&mut db);
        assert_eq!(
            before,
            HashMap::from([(lobby.clone(), "1,2,3,4,5,".into())])
        );
        make(&mut db, 1, "GitHub", &lobby).unwrap();
        assert_eq!(readers(&mut db), before);

        for record in [
            json!({"op":"member.roles","roleIds":["mods"]}),
            json!({"op":"member.admin","admin":true}),
            json!({"op":"nickname.set","name":"Bot"}),
            json!({"op":"member.poke"}),
        ] {
            let mut record = record;
            record["userId"] = FIRST.into();
            assert_eq!(
                did(&mut db, 1, record.clone()).unwrap_err(),
                ("invalid", crate::admin::WEBHOOK.to_owned()),
                "{record}"
            );
        }
        let members = did(&mut db, 1, json!({"op":"member.list"})).unwrap();
        assert_eq!(members.reply["members"].as_array().unwrap().len(), 5);
        assert_eq!(crate::panel_data::members(&db, &[]).unwrap().len(), 5);
        let tx = db.transaction().unwrap();
        assert_eq!(crate::admin::known(&tx, FIRST).unwrap(), None);
        // Never signed in, and still not someone inactive; the panel sees
        // and deletes webhooks, but makes none.
        tx.execute("UPDATE members SET last_seen=1,left_at=1", [])
            .unwrap();
        let panel = |record: Value| {
            let request = Request {
                actor: 0,
                actor_name: "panel".into(),
                panel: true,
                record,
                online: Vec::new(),
                device: String::new(),
                devices: Vec::new(),
                kicked: Vec::new(),
                storage: false,
                generations: HashMap::new(),
            };
            crate::admin::apply(&tx, &mut State::default(), &request).map(|done| done.reply)
        };
        let idle = panel(json!({"op":"members.inactive","days":7})).unwrap();
        assert_eq!(idle["count"], 5);
        let shown = panel(json!({"op":"webhook.list"})).unwrap();
        assert_eq!(shown["webhooks"][0]["id"], FIRST);
        let made = panel(json!({"op":"webhook.create","name":"No","channelId":lobby}));
        assert_eq!(made.unwrap_err().0, "invalid");
        panel(json!({"op":"webhook.delete","webhookId":FIRST})).unwrap();
        drop(tx);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
