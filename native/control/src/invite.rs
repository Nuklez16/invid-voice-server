//! Invite links (feature `invite`). The server keeps a token and what it
//! allows; the app builds the link, since it knows the address it reached
//! and the certificate it pinned. A live invite stands in for the server
//! password at sign-in, and for nothing else.
use crate::{
    admin::{Actor, Applied, Request, audit, failed, now},
    device::Refused,
    permissions::{Permission, Policy, read_access},
    structure::whole,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::collections::HashMap;

/// How long an invite may last, in hours.
const HOURS: [i64; 6] = [1, 6, 12, 24, 168, 720];
const MAX_USES: i64 = 1000;
/// Live invites one person, and the whole server, may have.
const EACH: i64 = 50;
const TOTAL: i64 = 500;
/// The most invites one list gives, live ones first.
const LISTED: i64 = 1000;
/// Revoked and expired invites are forgotten after this long (ms).
const KEPT: i64 = 30 * 24 * 3_600_000;
const HOUR: i64 = 3_600_000;

/// Not revoked, not expired and with uses left at ?1 (ms).
const LIVE: &str = "(i.revoked_at IS NULL AND (i.expires_at IS NULL OR i.expires_at>?1)
    AND (i.max_uses IS NULL OR i.uses<i.max_uses))";
/// Its maker is not among the `paused` makers given as ?2.
const STANDS: &str = "i.creator NOT IN (SELECT value FROM json_each(?2))";

/// The makers whose invites do not count now, and why: `banned`, `left` (the
/// server, or removed as inactive) or `permission` (no `invite.create`). An
/// invite is only as good as its maker's standing, so nothing is written
/// down: it works again once they have it back. `only` looks at one maker.
fn paused(tx: &Transaction<'_>, only: Option<i64>) -> Result<HashMap<i64, &'static str>, Refused> {
    let makers: Vec<(i64, bool, bool)> = tx
        .prepare_cached(
            "SELECT c.creator,EXISTS (SELECT 1 FROM bans b WHERE b.member_id=c.creator),
                EXISTS (SELECT 1 FROM members m WHERE m.id=c.creator AND m.left_server_at IS NULL)
            FROM (SELECT DISTINCT creator FROM invites WHERE ?1 IS NULL OR creator=?1) c",
        )
        .and_then(|mut s| {
            s.query_map([only], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect()
        })
        .map_err(failed)?;
    let policy = Policy::load(tx).map_err(failed)?;
    let mut paused = HashMap::new();
    for (maker, banned, member) in makers {
        let why = if banned {
            "banned"
        } else if !member {
            "left"
        } else if !(policy.access(maker).map_err(failed)?.server())
            .contains(Permission::CreateInvites)
        {
            "permission"
        } else {
            continue;
        };
        paused.insert(maker, why);
    }
    Ok(paused)
}

/// Those makers as `STANDS` takes them.
fn makers(paused: &HashMap<i64, &'static str>) -> String {
    json!(paused.keys().collect::<Vec<_>>()).to_string()
}

pub(super) fn handles(op: &str) -> bool {
    matches!(op, "invite.create" | "invite.list" | "invite.revoke")
}

/// Whether a text could be a token: 16 bytes as URL-safe base64.
pub(super) fn token_like(text: &str) -> bool {
    text.len() == 22
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Invites as applications are told of them, live ones first, then newest first.
fn list(
    tx: &Transaction<'_>,
    creator: Option<i64>,
    token: Option<&str>,
) -> Result<Vec<Value>, Refused> {
    let paused = paused(tx, creator)?;
    tx.prepare_cached(&format!(
        "SELECT i.token,i.creator,COALESCE(m.username,''),i.channel_id,i.created_at,i.expires_at,i.max_uses,i.uses,i.revoked_at IS NOT NULL
        FROM invites i LEFT JOIN members m ON m.id=i.creator
        WHERE (?3 IS NULL OR i.creator=?3) AND (?4 IS NULL OR i.token=?4)
        ORDER BY ({LIVE} AND {STANDS}) DESC,i.created_at DESC,i.rowid DESC LIMIT ?5"
    ))
    .and_then(|mut s| {
        s.query_map(params![now(), makers(&paused), creator, token, LISTED], |r| {
            let maker: i64 = r.get(1)?;
            let mut invite = json!({"token":r.get::<_,String>(0)?,
                "creator":{"id":maker,"username":r.get::<_,String>(2)?},
                "channelId":r.get::<_,Option<String>>(3)?,"createdAt":r.get::<_,i64>(4)?,
                "expiresAt":r.get::<_,Option<i64>>(5)?,"maxUses":r.get::<_,Option<i64>>(6)?,
                "uses":r.get::<_,i64>(7)?,"revoked":r.get::<_,bool>(8)?});
            if let Some(why) = paused.get(&maker) {
                invite["paused"] = (*why).into();
            }
            Ok(invite)
        })?
        .collect()
    })
    .map_err(failed)
}

fn create(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::CreateInvites)?;
    let (record, at) = (&request.record, now());
    let me = i64::try_from(request.actor).map_err(failed)?;
    let channel = match &record["channelId"] {
        Value::Null => None,
        id => {
            let gone = || ("not_found", "That channel no longer exists.".to_owned());
            let id = id.as_str().ok_or_else(gone)?;
            let seen = read_access(tx, me).map_err(failed)?.channel(id);
            if !seen.is_some_and(|grants| grants.contains(Permission::View)) {
                return Err(gone());
            }
            let name: String = tx
                .query_row("SELECT name FROM channels WHERE id=?1", [id], |r| r.get(0))
                .map_err(failed)?;
            Some((id, name))
        }
    };
    let hours = match &record["hours"] {
        Value::Null => None,
        value => {
            let hours = whole(value, 1, 720, "Hours")?;
            if !HOURS.contains(&hours) {
                return Err((
                    "invalid",
                    "An invite lasts 1, 6, 12, 24, 168 or 720 hours, or has no end.".into(),
                ));
            }
            Some(hours)
        }
    };
    let uses = match &record["maxUses"] {
        Value::Null => None,
        value => Some(whole(value, 1, MAX_USES, "The number of uses")?),
    };
    let paused = makers(&paused(tx, None)?);
    let live = |creator: Option<i64>| -> Result<i64, Refused> {
        tx.query_row(
            &format!(
                "SELECT count(*) FROM invites i WHERE {LIVE} AND {STANDS} AND (?3 IS NULL OR i.creator=?3)"
            ),
            params![at, paused, creator],
            |r| r.get(0),
        )
        .map_err(failed)
    };
    if live(Some(me))? >= EACH {
        return Err((
            "limit",
            format!("You can have up to {EACH} invites at once. Revoke one first."),
        ));
    }
    if live(None)? >= TOTAL {
        return Err((
            "limit",
            format!("This server can have up to {TOTAL} invites at once."),
        ));
    }
    let token = crate::store::token(16).map_err(failed)?;
    tx.execute(
        "INSERT INTO invites (token,creator,channel_id,created_at,expires_at,max_uses) VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            token,
            me,
            channel.as_ref().map(|(id, _)| id),
            at,
            hours.map(|hours| at + hours * HOUR),
            uses
        ],
    )
    .map_err(failed)?;
    // The token itself stays out of the audit log: whoever holds it can use it.
    let detail = format!(
        "{}, {}, {}",
        channel.map_or("the server".into(), |(_, name)| name),
        hours.map_or("no end".into(), |hours| format!("{hours} h")),
        uses.map_or("any number of uses".into(), |uses| format!(
            "up to {uses} uses"
        )),
    );
    audit(tx, actor, "invite.create", &detail)?;
    let made = list(tx, None, Some(&token))?.pop();
    out.reply.insert("invite".into(), made.into());
    Ok(())
}

fn revoke(tx: &Transaction<'_>, actor: &Actor<'_>, request: &Request) -> Result<(), Refused> {
    let gone = || ("not_found", "That invite no longer exists.".to_owned());
    let token = request.record["token"].as_str().ok_or_else(gone)?;
    let (creator, name, uses, revoked): (i64, String, i64, bool) = tx
        .query_row(
            "SELECT i.creator,COALESCE(m.username,''),i.uses,i.revoked_at IS NOT NULL
            FROM invites i LEFT JOIN members m ON m.id=i.creator WHERE i.token=?1",
            [token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(gone)?;
    if request.panel || u64::try_from(creator) != Ok(request.actor) {
        actor.require(Permission::ManageServer)?;
    }
    if revoked {
        return Ok(());
    }
    tx.execute(
        "UPDATE invites SET revoked_at=?1 WHERE token=?2",
        params![now(), token],
    )
    .map_err(failed)?;
    let detail = format!("{name}'s invite, uses: {uses}");
    audit(tx, actor, "invite.revoke", &detail)
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    match request.record["op"].as_str() {
        Some("invite.create") => create(tx, actor, request, out),
        Some("invite.revoke") => revoke(tx, actor, request),
        _ => {
            let creator = if actor.server.contains(Permission::ManageServer) {
                None
            } else {
                actor.require(Permission::CreateInvites)?;
                Some(i64::try_from(request.actor).map_err(failed)?)
            };
            let invites = list(tx, creator, None)?;
            out.reply.insert("invites".into(), invites.into());
            Ok(())
        }
    }
}

/// The server's own steps at sign-in, never taken from an application:
/// `invite.check` (may `userId` come in with `token`?) and `invite.use`,
/// which asks again and counts it. An account that already used an invite
/// may come back with it after its uses ran out, or a dropped connection
/// would lock out whoever took the last one. Neither is let in while the
/// invite's maker could not make it now, and neither is told why.
pub(super) fn internal(tx: &Transaction<'_>, op: &str, record: &Value) -> Result<Value, Refused> {
    let (token, user) = (record["token"].as_str(), record["userId"].as_i64());
    let dead = || ("invite_invalid", INVALID.to_owned());
    let (maker, channel): (i64, Option<String>) = tx
        .query_row(
            &format!(
                "SELECT i.creator,(SELECT id FROM channels WHERE id=i.channel_id) FROM invites i WHERE i.token=?2 AND ({LIVE}
                OR (i.revoked_at IS NULL AND (i.expires_at IS NULL OR i.expires_at>?1)
                    AND EXISTS (SELECT 1 FROM invite_uses u WHERE u.token=i.token AND u.user_id=?3)))"
            ),
            params![now(), token, user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(dead)?;
    if paused(tx, Some(maker))?.contains_key(&maker) {
        return Err(dead());
    }
    if op == "invite.use" {
        let first = tx
            .execute(
                "INSERT OR IGNORE INTO invite_uses (token,user_id) VALUES (?1,?2)",
                params![token, user],
            )
            .map_err(failed)?;
        if first > 0 {
            tx.execute("UPDATE invites SET uses=uses+1 WHERE token=?1", [token])
                .map_err(failed)?;
        }
    }
    Ok(channel.into())
}

pub(super) const INVALID: &str = "This invite is no longer valid.";

/// Forgets invites revoked or expired long ago, with who used them.
pub(super) fn sweep(tx: &Transaction<'_>) -> Result<(), Refused> {
    tx.execute(
        "DELETE FROM invites WHERE revoked_at<?1 OR expires_at<?1",
        [now() - KEPT],
    )
    .map_err(failed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::tests::{ask, audited, server};
    use crate::messages::State;
    use rusqlite::Connection;

    fn make(db: &mut Connection, who: i64, change: Value) -> Result<Value, Refused> {
        let mut record = change;
        record["op"] = "invite.create".into();
        ask(db, &mut State::default(), who, record).map(|done| done.reply["invite"].clone())
    }

    fn step(db: &mut Connection, op: &str, invite: &Value, user: i64) -> Result<Value, Refused> {
        let tx = db.transaction().unwrap();
        let done = internal(&tx, op, &json!({"token":invite["token"],"userId":user}))?;
        tx.commit().unwrap();
        Ok(done)
    }

    fn listed(db: &mut Connection, who: i64) -> Result<Vec<Value>, Refused> {
        let done = ask(db, &mut State::default(), who, json!({"op":"invite.list"}))?;
        Ok(done.reply["invites"].as_array().unwrap().clone())
    }

    fn ban(db: &Connection, who: i64) {
        db.execute(
            "INSERT INTO bans (member_id,username,banned_by,created_at) VALUES (?1,'','test',0)",
            [who],
        )
        .unwrap();
    }

    #[test]
    fn an_invite_works_only_while_its_maker_could_make_it() {
        let (dir, mut db) = server();
        let bens = make(&mut db, 2, json!({"maxUses":1})).unwrap();
        let anas = make(&mut db, 1, json!({})).unwrap();
        let open = make(&mut db, 2, json!({})).unwrap();
        // 20 used up Ben's first, and may come back with it; 21 is new.
        step(&mut db, "invite.use", &bens, 20).unwrap();
        let refused = Err(("invite_invalid", INVALID.to_owned()));
        let expect = |db: &mut Connection, why: Option<&str>| {
            for (invite, user) in [(&bens, 20), (&open, 21)] {
                for op in ["invite.check", "invite.use"] {
                    let answer = match why {
                        Some(_) => refused.clone(),
                        None => Ok(Value::Null),
                    };
                    assert_eq!(step(db, op, invite, user), answer, "{why:?} {op} {user}");
                }
            }
            step(db, "invite.check", &anas, 22).unwrap();
            // What still works comes first, though Ben's was made later.
            let all = listed(db, 1).unwrap();
            let first = if why.is_some() { &anas } else { &open };
            assert_eq!(all[0]["token"], first["token"], "{why:?}");
            for invite in &all {
                let shown = (invite["creator"]["id"] == 2).then_some(why).flatten();
                assert_eq!(invite.get("paused"), shown.map(Value::from).as_ref());
                assert_eq!(invite["revoked"], false);
            }
        };
        let mut change = |why: Option<&str>, sql: &str| {
            db.execute_batch(sql).unwrap();
            expect(&mut db, why);
        };
        change(None, "");
        // Demoted, by their role or by what it allows, and promoted again.
        let demote = "DELETE FROM member_roles WHERE member_id=2;";
        let promote = "INSERT INTO member_roles (member_id,role_id,granted_at,granted_by)
            VALUES (2,'mods',0,'test');";
        change(Some("permission"), demote);
        change(None, promote);
        change(
            Some("permission"),
            "UPDATE roles SET permissions='[]' WHERE id='mods';",
        );
        // An Admin always may, whatever their other roles allow.
        change(
            None,
            "INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (2,'admin',0,'test');",
        );
        change(
            Some("permission"),
            "DELETE FROM member_roles WHERE member_id=2 AND role_id='admin';",
        );
        // Everyone's role counts too.
        change(
            None,
            "UPDATE roles SET permissions='[\"invite.create\"]' WHERE id='everyone';",
        );
        // Banned, even with the permission; then let back.
        change(
            Some("banned"),
            "INSERT INTO bans (member_id,username,banned_by,created_at) VALUES (2,'ben','test',0);",
        );
        change(None, "DELETE FROM bans;");
        // Left or pruned, which keeps the row; then back.
        change(
            Some("left"),
            "UPDATE members SET left_server_at=1 WHERE id=2;",
        );
        change(None, "UPDATE members SET left_server_at=NULL WHERE id=2;");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_invite_is_checked_before_it_is_made() {
        let (dir, mut db) = server();
        let lobby: String = db
            .query_row("SELECT id FROM channels WHERE name='Lobby'", [], |r| {
                r.get(0)
            })
            .unwrap();
        // Everyone does not hold invite.create.
        assert_eq!(make(&mut db, 3, json!({})).unwrap_err().0, "forbidden");
        let plain = make(&mut db, 2, json!({})).unwrap();
        assert!(token_like(plain["token"].as_str().unwrap()));
        assert_eq!(plain["creator"], json!({"id":2,"username":"ben"}));
        for field in ["channelId", "expiresAt", "maxUses"] {
            assert!(plain.get(field).unwrap().is_null(), "{field}");
        }
        assert_eq!(
            (&plain["uses"], &plain["revoked"]),
            (&json!(0), &json!(false))
        );
        let full = make(
            &mut db,
            2,
            json!({"channelId":lobby,"hours":168,"maxUses":1000}),
        )
        .unwrap();
        assert_eq!(full["channelId"], json!(lobby));
        assert_eq!(full["maxUses"], 1000);
        assert_eq!(
            full["expiresAt"].as_i64().unwrap() - full["createdAt"].as_i64().unwrap(),
            168 * HOUR
        );
        for bad in [
            json!({"hours":2}),
            json!({"hours":0}),
            json!({"hours":1.5}),
            json!({"hours":"24"}),
            json!({"maxUses":0}),
            json!({"maxUses":1001}),
            json!({"maxUses":"5"}),
        ] {
            assert_eq!(
                make(&mut db, 2, bad.clone()).unwrap_err().0,
                "invalid",
                "{bad}"
            );
        }
        // A channel the maker can't see is one that does not exist.
        db.execute(
            "INSERT INTO channel_overrides (channel_id,target,allow,deny) VALUES (?1,'everyone','[]','[\"channel.view\"]')",
            [&lobby],
        )
        .unwrap();
        for hidden in [json!(lobby), json!("ch_nowhere"), json!(5)] {
            let refused = make(&mut db, 2, json!({"channelId":hidden}));
            assert_eq!(refused.unwrap_err().0, "not_found");
        }
        assert_eq!(
            audited(&db),
            [
                "ben|invite.create|the server, no end, any number of uses",
                "ben|invite.create|Lobby, 168 h, up to 1000 uses"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn live_invites_are_limited_for_a_person_and_the_server() {
        let (dir, mut db) = server();
        let first = make(&mut db, 2, json!({"maxUses":1})).unwrap();
        for _ in 1..EACH {
            make(&mut db, 2, json!({})).unwrap();
        }
        assert_eq!(make(&mut db, 2, json!({})).unwrap_err().0, "limit");
        // One that is used up, expired or revoked makes room.
        step(&mut db, "invite.use", &first, 9).unwrap();
        make(&mut db, 2, json!({"hours":1})).unwrap();
        assert_eq!(make(&mut db, 2, json!({})).unwrap_err().0, "limit");
        db.execute("UPDATE invites SET expires_at=1 WHERE expires_at>0", [])
            .unwrap();
        let last = make(&mut db, 2, json!({})).unwrap();
        assert_eq!(make(&mut db, 2, json!({})).unwrap_err().0, "limit");
        let revoke = json!({"op":"invite.revoke","token":last["token"]});
        ask(&mut db, &mut State::default(), 2, revoke).unwrap();
        make(&mut db, 2, json!({})).unwrap();
        // The server's own limit holds for someone with none.
        db.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<449)
            INSERT INTO invites (token,creator,created_at) SELECT 'filler'||i,5,1 FROM n",
            [],
        )
        .unwrap();
        make(&mut db, 1, json!({})).unwrap();
        let refused = make(&mut db, 1, json!({})).unwrap_err();
        assert_eq!(
            refused,
            (
                "limit",
                "This server can have up to 500 invites at once.".into()
            )
        );
        // Those of someone banned leave their room to others.
        ban(&db, 5);
        make(&mut db, 1, json!({})).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_use_counts_once_an_account_and_the_last_one_is_the_last() {
        let (dir, mut db) = server();
        let invite = make(&mut db, 2, json!({"maxUses":2})).unwrap();
        let uses = |db: &Connection| -> i64 {
            db.query_row("SELECT uses FROM invites", [], |r| r.get(0))
                .unwrap()
        };
        // Asking spends nothing.
        step(&mut db, "invite.check", &invite, 20).unwrap();
        assert_eq!(uses(&db), 0);
        for _ in 0..3 {
            assert_eq!(step(&mut db, "invite.use", &invite, 20), Ok(Value::Null));
        }
        assert_eq!(uses(&db), 1);
        // Two arrive for the last use: both were told it is live, one gets it.
        step(&mut db, "invite.check", &invite, 21).unwrap();
        step(&mut db, "invite.check", &invite, 22).unwrap();
        step(&mut db, "invite.use", &invite, 21).unwrap();
        let refused = Err(("invite_invalid", INVALID.to_owned()));
        assert_eq!(step(&mut db, "invite.use", &invite, 22), refused);
        assert_eq!(uses(&db), 2);
        // Those who used it can still come back, until it is revoked.
        step(&mut db, "invite.use", &invite, 20).unwrap();
        assert_eq!(uses(&db), 2);
        let revoke = json!({"op":"invite.revoke","token":invite["token"]});
        ask(&mut db, &mut State::default(), 2, revoke).unwrap();
        assert_eq!(step(&mut db, "invite.check", &invite, 20), refused);
        // An unknown token, and one past its time, even for someone who used it.
        assert_eq!(step(&mut db, "invite.check", &json!({}), 20), refused);
        let invite = make(&mut db, 2, json!({"hours":1})).unwrap();
        step(&mut db, "invite.use", &invite, 20).unwrap();
        db.execute("UPDATE invites SET expires_at=?1", [now()])
            .unwrap();
        assert_eq!(step(&mut db, "invite.check", &invite, 20), refused);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_deleted_channel_leaves_an_invite_to_the_server() {
        let (dir, mut db) = server();
        let gaming: String = db
            .query_row("SELECT id FROM channels WHERE name='Gaming'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let invite = make(&mut db, 2, json!({"channelId":gaming})).unwrap();
        assert_eq!(step(&mut db, "invite.check", &invite, 9), Ok(json!(gaming)));
        db.execute("DELETE FROM channels WHERE id=?1", [&gaming])
            .unwrap();
        assert_eq!(step(&mut db, "invite.use", &invite, 9), Ok(Value::Null));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invites_are_listed_and_revoked_by_their_maker_or_a_manager() {
        let (dir, mut db) = server();
        let bens = make(&mut db, 2, json!({})).unwrap();
        let anas = make(&mut db, 1, json!({})).unwrap();
        assert_eq!(listed(&mut db, 2).unwrap(), std::slice::from_ref(&bens));
        assert_eq!(listed(&mut db, 1).unwrap(), [anas.clone(), bens.clone()]);
        assert_eq!(listed(&mut db, 3).unwrap_err().0, "forbidden");
        let revoke = |db: &mut Connection, who, token: &Value| {
            let record = json!({"op":"invite.revoke","token":token});
            ask(db, &mut State::default(), who, record).map(|_| ())
        };
        assert_eq!(
            revoke(&mut db, 2, &anas["token"]).unwrap_err().0,
            "forbidden"
        );
        assert_eq!(revoke(&mut db, 2, &json!("no")).unwrap_err().0, "not_found");
        assert_eq!(revoke(&mut db, 2, &Value::Null).unwrap_err().0, "not_found");
        revoke(&mut db, 1, &bens["token"]).unwrap();
        // Again changes nothing and is not recorded twice.
        revoke(&mut db, 2, &bens["token"]).unwrap();
        let after = listed(&mut db, 1).unwrap();
        assert_eq!(
            after.iter().map(|i| &i["revoked"]).collect::<Vec<_>>(),
            [false, true]
        );
        // Someone who lost invite.create can still take their own back.
        let another = make(&mut db, 2, json!({})).unwrap();
        db.execute("DELETE FROM member_roles WHERE member_id=2", [])
            .unwrap();
        assert_eq!(listed(&mut db, 2).unwrap_err().0, "forbidden");
        revoke(&mut db, 2, &another["token"]).unwrap();
        let entries = audited(&db);
        let revoked: Vec<_> = (entries.iter())
            .filter(|entry| entry.contains("invite.revoke"))
            .collect();
        assert_eq!(
            revoked,
            [
                "ana|invite.revoke|ben's invite, uses: 0",
                "ben|invite.revoke|ben's invite, uses: 0"
            ]
        );
        assert!(
            !entries
                .iter()
                .any(|e| e.contains(bens["token"].as_str().unwrap()))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn long_dead_invites_are_swept_with_their_uses() {
        let (dir, mut db) = server();
        let dead = make(&mut db, 2, json!({"hours":1})).unwrap();
        make(&mut db, 2, json!({})).unwrap();
        step(&mut db, "invite.use", &dead, 9).unwrap();
        let count = |db: &Connection, table: &str| -> i64 {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        for (ended, left) in [(now() - KEPT + HOUR, 2), (now() - KEPT - 1, 1)] {
            db.execute(
                "UPDATE invites SET expires_at=?1 WHERE expires_at>0",
                [ended],
            )
            .unwrap();
            let tx = db.transaction().unwrap();
            sweep(&tx).unwrap();
            tx.commit().unwrap();
            assert_eq!(count(&db, "invites"), left);
            assert_eq!(count(&db, "invite_uses"), left - 1);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
