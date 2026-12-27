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
/// Not held back by its maker's standing, given `paused` as an object in ?2.
const STANDS: &str = "NOT EXISTS (SELECT 1 FROM json_each(?2) p
    WHERE p.key=CAST(i.creator AS TEXT) AND (p.value='banned' OR i.kept=0))";
/// The maker's name in a list: the panel is nobody's account.
const MAKER: &str = "COALESCE(m.username,CASE i.creator WHEN 0 THEN 'panel' ELSE '' END)";
/// The maker of the panel's invites. No account has this id.
const PANEL: i64 = 0;

/// The makers whose invites do not count now, and why: `banned`, or
/// `permission` (no `invite.create`, now or when they left the server). An
/// invite is only as good as its maker's standing, so this is not written
/// down: it works again once they have it back. An invite that is `kept`
/// answers only to a ban (see `leaving`). `only` looks at one maker.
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
        if banned {
            paused.insert(maker, "banned");
        } else if !member || !may_invite(&policy, maker)? {
            paused.insert(maker, "permission");
        }
    }
    Ok(paused)
}

fn may_invite(policy: &Policy, who: i64) -> Result<bool, Refused> {
    let access = policy.access(who).map_err(failed)?;
    Ok(access.server().contains(Permission::CreateInvites))
}

/// Someone is about to leave the server, or to be removed as inactive, while
/// they still hold their roles. If they may make invites, theirs are `kept`:
/// they go on working without them. If not, nothing is noted, so leaving does
/// not bring back the links of someone who was demoted.
pub(super) fn leaving(tx: &Transaction<'_>, who: i64) -> Result<(), Refused> {
    if may_invite(&Policy::load(tx).map_err(failed)?, who)? {
        tx.execute("UPDATE invites SET kept=1 WHERE creator=?1", [who])
            .map_err(failed)?;
    }
    Ok(())
}

/// The invites of someone who came back and may make them again answer to
/// their standing once more. Asked before and after anything that changes
/// who may do what, so a later demotion stops them like anyone's.
pub(super) fn settle(tx: &Transaction<'_>) -> Result<(), Refused> {
    let back: Vec<i64> = tx
        .prepare_cached(
            "SELECT DISTINCT i.creator FROM invites i JOIN members m ON m.id=i.creator
            WHERE i.kept=1 AND m.left_server_at IS NULL",
        )
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(failed)?;
    if back.is_empty() {
        return Ok(());
    }
    let policy = Policy::load(tx).map_err(failed)?;
    for maker in back {
        if may_invite(&policy, maker)? {
            tx.execute("UPDATE invites SET kept=0 WHERE creator=?1", [maker])
                .map_err(failed)?;
        }
    }
    Ok(())
}

/// Whether account ?3 is on the server now. A new account only becomes a
/// member as it registers its device, after its invite was used.
const MEMBER: &str = "EXISTS (SELECT 1 FROM members WHERE id=?3 AND left_server_at IS NULL)";

/// Those makers as `STANDS` takes them.
fn makers(paused: &HashMap<i64, &'static str>) -> String {
    let named = paused.iter().map(|(maker, why)| (maker.to_string(), *why));
    json!(named.collect::<HashMap<_, _>>()).to_string()
}

pub(super) fn handles(op: &str) -> bool {
    matches!(
        op,
        "invite.create"
            | "invite.list"
            | "invite.update"
            | "invite.revoke"
            | "invite.open"
            | "invite.linked"
            | "invite.unlinked"
    )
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
        "SELECT i.token,i.creator,{MAKER},i.channel_id,i.created_at,i.expires_at,i.max_uses,i.uses,i.revoked_at IS NOT NULL,i.kept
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
            let kept: bool = r.get(9)?;
            if let Some(why) = paused.get(&maker).filter(|why| !kept || **why == "banned") {
                invite["paused"] = (*why).into();
            }
            Ok(invite)
        })?
        .collect()
    })
    .map_err(failed)
}

/// `hours` as asked for: none for no end.
fn hours(value: &Value) -> Result<Option<i64>, Refused> {
    if value.is_null() {
        return Ok(None);
    }
    let hours = whole(value, 1, 720, "Hours")?;
    if !HOURS.contains(&hours) {
        return Err((
            "invalid",
            "An invite lasts 1, 6, 12, 24, 168 or 720 hours, or has no end.".into(),
        ));
    }
    Ok(Some(hours))
}

/// `maxUses` as asked for: none for no limit.
fn max_uses(value: &Value) -> Result<Option<i64>, Refused> {
    match value {
        Value::Null => Ok(None),
        value => whole(value, 1, MAX_USES, "The number of uses").map(Some),
    }
}

// Both as the audit log has them.
fn lasting(hours: Option<i64>) -> String {
    hours.map_or("no end".into(), |hours| format!("{hours} h"))
}

fn limited(uses: Option<i64>) -> String {
    uses.map_or("any number of uses".into(), |uses| {
        format!("up to {uses} uses")
    })
}

/// Refuses one more live invite of `maker`'s where there are too many. The
/// panel is held only to what the whole server may have.
fn room(tx: &Transaction<'_>, maker: i64) -> Result<(), Refused> {
    let paused = makers(&paused(tx, None)?);
    let live = |creator: Option<i64>| -> Result<i64, Refused> {
        tx.query_row(
            &format!(
                "SELECT count(*) FROM invites i WHERE {LIVE} AND {STANDS} AND (?3 IS NULL OR i.creator=?3)"
            ),
            params![now(), paused, creator],
            |r| r.get(0),
        )
        .map_err(failed)
    };
    if maker != PANEL && live(Some(maker))? >= EACH {
        return Err((
            "limit",
            format!("One person can have up to {EACH} invites at once. Revoke one first."),
        ));
    }
    if live(None)? >= TOTAL {
        return Err((
            "limit",
            format!("This server can have up to {TOTAL} invites at once."),
        ));
    }
    Ok(())
}

fn create(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::CreateInvites)?;
    let (record, at) = (&request.record, now());
    let me = match request.panel {
        true => PANEL,
        false => i64::try_from(request.actor).map_err(failed)?,
    };
    let channel = match &record["channelId"] {
        Value::Null => None,
        id => {
            let gone = || ("not_found", "That channel no longer exists.".to_owned());
            let id = id.as_str().ok_or_else(gone)?;
            if !request.panel {
                let seen = read_access(tx, me).map_err(failed)?.channel(id);
                if !seen.is_some_and(|grants| grants.contains(Permission::View)) {
                    return Err(gone());
                }
            }
            let name: String = tx
                .query_row("SELECT name FROM channels WHERE id=?1", [id], |r| r.get(0))
                .optional()
                .map_err(failed)?
                .ok_or_else(gone)?;
            Some((id, name))
        }
    };
    let (hours, uses) = (hours(&record["hours"])?, max_uses(&record["maxUses"])?);
    room(tx, me)?;
    let token = crate::store::token(16).map_err(failed)?;
    tx.execute(
        "INSERT INTO invites (token,creator,channel_id,created_at,expires_at,max_uses,kept) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            token,
            me,
            channel.as_ref().map(|(id, _)| id),
            at,
            hours.map(|hours| at + hours * HOUR),
            uses,
            // Nobody's standing holds the panel's back.
            request.panel
        ],
    )
    .map_err(failed)?;
    // The token itself stays out of the audit log: whoever holds it can use it.
    let place = channel.map_or("the server".into(), |(_, name)| name);
    let detail = format!("{place}, {}, {}", lasting(hours), limited(uses));
    audit(tx, actor, "invite.create", &detail)?;
    let made = list(tx, None, Some(&token))?.pop();
    out.reply.insert("invite".into(), made.into());
    Ok(())
}

/// Changes when an invite ends, counted from now, and how often it can be
/// used. What the request leaves out stays. One that has ended works again
/// with a later end; a revoked one stays revoked.
fn update(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let gone = || ("not_found", "That invite no longer exists.".to_owned());
    let token = request.record["token"].as_str().ok_or_else(gone)?;
    let (creator, name, revoked, live): (i64, String, bool, bool) = tx
        .query_row(
            &format!(
                "SELECT i.creator,{MAKER},i.revoked_at IS NOT NULL,{LIVE}
                FROM invites i LEFT JOIN members m ON m.id=i.creator WHERE i.token=?2"
            ),
            params![now(), token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(gone)?;
    let own = !request.panel && u64::try_from(creator) == Ok(request.actor);
    if !(own && actor.server.contains(Permission::CreateInvites)) {
        actor.require(Permission::ManageServer)?;
    }
    if revoked {
        return Err((
            "invalid",
            "That invite was revoked. Make a new one instead.".into(),
        ));
    }
    let ends = request.record.get("hours").map(hours).transpose()?;
    let uses = request.record.get("maxUses").map(max_uses).transpose()?;
    if ends.is_none() && uses.is_none() {
        return Err((
            "invalid",
            "Say when the invite ends or how often it can be used.".into(),
        ));
    }
    if !live {
        room(tx, creator)?;
    }
    let mut changed = Vec::new();
    if let Some(hours) = ends {
        tx.execute(
            "UPDATE invites SET expires_at=?1 WHERE token=?2",
            params![hours.map(|hours| now() + hours * HOUR), token],
        )
        .map_err(failed)?;
        changed.push(lasting(hours));
    }
    if let Some(uses) = uses {
        tx.execute(
            "UPDATE invites SET max_uses=?1 WHERE token=?2",
            params![uses, token],
        )
        .map_err(failed)?;
        changed.push(limited(uses));
    }
    let detail = format!("{name}'s invite: {}", changed.join(", "));
    audit(tx, actor, "invite.update", &detail)?;
    let invite = list(tx, None, Some(token))?.pop();
    out.reply.insert("invite".into(), invite.into());
    Ok(())
}

fn revoke(tx: &Transaction<'_>, actor: &Actor<'_>, request: &Request) -> Result<(), Refused> {
    let gone = || ("not_found", "That invite no longer exists.".to_owned());
    let token = request.record["token"].as_str().ok_or_else(gone)?;
    let (creator, name, uses, revoked): (i64, String, i64, bool) = tx
        .query_row(
            &format!(
                "SELECT i.creator,{MAKER},i.uses,i.revoked_at IS NOT NULL
                FROM invites i LEFT JOIN members m ON m.id=i.creator WHERE i.token=?1"
            ),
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

/// Tells someone who is connected already where an invite leads (feature
/// `invite.open`). It is held to what it would be if they signed in with it,
/// and refused in the same words, but nothing is written: uses count
/// newcomers, and this person is a member.
fn open(tx: &Transaction<'_>, request: &Request, out: &mut Applied) -> Result<(), Refused> {
    let token = request.record["token"].as_str().unwrap_or("");
    if !token_like(token) {
        return Err(("invite_invalid", INVALID.into()));
    }
    let asked = json!({"token":token,"userId":request.actor});
    let channel = internal(tx, "invite.check", &asked)?;
    out.reply.insert("channelId".into(), channel);
    Ok(())
}

/// What `short_links` keeps of an invite's short web link. Asked by the
/// server itself, never by an application. A row without a `url` is a link
/// that was asked for and may or may not have been made; its secret is
/// already the one that deletes it.
fn linked(tx: &Transaction<'_>, op: &str, record: &Value) -> Result<(), Refused> {
    if op == "invite.unlinked" {
        let row = record["row"].as_i64();
        return tx
            .execute("DELETE FROM invite_links WHERE rowid=?1", [row])
            .map(|_| ())
            .map_err(failed);
    }
    let text = |key: &str| record[key].as_str();
    tx.execute(
        "INSERT INTO invite_links (token,site,address,fingerprint,url,secret,ends,asked_at)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE EXISTS (SELECT 1 FROM invites WHERE token=?1)
        ON CONFLICT (token,site,address,fingerprint) DO UPDATE SET
            url=excluded.url,secret=excluded.secret,ends=excluded.ends,asked_at=excluded.asked_at",
        params![
            text("token"),
            text("site"),
            text("address"),
            text("fingerprint"),
            text("url"),
            text("secret"),
            record["ends"].as_i64(),
            now()
        ],
    )
    .map_err(failed)?;
    Ok(())
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    match request.record["op"].as_str() {
        Some("invite.create") => create(tx, actor, request, out),
        Some("invite.update") => update(tx, actor, request, out),
        Some("invite.revoke") => revoke(tx, actor, request),
        Some("invite.open") => open(tx, request, out),
        Some(op @ ("invite.linked" | "invite.unlinked")) => match request.panel {
            true => linked(tx, op, &request.record),
            false => Err(("unknown_op", "Unknown request.".into())),
        },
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
/// would lock out whoever took the last one. A member (feature
/// `invite.member`) spends no use, so may send one that has none left. None
/// of them is let in while the invite is paused, and none is told why.
pub(super) fn internal(tx: &Transaction<'_>, op: &str, record: &Value) -> Result<Value, Refused> {
    let (token, user) = (record["token"].as_str(), record["userId"].as_i64());
    let dead = || ("invite_invalid", INVALID.to_owned());
    let (maker, kept, channel, member): (i64, bool, Option<String>, bool) = tx
        .query_row(
            &format!(
                "SELECT i.creator,i.kept,(SELECT id FROM channels WHERE id=i.channel_id),{MEMBER} FROM invites i WHERE i.token=?2 AND ({LIVE}
                OR (i.revoked_at IS NULL AND (i.expires_at IS NULL OR i.expires_at>?1)
                    AND ({MEMBER} OR EXISTS (SELECT 1 FROM invite_uses u WHERE u.token=i.token AND u.user_id=?3))))"
            ),
            params![now(), token, user],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(dead)?;
    let paused = paused(tx, Some(maker))?;
    if (paused.get(&maker)).is_some_and(|why| !kept || *why == "banned") {
        return Err(dead());
    }
    if op == "invite.use" {
        let first = tx
            .execute(
                "INSERT OR IGNORE INTO invite_uses (token,user_id) VALUES (?1,?2)",
                params![token, user],
            )
            .map_err(failed)?;
        if first > 0 && !member {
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
        let promote = "INSERT INTO member_roles (member_id,role_id,granted_at,granted_by)
            VALUES (2,'mods',0,'test');";
        change(Some("permission"), DEMOTE);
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
        // Gone, by a server that did not note what they might do then.
        change(
            Some("permission"),
            "UPDATE members SET left_server_at=1 WHERE id=2;",
        );
        change(None, "UPDATE members SET left_server_at=NULL WHERE id=2;");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// As the panel asks, which has no account.
    fn panel(db: &mut Connection, record: Value) -> Result<Value, Refused> {
        let tx = db.transaction().unwrap();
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
        let mut done = crate::admin::apply(&tx, &mut State::default(), &request)?;
        tx.commit().unwrap();
        Ok(done.reply.remove("invite").unwrap_or_default())
    }

    const DEMOTE: &str = "DELETE FROM member_roles WHERE member_id=2;";
    const BACK: &str = "UPDATE members SET left_server_at=NULL WHERE id=2;";

    #[test]
    fn a_maker_who_left_keeps_their_invites_working() {
        // By leaving, or removed for being inactive.
        for prune in [false, true] {
            let (dir, mut db) = server();
            let invite = make(&mut db, 2, json!({})).unwrap();
            let leave = |db: &mut Connection| match prune {
                true => {
                    // Only ben has not been seen for that long.
                    db.execute("UPDATE members SET last_seen=?1,left_at=NULL", [now()])
                        .unwrap();
                    db.execute("UPDATE members SET last_seen=0 WHERE id=2", [])
                        .unwrap();
                    panel(db, json!({"op":"members.prune","days":7})).unwrap();
                }
                false => {
                    ask(db, &mut State::default(), 2, json!({"op":"member.leave"})).unwrap();
                }
            };
            let admits = |db: &mut Connection, why: Option<&str>| {
                assert_eq!(step(db, "invite.check", &invite, 20).is_ok(), why.is_none());
                let shown = listed(db, 1).unwrap()[0].get("paused").cloned();
                assert_eq!(shown, why.map(Value::from));
            };
            let roles = |db: &mut Connection, ids: Value| {
                let record = json!({"op":"member.roles","userId":2,"roleIds":ids});
                ask(db, &mut State::default(), 1, record).unwrap();
            };
            leave(&mut db);
            admits(&mut db, None);
            // Coming back without the role does not stop them, nor leaving again.
            db.execute_batch(BACK).unwrap();
            roles(&mut db, json!([]));
            admits(&mut db, None);
            leave(&mut db);
            admits(&mut db, None);
            // A ban does, though they are gone, until it is lifted.
            ban(&db, 2);
            admits(&mut db, Some("banned"));
            db.execute_batch("DELETE FROM bans;").unwrap();
            admits(&mut db, None);
            // Back and trusted again, a demotion stops them like anyone's,
            // and leaving after it does not bring them back.
            db.execute_batch(BACK).unwrap();
            roles(&mut db, json!(["mods"]));
            admits(&mut db, None);
            roles(&mut db, json!([]));
            admits(&mut db, Some("permission"));
            leave(&mut db);
            admits(&mut db, Some("permission"));
            // Everyone being allowed does not either, while they are gone.
            db.execute_batch(
                "UPDATE roles SET permissions='[\"invite.create\"]' WHERE id='everyone';",
            )
            .unwrap();
            admits(&mut db, Some("permission"));
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn the_panels_invites_depend_on_nobody() {
        let (dir, mut db) = server();
        let made = panel(&mut db, json!({"op":"invite.create","hours":1,"maxUses":1})).unwrap();
        assert_eq!(made["creator"], json!({"id":0,"username":"panel"}));
        assert!(made.get("paused").is_none());
        step(&mut db, "invite.use", &made, 20).unwrap();
        for bad in [
            json!({"op":"invite.create","hours":2}),
            json!({"op":"invite.create","maxUses":0}),
        ] {
            assert_eq!(panel(&mut db, bad).unwrap_err().0, "invalid");
        }
        let nowhere = json!({"op":"invite.create","channelId":"ch_nowhere"});
        assert_eq!(panel(&mut db, nowhere).unwrap_err().0, "not_found");
        // Not held to what one person may have.
        for _ in 0..=EACH {
            panel(&mut db, json!({"op":"invite.create"})).unwrap();
        }
        // Someone who may only make invites can neither see nor change them.
        assert!(listed(&mut db, 2).unwrap().is_empty());
        let change = json!({"op":"invite.update","token":made["token"],"hours":null});
        let refused = ask(&mut db, &mut State::default(), 2, change).unwrap_err();
        assert_eq!(refused.0, "forbidden");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_invites_end_and_uses_can_be_changed() {
        let (dir, mut db) = server();
        let bens = make(&mut db, 2, json!({"hours":1,"maxUses":1})).unwrap();
        let token = &bens["token"];
        let update = |db: &mut Connection, who, mut change: Value| {
            change["op"] = "invite.update".into();
            change["token"] = token.clone();
            ask(db, &mut State::default(), who, change).map(|done| done.reply["invite"].clone())
        };
        // One field leaves the other as it was.
        let never = update(&mut db, 2, json!({"hours":null})).unwrap();
        assert_eq!(
            (&never["expiresAt"], &never["maxUses"]),
            (&json!(null), &json!(1))
        );
        step(&mut db, "invite.use", &bens, 20).unwrap();
        step(&mut db, "invite.check", &bens, 21).unwrap_err();
        let more = update(&mut db, 1, json!({"maxUses":null})).unwrap();
        assert_eq!((&more["maxUses"], &more["uses"]), (&json!(null), &json!(1)));
        step(&mut db, "invite.check", &bens, 21).unwrap();
        // One that ended works again, counted from now.
        db.execute("UPDATE invites SET expires_at=1", []).unwrap();
        step(&mut db, "invite.check", &bens, 21).unwrap_err();
        let again = update(&mut db, 2, json!({"hours":24,"maxUses":5})).unwrap();
        let left = again["expiresAt"].as_i64().unwrap() - now();
        assert!((23 * HOUR..=24 * HOUR).contains(&left), "{left}");
        step(&mut db, "invite.check", &bens, 21).unwrap();
        for bad in [json!({}), json!({"hours":3}), json!({"maxUses":1001})] {
            assert_eq!(update(&mut db, 2, bad).unwrap_err().0, "invalid");
        }
        // Not by others, nor by its maker once they may not make one.
        let change = json!({"hours":null});
        assert_eq!(
            update(&mut db, 5, change.clone()).unwrap_err().0,
            "forbidden"
        );
        db.execute_batch(DEMOTE).unwrap();
        assert_eq!(
            update(&mut db, 2, change.clone()).unwrap_err().0,
            "forbidden"
        );
        // A revoked one stays revoked.
        let revoke = json!({"op":"invite.revoke","token":token});
        ask(&mut db, &mut State::default(), 1, revoke).unwrap();
        assert_eq!(update(&mut db, 1, change).unwrap_err().0, "invalid");
        assert_eq!(listed(&mut db, 1).unwrap()[0]["revoked"], true);
        assert_eq!(
            audited(&db)[1..],
            [
                "ben|invite.update|ben's invite: no end",
                "ana|invite.update|ben's invite: any number of uses",
                "ben|invite.update|ben's invite: 24 h, up to 5 uses",
                "ana|invite.revoke|ben's invite, uses: 1"
            ]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn opening_one_again_needs_room_for_it() {
        let (dir, mut db) = server();
        let first = make(&mut db, 2, json!({"hours":1})).unwrap();
        db.execute("UPDATE invites SET expires_at=1", []).unwrap();
        for _ in 0..EACH {
            make(&mut db, 2, json!({})).unwrap();
        }
        let open = json!({"op":"invite.update","token":first["token"],"hours":1});
        let refused = ask(&mut db, &mut State::default(), 2, open).unwrap_err();
        assert_eq!(refused.0, "limit");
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
    fn a_member_spends_no_use() {
        let (dir, mut db) = server();
        let gaming: String = db
            .query_row("SELECT id FROM channels WHERE name='Gaming'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let invite = make(&mut db, 2, json!({"channelId":gaming,"maxUses":1})).unwrap();
        let state = |db: &Connection| -> (i64, i64) {
            db.query_row(
                "SELECT uses,(SELECT count(*) FROM invite_uses) FROM invites",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        let refused = Err(("invite_invalid", INVALID.to_owned()));
        let leads = Ok(json!(gaming));
        // Noted as someone who used it, but not counted.
        for _ in 0..2 {
            assert_eq!(step(&mut db, "invite.use", &invite, 3), leads);
        }
        assert_eq!(state(&db), (0, 1));
        // An account that is new here counts, as does one that left.
        db.execute("UPDATE members SET left_server_at=1 WHERE id=4", [])
            .unwrap();
        assert_eq!(step(&mut db, "invite.use", &invite, 4), leads);
        assert_eq!(state(&db), (1, 2));
        assert_eq!(step(&mut db, "invite.use", &invite, 20), refused);
        // Used up, it still leads a member there, one who never sent it too.
        for op in ["invite.check", "invite.use"] {
            assert_eq!(step(&mut db, op, &invite, 5), leads, "{op}");
        }
        assert_eq!(state(&db), (1, 3));
        // Not while it is paused, nor once it expired or was revoked.
        for (sql, back) in [
            (
                DEMOTE,
                "INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (2,'mods',0,'test');",
            ),
            (
                "UPDATE invites SET expires_at=1;",
                "UPDATE invites SET expires_at=NULL;",
            ),
            (
                "UPDATE invites SET revoked_at=1;",
                "UPDATE invites SET revoked_at=NULL;",
            ),
        ] {
            db.execute_batch(sql).unwrap();
            for op in ["invite.check", "invite.use"] {
                assert_eq!(step(&mut db, op, &invite, 1), refused, "{op} {sql}");
            }
            db.execute_batch(back).unwrap();
            assert_eq!(step(&mut db, "invite.check", &invite, 1), leads, "{back}");
        }
        assert_eq!(state(&db), (1, 3));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_member_opens_an_invite_as_they_would_arrive_with_it() {
        let (_file, mut db) = server();
        let voice: String = db
            .query_row("SELECT id FROM channels WHERE kind='voice'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let all = |db: &Connection| -> (i64, i64) {
            db.query_row(
                "SELECT (SELECT sum(uses) FROM invites),(SELECT count(*) FROM invite_uses)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        let open = |db: &mut Connection, token: Value| {
            let asked = json!({"op":"invite.open","token":token});
            // Carol, who may do nothing here but be a member.
            ask(db, &mut State::default(), 3, asked).map(|done| Value::Object(done.reply))
        };
        let refused = Err(("invite_invalid", INVALID.to_owned()));
        let made = make(&mut db, 1, json!({"channelId":voice,"maxUses":1})).unwrap();
        let bare = make(&mut db, 1, json!({})).unwrap();
        let before = all(&db);
        let leads = Ok(json!({"channelId":voice}));
        assert_eq!(open(&mut db, made["token"].clone()), leads);
        assert_eq!(
            open(&mut db, bare["token"].clone()),
            Ok(json!({"channelId":null}))
        );
        assert_eq!(all(&db), before);
        // The last use is still there for someone new; then a member may still open it.
        step(&mut db, "invite.use", &made, 20).unwrap();
        assert_eq!(open(&mut db, made["token"].clone()), leads);
        for odd in [
            Value::Null,
            json!(5),
            json!("nothing"),
            json!("A".repeat(22)),
        ] {
            assert_eq!(open(&mut db, odd.clone()), refused, "{odd}");
        }
        for (dead, back) in [
            ("revoked_at=1", "revoked_at=NULL"),
            ("expires_at=1", "expires_at=NULL"),
        ] {
            db.execute(&format!("UPDATE invites SET {dead}"), [])
                .unwrap();
            assert_eq!(open(&mut db, made["token"].clone()), refused, "{dead}");
            db.execute(&format!("UPDATE invites SET {back}"), [])
                .unwrap();
        }
        assert_eq!(open(&mut db, made["token"].clone()), leads);
        // Paused with its maker's ban, without a word of why.
        ban(&db, 1);
        assert_eq!(open(&mut db, made["token"].clone()), refused);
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
