//! Text: sealed messages, their history, reactions, pins, read markers and
//! threads. The server stores and passes on ciphertext; it checks who may
//! post where, how fast, and that a message names the channel's current
//! keys, and never reads one.
use crate::{
    admin::{Applied, Request, failed, now},
    bot::READS,
    device::{Refused, snapshot},
    keys::{Viewers, b64, integer},
    permissions::{Access, Permission, read_access},
    structure::{name_text, pictographic, random_id, whole},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

const HISTORY_PAGE: i64 = 50;
const HISTORY_MAX: i64 = 100;
/// The anti-spam windows, in milliseconds.
const TEXT_WINDOW: i64 = 10_000;
const ATTACH_WINDOW: i64 = 60_000;
/// Refusals for going too fast that time someone out, inside a window.
const STRIKES: usize = 3;
const STRIKE_WINDOW: i64 = 60_000;
const AUTO_TIMEOUT: i64 = 5 * 60_000;
/// Who times people out for that, in the audit log.
pub(super) const ANTI_SPAM: &str = "anti-spam";
const REACTIONS_MAX: i64 = 20;
const REACT_BURST: usize = 20;
const PINS_MAX: i64 = 50;
const ATTACHMENTS_MAX: usize = 4;
/// A link preview's thumbnail (feature `link.preview`): one encrypted image
/// of up to this many bytes. Its attachment row names the message as
/// `message_id = -id`, so it never shows among the message's `attachments`
/// (apps check those against the sealed text), here or on an older server
/// the database is moved back to, and needs no schema step.
const PREVIEW_MAX: i64 = 512 * 1024;
const SLOWMODE_MAX: i64 = 21_600;
const REPLY_PREVIEW: usize = 160;
/// How often one device's typing is passed on, in milliseconds.
const TYPING: i64 = 2_000;
const THREAD_IDLE: i64 = 7 * 24 * 60 * 60_000;
const MAX_SAFE: i64 = (1 << 53) - 1;
/// How long a poll can run, in hours.
const POLL_HOURS: [i64; 7] = [1, 4, 8, 24, 72, 168, 336];
const POLL_QUESTION: usize = 300;
const POLL_ANSWER: usize = 55;
const POLL_ANSWERS: std::ops::RangeInclusive<usize> = 2..=10;

#[derive(Default)]
struct Spam {
    messages: Vec<i64>,
    attachments: Vec<i64>,
    strikes: Vec<i64>,
}

/// What the server remembers between requests to keep text from flooding.
/// It lives with the database worker, which handles one request at a time.
#[derive(Default)]
pub(super) struct State {
    spam: HashMap<i64, Spam>,
    /// When someone last posted in a channel, for slow mode; a thread
    /// counts as its parent channel.
    posted: HashMap<(i64, String), i64>,
    /// When each device last reacted.
    reacted: HashMap<String, Vec<i64>>,
    /// When each device last said it was typing.
    typed: HashMap<String, i64>,
    /// When each person last changed nicknames.
    pub(super) nicknames: crate::nickname::Recent,
}

/// A refusal; one with fields beside the message is recorded without
/// undoing what was written before it (an anti-spam time-out).
enum Stop {
    Plain(Refused),
    Extra(&'static str, String, Value),
}

impl From<Refused> for Stop {
    fn from(refused: Refused) -> Self {
        Self::Plain(refused)
    }
}

fn stop<T>(code: &'static str, message: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Plain((code, message.into())))
}

pub(super) fn handles(op: &str) -> bool {
    matches!(
        op,
        "text.history"
            | "text.send"
            | "text.edit"
            | "text.delete"
            | "reaction.add"
            | "reaction.remove"
            | "read.mark"
            | "message.pin"
            | "message.unpin"
            | "pins.list"
            | "typing"
            | "thread.create"
            | "thread.update"
            | "threads.list"
            | "poll.create"
            | "poll.vote"
            | "poll.end"
    )
}

struct Channel {
    id: String,
    name: String,
    kind: String,
    /// A thread follows its parent's slow mode.
    slowmode: i64,
    locked: bool,
    archived: bool,
    parent: Option<String>,
    origin: Option<i64>,
    creator: Option<i64>,
}

fn channel(tx: &Transaction<'_>, id: &str) -> Result<Option<Channel>, Refused> {
    tx.query_row(
        "SELECT c.id,c.name,c.kind,CASE WHEN c.kind='thread' THEN COALESCE(p.slowmode,0) ELSE c.slowmode END,
        c.locked,c.archived,c.parent_id,c.origin_id,c.creator_id
        FROM channels c LEFT JOIN channels p ON p.id=c.parent_id WHERE c.id=?1",
        [id],
        |r| {
            Ok(Channel {
                id: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                slowmode: r.get(3)?,
                locked: r.get(4)?,
                archived: r.get(5)?,
                parent: r.get(6)?,
                origin: r.get(7)?,
                creator: r.get(8)?,
            })
        },
    )
    .optional()
    .map_err(failed)
}

/// The person asking, with what they may do.
struct Me<'a> {
    id: i64,
    name: &'a str,
    access: Access,
}

impl Me<'_> {
    fn can(&mut self, channel: &str, permission: Permission) -> bool {
        (self.access.channel(channel)).is_some_and(|grants| grants.contains(permission))
    }

    /// The channel or thread `id`, when this person can see it.
    fn visible(&mut self, tx: &Transaction<'_>, id: &Value) -> Result<Channel, Stop> {
        let found = match id.as_str() {
            Some(id) if self.can(id, Permission::View) => channel(tx, id)?,
            _ => None,
        };
        match found {
            Some(channel) => Ok(channel),
            None => stop("not_found", "That channel no longer exists."),
        }
    }

    fn require(
        &mut self,
        channel: &str,
        permission: Permission,
        message: String,
    ) -> Result<(), Stop> {
        if self.can(channel, permission) {
            Ok(())
        } else {
            stop("forbidden", message)
        }
    }

    fn not_timed_out(&self, tx: &Transaction<'_>, at: i64) -> Result<(), Stop> {
        let until: Option<i64> = tx
            .query_row(
                "SELECT timeout_until FROM members WHERE id=?1",
                [self.id],
                |r| r.get(0),
            )
            .map_err(failed)?;
        match until.filter(|until| *until > at) {
            Some(until) => Err(Stop::Extra(
                "timed_out",
                "You are timed out and can't post for now.".into(),
                json!({"timeoutUntil":until,"retryAfter":until - at}),
            )),
            None => Ok(()),
        }
    }
}

fn setting(tx: &Transaction<'_>, key: &str, default: f64) -> Result<f64, Refused> {
    let stored: Option<String> = tx
        .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(failed)?;
    let value = stored.map_or(Some(default), |text| match text.trim() {
        "" => Some(0.0),
        text => text.parse::<f64>().ok(),
    });
    Ok(value.filter(|n| n.is_finite() && *n >= 0.0).unwrap_or(0.0))
}

struct Row {
    id: i64,
    channel: String,
    author: i64,
    username: String,
    avatar: Option<String>,
    /// What wrote it: `user`, `webhook` or `bot`.
    kind: String,
    body: String,
    sealed: Option<String>,
    created_at: i64,
    edited_at: Option<i64>,
    deleted: bool,
    reply_to: Option<i64>,
    mentions: Option<String>,
    pinned_at: Option<i64>,
    pinned_by: Option<i64>,
    command: Option<String>,
}

const SELECT: &str =
    "SELECT g.id,g.channel_id,g.author_id,m.username,m.avatar,g.body,g.sealed,g.created_at,
    g.edited_at,g.deleted_at IS NOT NULL,g.reply_to,g.mentions,g.pinned_at,g.pinned_by,m.kind,g.command
    FROM messages g JOIN members m ON m.id=g.author_id";

fn rows(
    tx: &Transaction<'_>,
    filter: &str,
    values: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Row>, Refused> {
    tx.prepare_cached(&format!("{SELECT} {filter}"))
        .and_then(|mut s| {
            s.query_map(values, |r| {
                Ok(Row {
                    id: r.get(0)?,
                    channel: r.get(1)?,
                    author: r.get(2)?,
                    username: r.get(3)?,
                    avatar: r.get(4)?,
                    body: r.get(5)?,
                    sealed: r.get(6)?,
                    created_at: r.get(7)?,
                    edited_at: r.get(8)?,
                    deleted: r.get(9)?,
                    reply_to: r.get(10)?,
                    mentions: r.get(11)?,
                    pinned_at: r.get(12)?,
                    pinned_by: r.get(13)?,
                    kind: r.get(14)?,
                    command: r.get(15)?,
                })
            })?
            .collect()
        })
        .map_err(failed)
}

fn row(tx: &Transaction<'_>, id: &Value) -> Result<Option<Row>, Refused> {
    let Some(id) = id.as_f64().filter(|n| n.fract() == 0.0).map(|n| n as i64) else {
        return Ok(None);
    };
    Ok(rows(tx, "WHERE g.id=?1", &[&id])?.into_iter().next())
}

/// `kind` is there only for a webhook or a bot, so people read as they always
/// have.
fn author(message: &Row) -> Value {
    let mut author = json!({"id":message.author,"username":message.username});
    if message.kind != "user" {
        author["kind"] = message.kind.as_str().into();
    }
    author
}

fn stored(text: Option<&str>) -> Result<Value, Refused> {
    match text.filter(|text| !text.is_empty()) {
        Some(text) => serde_json::from_str(text).map_err(failed),
        None => Ok(Value::Null),
    }
}

/// A thread as the applications are told of it.
fn thread(
    tx: &Transaction<'_>,
    filter: &str,
    value: &dyn rusqlite::ToSql,
) -> Result<Vec<Value>, Refused> {
    let sql = format!(
        "SELECT c.id,c.name,c.topic,c.position,c.parent_id,c.bitrate,c.screenshare,c.is_default,
        COALESCE(p.slowmode,0),c.origin_id,c.creator_id,c.archived,c.locked,
        (SELECT COUNT(*) FROM messages m WHERE m.channel_id=c.id AND m.deleted_at IS NULL),
        (SELECT MAX(m.created_at) FROM messages m WHERE m.channel_id=c.id AND m.deleted_at IS NULL),
        c.created_at FROM channels c LEFT JOIN channels p ON p.id=c.parent_id WHERE c.kind='thread' AND {filter}"
    );
    tx.prepare_cached(&sql)
        .and_then(|mut s| {
            s.query_map([value], |r| {
                Ok(
                    json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"kind":"thread",
                    "topic":r.get::<_,String>(2)?,"position":r.get::<_,i64>(3)?,
                    "parentId":r.get::<_,String>(4)?,"codec":"opus","bitrate":r.get::<_,i64>(5)?,
                    "screenshare":r.get::<_,bool>(6)?,"isDefault":r.get::<_,bool>(7)?,
                    "slowmode":r.get::<_,i64>(8)?,"originId":r.get::<_,Option<i64>>(9)?,
                    "creatorId":r.get::<_,Option<i64>>(10)?,"archived":r.get::<_,bool>(11)?,
                    "locked":r.get::<_,bool>(12)?,"count":r.get::<_,i64>(13)?,
                    "lastAt":r.get::<_,Option<i64>>(14)?,"createdAt":r.get::<_,i64>(15)?}),
                )
            })?
            .collect()
        })
        .map_err(failed)
}

/// The link preview `text.send` names in `previewIds`: none, or one id
/// that is not also one of its attachments. Whose upload it is, and what,
/// is checked against the store.
fn preview_id(value: &Value, attachments: &[String]) -> Result<Option<String>, Refused> {
    let ids = match value {
        Value::Null => return Ok(None),
        Value::Array(ids) => ids,
        _ => {
            return Err((
                "invalid",
                "`previewIds` is a list of attachment ids.".into(),
            ));
        }
    };
    match ids.as_slice() {
        [] => Ok(None),
        [Value::String(id)] if attachments.contains(id) => Err((
            "invalid",
            "A link preview can't also be an attachment.".into(),
        )),
        [Value::String(id)] => Ok(Some(id.clone())),
        [_] => Err((
            "invalid",
            "The link preview is missing. Make it again.".into(),
        )),
        _ => Err(("invalid", "A message can carry one link preview.".into())),
    }
}

/// Messages as the applications receive them, with their attachments,
/// reactions, thread summary and what they reply to.
fn messages(tx: &Transaction<'_>, list: Vec<Row>) -> Result<Vec<Value>, Refused> {
    let mut out = Vec::new();
    for message in list {
        let mut attachments = Vec::new();
        let mut previews = Vec::new();
        let mut reactions: Vec<(String, Vec<i64>)> = Vec::new();
        if !message.deleted {
            let stored = |owner: i64| {
                tx.prepare_cached("SELECT id,kind,type,name,size FROM attachments WHERE message_id=?1 ORDER BY position,created_at,id")
                    .and_then(|mut s| {
                        s.query_map([owner], |r| {
                            Ok(json!({"id":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,
                                "type":r.get::<_,String>(2)?,"name":r.get::<_,String>(3)?,"size":r.get::<_,i64>(4)?}))
                        })?
                        .collect::<rusqlite::Result<Vec<Value>>>()
                    })
                    .map_err(failed)
            };
            attachments = stored(message.id)?;
            previews = stored(-message.id)?;
            let given: Vec<(String, i64)> = tx
                .prepare_cached(
                    "SELECT emoji,user_id FROM reactions WHERE message_id=?1 ORDER BY rowid",
                )
                .and_then(|mut s| {
                    s.query_map([message.id], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect()
                })
                .map_err(failed)?;
            for (emoji, user) in given {
                match reactions.iter_mut().find(|(known, _)| *known == emoji) {
                    Some((_, users)) => users.push(user),
                    None => reactions.push((emoji, vec![user])),
                }
            }
        }
        let poll = match message.deleted {
            true => None,
            false => poll(tx, message.id)?,
        };
        let summary = (thread(tx, "c.origin_id=?1", &message.id)?
            .into_iter()
            .next())
        .map(|t| json!({"id":t["id"],"name":t["name"],"count":t["count"],"lastAt":t["lastAt"]}));
        let reply = match message.reply_to.filter(|_| !message.deleted) {
            None => Value::Null,
            Some(id) => match rows(tx, "WHERE g.id=?1", &[&id])?.into_iter().next() {
                None => {
                    json!({"id":id,"author":{"id":0,"username":""},"body":"","sealed":null,"deleted":true,"attachments":0})
                }
                Some(original) => {
                    let count: i64 = tx
                        .prepare_cached("SELECT COUNT(*) FROM attachments WHERE message_id=?1")
                        .and_then(|mut s| s.query_row([id], |r| r.get(0)))
                        .map_err(failed)?;
                    let (body, sealed, count) = if original.deleted {
                        (String::new(), Value::Null, 0)
                    } else {
                        // A poll is previewed by its question.
                        let question: Option<String> = tx
                            .prepare_cached("SELECT question FROM polls WHERE message_id=?1")
                            .and_then(|mut s| s.query_row([id], |r| r.get(0)).optional())
                            .map_err(failed)?;
                        let text = question.as_deref().unwrap_or(&original.body);
                        let preview: String = text.chars().take(REPLY_PREVIEW).collect();
                        (preview, stored(original.sealed.as_deref())?, count)
                    };
                    json!({"id":id,"author":author(&original),
                        "body":body,"sealed":sealed,"deleted":original.deleted,"attachments":count})
                }
            },
        };
        let mut author = author(&message);
        author["avatar"] = message.avatar.into();
        let (body, sealed, mentions) = if message.deleted {
            (String::new(), Value::Null, Value::Null)
        } else {
            (
                message.body,
                stored(message.sealed.as_deref())?,
                stored(message.mentions.as_deref())?,
            )
        };
        let reactions: Vec<Value> = (reactions.into_iter())
            .map(|(emoji, users)| json!({"emoji":emoji,"userIds":users}))
            .collect();
        let mut json = json!({"id":message.id,"channelId":message.channel,
            "author":author,
            "body":body,"sealed":sealed,"createdAt":message.created_at,"editedAt":message.edited_at,
            "deleted":message.deleted,"attachments":attachments,"replyTo":reply,"reactions":reactions,
            "mentions":mentions,"pinnedAt":message.pinned_at,"pinnedBy":message.pinned_by,"thread":summary});
        if let (Some(poll), Some(fields)) = (poll, json.as_object_mut()) {
            fields.insert("poll".into(), poll);
        }
        // Only a message that asks a bot for something says so.
        if let (Some(command), Some(fields)) = (&message.command, json.as_object_mut()) {
            fields.insert("command".into(), stored(Some(command))?);
        }
        // A webhook has no link previews, and people no fetched pictures.
        let beside = if message.kind == "webhook" {
            "pictures"
        } else {
            "previews"
        };
        if let (false, Some(fields)) = (previews.is_empty(), json.as_object_mut()) {
            fields.insert(beside.into(), previews.into());
        }
        out.push(json);
    }
    Ok(out)
}

/// A poll as the applications are told of it: who voted for each answer,
/// in the order they voted. It has ended once ended early or past its end.
fn poll(tx: &Transaction<'_>, id: i64) -> Result<Option<Value>, Refused> {
    let found: Option<(String, bool, i64, Option<i64>)> = tx
        .prepare_cached("SELECT question,multi,ends_at,ended_at FROM polls WHERE message_id=?1")
        .and_then(|mut s| {
            s.query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .optional()
        })
        .map_err(failed)?;
    let Some((question, multi, ends_at, ended_at)) = found else {
        return Ok(None);
    };
    let mut answers: Vec<(String, Vec<i64>)> = tx
        .prepare_cached("SELECT text FROM poll_answers WHERE message_id=?1 ORDER BY position")
        .and_then(|mut s| {
            s.query_map([id], |r| Ok((r.get(0)?, Vec::new())))?
                .collect()
        })
        .map_err(failed)?;
    let votes: Vec<(i64, i64)> = tx
        .prepare_cached(
            "SELECT position,member_id FROM poll_votes WHERE message_id=?1 ORDER BY voted_at,rowid",
        )
        .and_then(|mut s| s.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .map_err(failed)?;
    for (position, member) in votes {
        if let Some((_, voters)) = usize::try_from(position)
            .ok()
            .and_then(|position| answers.get_mut(position))
        {
            voters.push(member);
        }
    }
    let answers: Vec<Value> = (answers.into_iter())
        .map(|(text, voters)| json!({"text":text,"voters":voters}))
        .collect();
    let ended = ended_at.is_some() || now() >= ends_at;
    Ok(Some(
        json!({"question":question,"multi":multi,"endsAt":ends_at,"ended":ended,"answers":answers}),
    ))
}

/// Polls whose time ran out are marked ended, and their channels told once.
pub(super) fn expire_polls(tx: &Transaction<'_>, out: &mut Applied) -> Result<(), Refused> {
    let due: Vec<i64> = tx
        .prepare_cached(
            "UPDATE polls SET ended_at=ends_at WHERE ended_at IS NULL AND ends_at<=?1 RETURNING message_id",
        )
        .and_then(|mut s| s.query_map([now()], |r| r.get(0))?.collect())
        .map_err(failed)?;
    for id in due {
        if let Some(found) = rows(tx, "WHERE g.id=?1", &[&id])?.into_iter().next()
            && !found.deleted
        {
            let channel = found.channel.clone();
            let updated = messages(tx, vec![found])?.remove(0);
            (out.viewers).push((
                channel,
                json!({"event":"message.updated","message":updated}),
            ));
        }
    }
    Ok(())
}

pub(super) fn message(tx: &Transaction<'_>, id: i64) -> Result<Value, Refused> {
    let found = rows(tx, "WHERE g.id=?1", &[&id])?;
    messages(tx, found)?
        .into_iter()
        .next()
        .ok_or_else(|| failed(()))
}

fn marker(tx: &Transaction<'_>, member: i64, channel: &str) -> Result<Value, Refused> {
    let found: Option<(i64, i64)> = tx
        .prepare_cached(
            "SELECT last_read_id,mentions FROM read_markers WHERE member_id=?1 AND channel_id=?2",
        )
        .and_then(|mut s| {
            s.query_row(params![member, channel], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()
        })
        .map_err(failed)?;
    let (last, mentions) = found.unwrap_or((0, 0));
    Ok(json!({"event":"read","channelId":channel,"lastReadId":last,"mentions":mentions}))
}

/// The read markers of the channels and threads someone can see.
pub(super) fn reads(
    tx: &Transaction<'_>,
    member: i64,
) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut access = read_access(tx, member)?;
    let all = tx
        .prepare_cached("SELECT channel_id,last_read_id,mentions FROM read_markers WHERE member_id=?1 ORDER BY channel_id")?
        .query_map([member], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((all.into_iter())
        .filter(|(channel, ..)| {
            let grants = access.channel(channel);
            grants.is_some_and(|grants| grants.contains(Permission::View))
        })
        .map(|(channel, last, mentions)| json!({"channelId":channel,"lastReadId":last,"mentions":mentions}))
        .collect())
}

struct Mentions {
    users: Vec<i64>,
    roles: Vec<String>,
    everyone: bool,
    here: bool,
}

impl Mentions {
    fn json(&self) -> Value {
        json!({"users":self.users,"roles":self.roles,"everyone":self.everyone,"here":self.here})
    }
}

fn parse_mentions(value: &Value) -> Result<Option<Mentions>, Stop> {
    if value.is_null() {
        return Ok(None);
    }
    if !value.is_object() {
        return stop("invalid", "Mentions are not valid.");
    }
    let list = |field: &str| match &value[field] {
        Value::Null => Some(Vec::new()),
        Value::Array(list) => Some(list.clone()),
        _ => None,
    };
    let mut users = Vec::new();
    for id in list("users").into_iter().flatten() {
        match whole(&id, 1, MAX_SAFE, "") {
            Ok(id) if !users.contains(&id) => users.push(id),
            Ok(_) => {}
            Err(_) => users.push(0),
        }
    }
    if list("users").is_none() || users.contains(&0) {
        return stop("invalid", "Mentioned people are not valid.");
    }
    let mut roles = Vec::new();
    for id in list("roles").into_iter().flatten() {
        match id
            .as_str()
            .filter(|id| !id.is_empty() && id.encode_utf16().count() <= 64)
        {
            Some(id) if !roles.iter().any(|known| known == id) => roles.push(id.to_owned()),
            Some(_) => {}
            None => roles.push(String::new()),
        }
    }
    if list("roles").is_none() || roles.iter().any(String::is_empty) {
        return stop("invalid", "Mentioned roles are not valid.");
    }
    if users.len() > 20 {
        return stop("invalid", "A message can mention up to 20 people.");
    }
    if roles.len() > 5 {
        return stop("invalid", "A message can mention up to 5 roles.");
    }
    if roles.iter().any(|role| role == "everyone") {
        return stop(
            "invalid",
            "Mention everyone with `everyone`, not as a role.",
        );
    }
    Ok(Some(Mentions {
        users,
        roles,
        everyone: value["everyone"] == true,
        here: value["here"] == true,
    }))
}

/// Everything one request works with.
struct Work<'a, 'b> {
    tx: &'a Transaction<'b>,
    state: &'a mut State,
    request: &'a Request,
    out: &'a mut Applied,
    me: Me<'a>,
    at: i64,
}

impl Work<'_, '_> {
    fn log(&self, actor: &str, action: &str, detail: &str) -> Result<(), Refused> {
        self.tx
            .execute(
                "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,?3,?4)",
                params![self.at, actor, action, detail],
            )
            .map_err(failed)?;
        Ok(())
    }

    /// For everyone who can see the channel.
    fn tell(&mut self, channel: &str, record: Value) {
        self.out.viewers.push((channel.to_owned(), record));
    }

    /// Refuses for going over an anti-spam limit. Three of these inside a
    /// minute time the person out of text for five minutes.
    fn spam(&mut self, code: &'static str, message: String, wait: Option<i64>) -> Stop {
        let (tx, at, id) = (self.tx, self.at, self.me.id);
        let state = self.state.spam.entry(id).or_default();
        state.strikes.retain(|then| at - then < STRIKE_WINDOW);
        state.strikes.push(at);
        // Admins are trusted not to flood. A bot is a program, whatever its roles.
        let spared = self.me.access.admin() && !crate::bot::is(self.request.actor);
        if state.strikes.len() >= STRIKES && !spared {
            state.strikes.clear();
            let timed = tx
                .execute(
                    "UPDATE members SET timeout_until=?1 WHERE id=?2",
                    params![at + AUTO_TIMEOUT, id],
                )
                .map_err(failed)
                .and_then(|_| {
                    let detail = format!("{}: {} minutes", self.me.name, AUTO_TIMEOUT / 60_000);
                    self.log(ANTI_SPAM, "member.timeout", &detail)
                })
                .and_then(|()| snapshot(tx, id).map_err(failed));
            match timed {
                // Their sessions learn of the time-out at once.
                Ok(state) => {
                    self.out.states.insert(self.request.actor, state);
                }
                Err(refused) => return Stop::Plain(refused),
            }
        }
        let extra = match wait {
            Some(wait) => json!({"retryAfter":wait.max(1)}),
            None => json!({}),
        };
        Stop::Extra(code, message, extra)
    }

    /// The sealed text of a message: the channel's current archive key, the
    /// device sending it, and the generation of the channel's text group.
    fn sealed(&mut self, channel: &str) -> Result<Value, Stop> {
        let record = &self.request.record;
        let plain = match &record["body"] {
            Value::String(body) => !body.trim().is_empty(),
            Value::Null => false,
            _ => true,
        };
        let input = &record["sealed"];
        if plain || input.is_null() {
            return stop("invalid", "This server only takes encrypted messages.");
        }
        if !input.is_object() {
            return stop("invalid", "The message is missing.");
        }
        let epoch = integer(&input["epoch"], 1, "The message's epoch")?;
        let device = b64(&input["device"], 16, 16, "The message's device")?;
        let iv = b64(&input["iv"], 12, 12, "The message's IV")?;
        // At least the 16-byte GCM tag.
        let ct = b64(&input["ct"], 16, 12_288, "The message's ciphertext")?;
        let owner: Option<i64> = (self.tx)
            .query_row(
                "SELECT user_id FROM devices WHERE device_id=?1",
                [&device],
                |r| r.get(0),
            )
            .optional()
            .map_err(failed)?;
        if owner != Some(self.me.id) {
            return stop(
                "invalid",
                "The sealing device is not one of your registered devices.",
            );
        }
        let latest: i64 = (self.tx)
            .query_row(
                "SELECT COALESCE(MAX(epoch),0) FROM text_epochs WHERE channel_id=?1",
                [channel],
                |r| r.get(0),
            )
            .map_err(failed)?;
        if epoch == 0 || epoch as i64 > latest {
            return stop(
                "invalid",
                "That message was sealed with a key this channel does not have.",
            );
        }
        if device != self.request.device || epoch as i64 != latest {
            return stop(
                "invalid",
                "The message needs the current archive key and registered device.",
            );
        }
        let generation = self.request.generations.get(channel);
        if generation.is_none()
            || input["v"].as_f64() != Some(2.0)
            || input["generation"].as_str() != generation.map(String::as_str)
        {
            return stop("invalid", "The encrypted group has changed. Send again.");
        }
        let mls = b64(&input["mls"], 16, 49_152, "The MLS message")?;
        self.out.used = Some(channel.to_owned());
        Ok(
            json!({"epoch":epoch,"device":device,"iv":iv,"ct":ct,"v":2,"generation":generation,"mls":mls}),
        )
    }

    /// Mention metadata against what the sender may do in the channel.
    fn check_mentions(&mut self, channel: &str, mentions: Option<&Mentions>) -> Result<(), Stop> {
        let Some(mentions) = mentions else {
            return Ok(());
        };
        let mut wide = mentions.everyone || mentions.here;
        for role in &mentions.roles {
            let mentionable: Option<bool> = (self.tx)
                .query_row("SELECT mentionable FROM roles WHERE id=?1", [role], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(failed)?;
            match mentionable {
                None => return stop("invalid", "A mentioned role does not exist."),
                Some(mentionable) => wide |= !mentionable,
            }
        }
        if wide {
            let message = "You can't mention @everyone, @here or that role in this channel.";
            self.me
                .require(channel, Permission::MentionEveryone, message.into())?;
        }
        let limit = setting(self.tx, "spamMentions", 10.0)?;
        if limit > 0.0 && (mentions.users.len() + mentions.roles.len()) as f64 > limit {
            let message =
                format!("A message can mention up to {limit} people and roles on this server.");
            return Err(self.spam("invalid", message, None));
        }
        Ok(())
    }

    /// Counts a message's mentions for the people it newly mentions and
    /// tells them their new count.
    fn notify(
        &mut self,
        id: i64,
        channel: &str,
        mentions: Option<&Mentions>,
    ) -> Result<(), Refused> {
        let Some(mentions) = mentions else {
            return Ok(());
        };
        let tx = self.tx;
        let list = |sql: &str| -> Result<Vec<i64>, Refused> {
            tx.prepare(sql)
                .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
                .map_err(failed)
        };
        let mut who: Vec<i64> = Vec::new();
        if mentions.everyone {
            who.extend(list(&format!("SELECT id FROM members m WHERE {READS}"))?);
        }
        if mentions.here {
            who.extend(self.request.online.iter().map(|id| *id as i64));
        }
        who.extend(&mentions.users);
        for role in &mentions.roles {
            let holders: Vec<i64> = tx
                .prepare_cached("SELECT member_id FROM member_roles WHERE role_id=?1")
                .and_then(|mut s| s.query_map([role], |r| r.get(0))?.collect())
                .map_err(failed)?;
            who.extend(holders);
        }
        who.sort_unstable();
        who.dedup();
        let known = list(&format!(
            "SELECT id FROM members m WHERE {READS} AND id NOT IN (SELECT member_id FROM bans)"
        ))?;
        let mut viewers = Viewers::load(tx)?;
        for member in who {
            if member == self.me.id || !known.contains(&member) || !viewers.can(member, channel)? {
                continue;
            }
            let added = tx
                .execute(
                    "INSERT OR IGNORE INTO message_mentions (message_id,member_id) VALUES (?1,?2)",
                    params![id, member],
                )
                .map_err(failed)?;
            // Someone already recorded is not counted again, nor is a
            // message they have read past.
            let read: Option<i64> = tx
                .prepare_cached(
                    "SELECT last_read_id FROM read_markers WHERE member_id=?1 AND channel_id=?2",
                )
                .and_then(|mut s| {
                    s.query_row(params![member, channel], |r| r.get(0))
                        .optional()
                })
                .map_err(failed)?;
            if added == 0 || read.is_some_and(|read| read >= id) {
                continue;
            }
            tx.execute(
                "INSERT INTO read_markers (member_id,channel_id,last_read_id,mentions) VALUES (?1,?2,0,1)
                ON CONFLICT (member_id,channel_id) DO UPDATE SET mentions=mentions+1",
                params![member, channel],
            )
            .map_err(failed)?;
            self.out
                .members
                .push((member as u64, marker(tx, member, channel)?));
        }
        Ok(())
    }

    /// A thread's message count, last time or name changed: its origin
    /// message's summary follows.
    fn origin_changed(&mut self, thread: &Channel) -> Result<(), Refused> {
        if let (Some(origin), Some(parent)) = (thread.origin, &thread.parent)
            && let Some(found) = rows(self.tx, "WHERE g.id=?1", &[&origin])?
                .into_iter()
                .next()
        {
            let record = json!({"event":"message.updated","message":messages(self.tx, vec![found])?.remove(0)});
            self.tell(parent, record);
        }
        Ok(())
    }

    fn thread_changed(&mut self, id: &str) -> Result<Value, Refused> {
        thread_changed(self.tx, id, self.out)
    }

    /// A message that exists, is not deleted and is in a channel this person can see.
    fn current(&mut self, id: &Value) -> Result<Row, Stop> {
        match row(self.tx, id)? {
            Some(found) if !found.deleted && self.me.can(&found.channel, Permission::View) => {
                Ok(found)
            }
            _ => stop("not_found", "That message no longer exists."),
        }
    }

    /// Whether this person may post in `channel` at all: allowed to send,
    /// not in a locked thread, not timed out and not too new.
    fn may_post(&mut self, channel: &Channel) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let name = &channel.name;
        self.me.require(
            &channel.id,
            Permission::Send,
            format!("You can't send messages in {name}."),
        )?;
        let manage = self.me.can(&channel.id, Permission::ManageText);
        if channel.kind == "thread" && channel.locked && !manage {
            return stop("forbidden", "This thread is locked.");
        }
        self.me.not_timed_out(tx, at)?;
        // People with a role are trusted; someone new waits before posting.
        let wait = (setting(tx, "spamNewMemberMinutes", 0.0)? * 60_000.0) as i64;
        if wait > 0 {
            let (joined, roles): (i64, i64) = tx
                .query_row(
                    "SELECT first_seen,(SELECT COUNT(*) FROM member_roles WHERE member_id=?1 AND role_id!='everyone') FROM members WHERE id=?1",
                    [self.me.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(failed)?;
            if roles == 0 && at - joined < wait {
                return Err(Stop::Extra(
                    "slow_down",
                    "You're new here: wait a little before posting.".into(),
                    json!({"retryAfter":joined + wait - at}),
                ));
            }
        }
        Ok(())
    }

    /// Where slow mode is counted: a thread shares its parent's, so posting
    /// across threads is no way around it.
    fn slot(&self, channel: &Channel) -> (i64, String) {
        let counted = channel.parent.as_ref().filter(|_| channel.kind == "thread");
        (self.me.id, counted.unwrap_or(&channel.id).clone())
    }

    /// Slow mode and the message window, before anything is posted.
    fn pace(&mut self, channel: &Channel) -> Result<(), Stop> {
        let at = self.at;
        let slot = self.slot(channel);
        if channel.slowmode > 0 && !self.me.can(&channel.id, Permission::BypassSlowmode) {
            let ready =
                self.state.posted.get(&slot).copied().unwrap_or(0) + channel.slowmode * 1000;
            if at < ready {
                return Err(Stop::Extra(
                    "slow_mode",
                    format!(
                        "Slow mode is on: one message every {} seconds.",
                        channel.slowmode
                    ),
                    json!({"retryAfter":ready - at}),
                ));
            }
        }
        self.window()
    }

    /// The message window alone: so many messages (and new threads) in a while.
    fn window(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        // Anyone quiet for longer than every window can be forgotten.
        if self.state.spam.len() > 10_000 {
            let recent =
                |times: &[i64], window| times.last().is_some_and(|then| at - then < window);
            self.state.spam.retain(|_, spam| {
                recent(&spam.messages, TEXT_WINDOW)
                    || recent(&spam.attachments, ATTACH_WINDOW)
                    || recent(&spam.strikes, STRIKE_WINDOW)
            });
        }
        let spam = self.state.spam.entry(self.me.id).or_default();
        spam.messages.retain(|then| at - then < TEXT_WINDOW);
        spam.attachments.retain(|then| at - then < ATTACH_WINDOW);
        let (sent, first) = (spam.messages.len(), spam.messages.first().copied());
        let window = setting(tx, "spamMessages", 8.0)?;
        if window > 0.0 && sent as f64 >= window {
            let wait = first.unwrap_or(at) + TEXT_WINDOW - at;
            return Err(self.spam(
                "slow_down",
                "You're sending messages too quickly.".into(),
                Some(wait),
            ));
        }
        Ok(())
    }

    /// Counts a message just posted towards slow mode and the windows.
    fn posted(&mut self, channel: &Channel, attachments: usize) {
        let at = self.at;
        self.counted(attachments);
        let slot = self.slot(channel);
        self.state.posted.insert(slot, at);
        self.state.typed.remove(&self.request.device);
        // Slow mode never lasts longer than its maximum, so older entries can go.
        if self.state.posted.len() > 10_000 {
            self.state
                .posted
                .retain(|_, then| at - *then <= SLOWMODE_MAX * 1000);
        }
    }

    /// Counts a message (or a new thread) towards the windows.
    fn counted(&mut self, attachments: usize) {
        let at = self.at;
        let spam = self.state.spam.entry(self.me.id).or_default();
        spam.messages.push(at);
        spam.attachments.extend((0..attachments).map(|_| at));
    }

    /// Posting in a thread keeps it active and brings an archived one back;
    /// a locked one stays put.
    fn thread_posted(&mut self, channel: &Channel) -> Result<(), Refused> {
        if channel.kind != "thread" {
            return Ok(());
        }
        let reopen = channel.archived && !channel.locked;
        self.tx
            .execute(
                "UPDATE channels SET active_at=?1, archived=CASE WHEN ?2 THEN 0 ELSE archived END WHERE id=?3",
                params![self.at, reopen, channel.id],
            )
            .map_err(failed)?;
        if reopen {
            self.thread_changed(&channel.id)?;
        }
        Ok(())
    }

    fn send(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let record = &self.request.record;
        let channel = self.me.visible(tx, &record["channelId"])?;
        let name = &channel.name;
        self.may_post(&channel)?;
        let mut attachments: Vec<String> = Vec::new();
        if !record["attachmentIds"].is_null() {
            let missing = || stop("invalid", "An attachment is missing. Attach it again.");
            let Some(ids) = record["attachmentIds"]
                .as_array()
                .filter(|ids| ids.len() <= ATTACHMENTS_MAX)
            else {
                return stop(
                    "invalid",
                    format!("A message can carry up to {ATTACHMENTS_MAX} attachments."),
                );
            };
            if !ids.is_empty() {
                self.me.require(
                    &channel.id,
                    Permission::Attach,
                    format!("You can't attach files in {name}."),
                )?;
            }
            for id in ids {
                let Some(id) = id.as_str() else {
                    return missing();
                };
                let found = tx
                    .prepare_cached("SELECT 1 FROM attachments WHERE id=?1 AND uploader_id=?2 AND message_id IS NULL AND channel_id=?3")
                    .and_then(|mut s| s.exists(params![id, self.me.id, channel.id]))
                    .map_err(failed)?;
                if !found {
                    return missing();
                }
                if !attachments.iter().any(|known| known == id) {
                    attachments.push(id.to_owned());
                }
            }
        }
        let preview = preview_id(&record["previewIds"], &attachments)?;
        if let Some(id) = &preview {
            self.me.require(
                &channel.id,
                Permission::Attach,
                format!("You can't attach files in {name}."),
            )?;
            let found: Option<(String, i64)> = tx
                .prepare_cached("SELECT kind,size FROM attachments WHERE id=?1 AND uploader_id=?2 AND message_id IS NULL AND channel_id=?3")
                .and_then(|mut s| {
                    s.query_row(params![id, self.me.id, channel.id], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional()
                })
                .map_err(failed)?;
            match found {
                None => return stop("invalid", "The link preview is missing. Make it again."),
                Some((kind, size)) if kind != "image" || size > PREVIEW_MAX => {
                    return stop("invalid", "A link preview is an image of up to 512 KB.");
                }
                Some(_) => {}
            }
        }
        let command = match &record["command"] {
            Value::Null => None,
            _ if crate::bot::is(self.request.actor) => {
                return stop("forbidden", "A bot can't use commands.");
            }
            wanted => {
                self.me.require(
                    &channel.id,
                    Permission::UseCommands,
                    format!("You can't use commands in {name}."),
                )?;
                Some(crate::command::asked(tx, wanted, &channel.id)?.to_string())
            }
        };
        let sealed = self.sealed(&channel.id)?;
        let mentions = parse_mentions(&record["mentions"])?;
        self.check_mentions(&channel.id, mentions.as_ref())?;
        self.pace(&channel)?;
        let attached = self
            .state
            .spam
            .entry(self.me.id)
            .or_default()
            .attachments
            .clone();
        let limit = setting(tx, "spamAttachments", 10.0)?;
        if !attachments.is_empty()
            && limit > 0.0
            && (attached.len() + attachments.len()) as f64 > limit
        {
            let over = (attached.len() + attachments.len()) as i64 - limit as i64 - 1;
            let until = attached.get(over.max(0) as usize).copied().unwrap_or(at);
            let message = "You're sending attachments too quickly.".into();
            return Err(self.spam("slow_down", message, Some(until + ATTACH_WINDOW - at)));
        }
        let mut reply = None;
        if !record["replyTo"].is_null() {
            match row(tx, &record["replyTo"])? {
                Some(original) if original.channel == channel.id => reply = Some(original.id),
                _ => return stop("not_found", "The message you replied to no longer exists."),
            }
        }
        self.posted(&channel, attachments.len());
        let stored = mentions
            .as_ref()
            .map(|mentions| mentions.json().to_string());
        tx.execute(
            "INSERT INTO messages (channel_id,author_id,body,sealed,created_at,reply_to,mentions,command) VALUES (?1,?2,'',?3,?4,?5,?6,?7)",
            params![channel.id, self.me.id, sealed.to_string(), at, reply, stored, command],
        )
        .map_err(failed)?;
        let id = tx.last_insert_rowid();
        for (position, attachment) in attachments.iter().enumerate() {
            tx.execute(
                "UPDATE attachments SET message_id=?1, position=?2 WHERE id=?3 AND message_id IS NULL",
                params![id, position as i64, attachment],
            )
            .map_err(failed)?;
        }
        if let Some(preview) = &preview {
            tx.execute(
                "UPDATE attachments SET message_id=?1, position=0 WHERE id=?2 AND message_id IS NULL",
                params![-id, preview],
            )
            .map_err(failed)?;
        }
        self.thread_posted(&channel)?;
        let sent = message(tx, id)?;
        self.tell(&channel.id, json!({"event":"message","message":sent}));
        self.notify(id, &channel.id, mentions.as_ref())?;
        if channel.kind == "thread" {
            self.origin_changed(&channel)?;
        }
        self.out.reply.insert("message".into(), sent);
        Ok(())
    }

    /// The author replaces the sealed text; new mentions count, ones
    /// already counted never do again. Only where they may still post;
    /// not counted in the message window, so fixing typos is never a
    /// strike: the request budget is its only rate limit.
    fn edit(&mut self) -> Result<(), Stop> {
        let tx = self.tx;
        let record = &self.request.record;
        let current = self.current(&record["messageId"])?;
        if current.author != self.me.id {
            return stop("forbidden", "You can only edit your own messages.");
        }
        let poll = tx
            .prepare_cached("SELECT 1 FROM polls WHERE message_id=?1")
            .and_then(|mut s| s.exists([current.id]))
            .map_err(failed)?;
        if poll {
            return stop("invalid", "A poll can't be edited.");
        }
        let Some(channel) = channel(tx, &current.channel)? else {
            return stop("not_found", "That message no longer exists.");
        };
        self.may_post(&channel)?;
        if !record["command"].is_null() {
            return stop("invalid", "An edit can't use a command. Send it again.");
        }
        // An edit can only take the link preview away, with `previewIds: []`.
        let drop_preview = match &record["previewIds"] {
            Value::Null => false,
            Value::Array(ids) if ids.is_empty() => true,
            _ => return stop("invalid", "An edit can only remove a link preview."),
        };
        let sealed = self.sealed(&current.channel)?;
        let mentions = parse_mentions(&record["mentions"])?;
        self.check_mentions(&current.channel, mentions.as_ref())?;
        let at = self.at;
        if drop_preview {
            let gone: Vec<String> = tx
                .prepare_cached("DELETE FROM attachments WHERE message_id=?1 RETURNING id")
                .and_then(|mut s| s.query_map([-current.id], |r| r.get(0))?.collect())
                .map_err(failed)?;
            self.out.remove.extend(gone);
        }
        let stored = mentions
            .as_ref()
            .map(|mentions| mentions.json().to_string());
        tx.execute(
            "UPDATE messages SET body='', sealed=?1, mentions=?2, edited_at=?3 WHERE id=?4 AND deleted_at IS NULL",
            params![sealed.to_string(), stored, at, current.id],
        )
        .map_err(failed)?;
        let edited = message(tx, current.id)?;
        self.tell(
            &current.channel,
            json!({"event":"message.updated","message":edited,"edited":true}),
        );
        self.notify(current.id, &current.channel, mentions.as_ref())?;
        self.out.reply.insert("message".into(), edited);
        Ok(())
    }

    /// The row stays so the conversation still reads in order; the text,
    /// reactions, pin, mentions, attachments and any poll go.
    fn delete(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let current = self.current(&self.request.record["messageId"])?;
        if current.author != self.me.id {
            let message = "You can only delete your own messages.".into();
            self.me
                .require(&current.channel, Permission::ManageText, message)?;
        }
        let mentioned: Vec<i64> = tx
            .prepare_cached("SELECT member_id FROM message_mentions WHERE message_id=?1")
            .and_then(|mut s| s.query_map([current.id], |r| r.get(0))?.collect())
            .map_err(failed)?;
        for member in mentioned {
            let lowered = tx
                .execute(
                    "UPDATE read_markers SET mentions=MAX(mentions-1,0) WHERE member_id=?1 AND channel_id=?2 AND last_read_id<?3 AND mentions>0",
                    params![member, current.channel, current.id],
                )
                .map_err(failed)?;
            if lowered > 0 {
                self.out
                    .members
                    .push((member as u64, marker(tx, member, &current.channel)?));
            }
        }
        let files: Vec<String> = tx
            .prepare_cached("SELECT id FROM attachments WHERE message_id IN (?1,-?1)")
            .and_then(|mut s| s.query_map([current.id], |r| r.get(0))?.collect())
            .map_err(failed)?;
        self.out.remove.extend(files);
        for sql in [
            "DELETE FROM message_mentions WHERE message_id=?1",
            "DELETE FROM reactions WHERE message_id=?1",
            "DELETE FROM attachments WHERE message_id IN (?1,-?1)",
            "DELETE FROM polls WHERE message_id=?1",
        ] {
            tx.execute(sql, [current.id]).map_err(failed)?;
        }
        tx.execute(
            "UPDATE messages SET body='', sealed=NULL, mentions=NULL, command=NULL, pinned_at=NULL, pinned_by=NULL, deleted_at=?1 WHERE id=?2 AND deleted_at IS NULL",
            params![at, current.id],
        )
        .map_err(failed)?;
        self.tell(
            &current.channel,
            json!({"event":"message.updated","message":message(tx, current.id)?}),
        );
        if current.pinned_at.is_some() {
            self.tell(
                &current.channel,
                json!({"event":"pins","channelId":current.channel}),
            );
        }
        if current.author != self.me.id {
            let detail = format!("{} in {}", current.username, current.channel);
            self.log(&self.request.label(), "message.delete", &detail)?;
        }
        if let Some(thread) = channel(tx, &current.channel)?.filter(|c| c.kind == "thread") {
            self.origin_changed(&thread)?;
        }
        Ok(())
    }

    fn react(&mut self, on: bool) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let record = &self.request.record;
        let current = self.current(&record["messageId"])?;
        let emoji = record["emoji"].as_str().unwrap_or("").trim();
        let custom = custom_emoji(emoji);
        // Taking a reaction back needs no check: one whose emoji was
        // deleted can still go.
        let known = match custom {
            _ if !on => true,
            Some(name) => tx
                .prepare_cached("SELECT 1 FROM emojis WHERE name=?1")
                .and_then(|mut s| s.exists([name]))
                .map_err(failed)?,
            None => false,
        };
        if !known && !(emoji.encode_utf16().count() <= 32 && standard_emoji(emoji)) {
            return stop("invalid", "That is not an emoji.");
        }
        if on {
            let message = "You can't react in this channel.".into();
            self.me
                .require(&current.channel, Permission::React, message)?;
            self.me.not_timed_out(tx, at)?;
        }
        self.burst("You're reacting too quickly.")?;
        if on {
            let (used, distinct): (bool, i64) = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM reactions WHERE message_id=?1 AND emoji=?2),
                    (SELECT COUNT(DISTINCT emoji) FROM reactions WHERE message_id=?1)",
                    params![current.id, emoji],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(failed)?;
            if !used && distinct >= REACTIONS_MAX {
                return stop("full", format!("A message can have up to {REACTIONS_MAX} different reactions."));
            }
            tx.execute(
                "INSERT OR IGNORE INTO reactions (message_id,user_id,emoji,created_at) VALUES (?1,?2,?3,?4)",
                params![current.id, self.me.id, emoji, at],
            )
        } else {
            tx.execute(
                "DELETE FROM reactions WHERE message_id=?1 AND user_id=?2 AND emoji=?3",
                params![current.id, self.me.id, emoji],
            )
        }
        .map_err(failed)?;
        self.tell(
            &current.channel,
            json!({"event":"message.updated","message":message(tx, current.id)?}),
        );
        Ok(())
    }

    /// Reactions and votes: up to REACT_BURST from one device in the window.
    fn burst(&mut self, message: &str) -> Result<(), Stop> {
        let at = self.at;
        let recent = self
            .state
            .reacted
            .entry(self.request.device.clone())
            .or_default();
        recent.retain(|then| at - then < TEXT_WINDOW);
        if recent.len() >= REACT_BURST {
            return Err(Stop::Extra(
                "slow_down",
                message.into(),
                json!({"retryAfter":recent[0] + TEXT_WINDOW - at}),
            ));
        }
        recent.push(at);
        if self.state.reacted.len() > 10_000 {
            self.state
                .reacted
                .retain(|_, times| times.last().is_some_and(|then| at - then < TEXT_WINDOW));
        }
        Ok(())
    }

    /// A poll: a plain message (older apps show its body) with a question,
    /// answers and an end. Needs text.send and poll.create, and is paced
    /// as a message is.
    fn create_poll(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let record = &self.request.record;
        let channel = self.me.visible(tx, &record["channelId"])?;
        self.may_post(&channel)?;
        let name = &channel.name;
        self.me.require(
            &channel.id,
            Permission::CreatePoll,
            format!("You can't create polls in {name}."),
        )?;
        let question = name_text(&record["question"], POLL_QUESTION, "A poll question")?;
        let Some(given) = record["answers"]
            .as_array()
            .filter(|list| POLL_ANSWERS.contains(&list.len()))
        else {
            return stop(
                "invalid",
                format!(
                    "A poll has {} to {} answers.",
                    POLL_ANSWERS.start(),
                    POLL_ANSWERS.end()
                ),
            );
        };
        let mut answers = Vec::new();
        for answer in given {
            answers.push(name_text(answer, POLL_ANSWER, "An answer")?);
        }
        let multi = match &record["multi"] {
            Value::Null => false,
            Value::Bool(multi) => *multi,
            _ => return stop("invalid", "`multi` is true or false."),
        };
        let hours = record["hours"]
            .as_f64()
            .filter(|n| n.fract() == 0.0 && POLL_HOURS.contains(&(*n as i64)));
        let Some(hours) = hours.map(|n| n as i64) else {
            return stop(
                "invalid",
                "A poll runs for 1, 4, 8, 24, 72, 168 or 336 hours.",
            );
        };
        self.pace(&channel)?;
        self.posted(&channel, 0);
        let body = format!("\u{1f4ca} Poll: {question} (update Invid Desktop to vote)");
        tx.execute(
            "INSERT INTO messages (channel_id,author_id,body,sealed,created_at) VALUES (?1,?2,?3,NULL,?4)",
            params![channel.id, self.me.id, body, at],
        )
        .map_err(failed)?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO polls (message_id,question,multi,ends_at) VALUES (?1,?2,?3,?4)",
            params![id, question, multi, at + hours * 3_600_000],
        )
        .map_err(failed)?;
        for (position, text) in answers.iter().enumerate() {
            tx.execute(
                "INSERT INTO poll_answers (message_id,position,text) VALUES (?1,?2,?3)",
                params![id, position as i64, text],
            )
            .map_err(failed)?;
        }
        self.thread_posted(&channel)?;
        let sent = message(tx, id)?;
        self.tell(&channel.id, json!({"event":"message","message":sent}));
        if channel.kind == "thread" {
            self.origin_changed(&channel)?;
        }
        self.out.reply.insert("message".into(), sent);
        Ok(())
    }

    /// The poll on a message this person can see: (multi, answers, ended).
    fn poll_of(&mut self, current: &Row) -> Result<(bool, i64, bool), Stop> {
        let found: Option<(bool, i64, Option<i64>, i64)> = (self.tx)
            .query_row(
                "SELECT multi,ends_at,ended_at,(SELECT COUNT(*) FROM poll_answers a WHERE a.message_id=p.message_id)
                FROM polls p WHERE message_id=?1",
                [current.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(failed)?;
        match found {
            Some((multi, ends_at, ended_at, count)) => {
                Ok((multi, count, ended_at.is_some() || self.at >= ends_at))
            }
            None => stop("invalid", "That message is not a poll."),
        }
    }

    /// Replaces this person's votes on a poll; none takes their vote back.
    fn vote(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let record = &self.request.record;
        let current = self.current(&record["messageId"])?;
        let (multi, count, ended) = self.poll_of(&current)?;
        let Some(given) = record["answers"].as_array() else {
            return stop("invalid", "`answers` is a list of answer numbers.");
        };
        let mut chosen: Vec<i64> = Vec::new();
        for answer in given {
            let answer = whole(answer, 0, count - 1, "An answer")?;
            if chosen.contains(&answer) {
                return stop("invalid", "Each answer can be chosen once.");
            }
            chosen.push(answer);
        }
        if chosen.len() > 1 && !multi {
            return stop("invalid", "This poll takes one answer.");
        }
        if ended {
            return stop("invalid", "This poll has ended.");
        }
        let locked = channel(tx, &current.channel)?.is_some_and(|c| c.kind == "thread" && c.locked);
        if locked && !self.me.can(&current.channel, Permission::ManageText) {
            return stop("forbidden", "This thread is locked.");
        }
        self.me.not_timed_out(tx, at)?;
        self.burst("You're voting too quickly.")?;
        tx.execute(
            "DELETE FROM poll_votes WHERE message_id=?1 AND member_id=?2
            AND position NOT IN (SELECT value FROM json_each(?3))",
            params![current.id, self.me.id, json!(chosen).to_string()],
        )
        .map_err(failed)?;
        for answer in &chosen {
            tx.execute(
                "INSERT OR IGNORE INTO poll_votes (message_id,position,member_id,voted_at) VALUES (?1,?2,?3,?4)",
                params![current.id, answer, self.me.id, at],
            )
            .map_err(failed)?;
        }
        let updated = message(tx, current.id)?;
        self.tell(
            &current.channel,
            json!({"event":"message.updated","message":updated}),
        );
        self.out.reply.insert("message".into(), updated);
        Ok(())
    }

    /// Its author, or whoever may delete others' messages, ends a poll early.
    fn end_poll(&mut self) -> Result<(), Stop> {
        let tx = self.tx;
        let current = self.current(&self.request.record["messageId"])?;
        let (_, _, ended) = self.poll_of(&current)?;
        if current.author != self.me.id {
            let message = "You can only end your own polls.".into();
            self.me
                .require(&current.channel, Permission::ManageText, message)?;
        }
        if !ended {
            tx.execute(
                "UPDATE polls SET ended_at=?1 WHERE message_id=?2 AND ended_at IS NULL",
                params![self.at, current.id],
            )
            .map_err(failed)?;
            if current.author != self.me.id {
                let detail = format!("{} in {}", current.username, current.channel);
                self.log(&self.request.label(), "poll.end", &detail)?;
            }
        }
        let updated = message(tx, current.id)?;
        if !ended {
            self.tell(
                &current.channel,
                json!({"event":"message.updated","message":updated.clone()}),
            );
        }
        self.out.reply.insert("message".into(), updated);
        Ok(())
    }

    /// Needs text.manage; at most PINS_MAX a channel.
    fn pin(&mut self, on: bool) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let current = self.current(&self.request.record["messageId"])?;
        let message_ = "You can't pin messages in this channel.".into();
        self.me
            .require(&current.channel, Permission::ManageText, message_)?;
        if on == current.pinned_at.is_some() {
            return Ok(());
        }
        if on {
            let pinned: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM messages WHERE channel_id=?1 AND pinned_at IS NOT NULL",
                    [&current.channel],
                    |r| r.get(0),
                )
                .map_err(failed)?;
            if pinned >= PINS_MAX {
                return stop(
                    "full",
                    format!("A channel can have up to {PINS_MAX} pinned messages."),
                );
            }
            tx.execute(
                "UPDATE messages SET pinned_at=?1, pinned_by=?2 WHERE id=?3 AND pinned_at IS NULL",
                params![at, self.me.id, current.id],
            )
        } else {
            tx.execute(
                "UPDATE messages SET pinned_at=NULL, pinned_by=NULL WHERE id=?1",
                [current.id],
            )
        }
        .map_err(failed)?;
        let detail = format!("{} in {}", current.username, current.channel);
        let action = if on { "message.pin" } else { "message.unpin" };
        self.log(&self.request.label(), action, &detail)?;
        self.tell(
            &current.channel,
            json!({"event":"message.updated","message":message(tx, current.id)?}),
        );
        self.tell(
            &current.channel,
            json!({"event":"pins","channelId":current.channel}),
        );
        Ok(())
    }

    /// A page before, after or around a message, or the latest, oldest first.
    fn history(&mut self) -> Result<(), Stop> {
        let tx = self.tx;
        let record = &self.request.record;
        let channel = self.me.visible(tx, &record["channelId"])?.id;
        let mut cursor = None;
        for key in ["before", "after", "around"] {
            if record[key].is_null() {
                continue;
            }
            if cursor.is_some() {
                return stop("invalid", "Page history by one of before, after or around.");
            }
            cursor = Some((key, whole(&record[key], 0, MAX_SAFE, &format!("`{key}`"))?));
        }
        let limit = match &record["limit"] {
            Value::Null => HISTORY_PAGE,
            limit => whole(limit, 1, HISTORY_MAX, "`limit`")?,
        };
        let older = |below: i64, count: i64| -> Result<Vec<Row>, Refused> {
            let mut found = rows(
                tx,
                "WHERE g.channel_id=?1 AND g.id<?2 ORDER BY g.id DESC LIMIT ?3",
                &[&channel, &below, &count],
            )?;
            found.reverse();
            Ok(found)
        };
        let newer = |from: i64, count: i64| {
            rows(
                tx,
                "WHERE g.channel_id=?1 AND g.id>=?2 ORDER BY g.id LIMIT ?3",
                &[&channel, &from, &count],
            )
        };
        let page = match cursor {
            Some(("after", after)) => newer(after + 1, limit)?,
            Some(("around", around)) => {
                let mut page = older(around, limit / 2)?;
                page.extend(newer(around, limit - limit / 2)?);
                page
            }
            Some((_, before)) => older(before, limit)?,
            None => older(MAX_SAFE, limit)?,
        };
        let exists = |compare: &str, value: i64| -> Result<bool, Refused> {
            tx.prepare_cached(&format!(
                "SELECT 1 FROM messages WHERE channel_id=?1 AND {compare} LIMIT 1"
            ))
            .and_then(|mut s| s.exists(params![channel, value]))
            .map_err(failed)
        };
        let (before, after) = match (page.first(), page.last(), cursor) {
            (Some(first), Some(last), _) => (exists("id<?2", first.id)?, exists("id>?2", last.id)?),
            (_, _, Some(("after", after))) => (exists("id<=?2", after)?, false),
            (_, _, Some(("around", around))) => {
                (exists("id<?2", around)?, exists("id>=?2", around)?)
            }
            (_, _, Some((_, before))) => (false, exists("id>=?2", before)?),
            _ => (false, false),
        };
        let reply = &mut self.out.reply;
        reply.insert("messages".into(), messages(tx, page)?.into());
        reply.insert("hasBefore".into(), before.into());
        reply.insert("hasAfter".into(), after.into());
        reply.insert("hasMore".into(), before.into());
        Ok(())
    }

    /// Moves a read marker forward (never back) and counts the mentions
    /// after it again.
    fn mark(&mut self) -> Result<(), Stop> {
        let tx = self.tx;
        let record = &self.request.record;
        let channel = self.me.visible(tx, &record["channelId"])?.id;
        let found = match whole(&record["messageId"], i64::MIN, i64::MAX, "") {
            Ok(_) => row(tx, &record["messageId"])?,
            Err(_) => None,
        };
        let Some(found) = found.filter(|found| found.channel == channel) else {
            return stop("not_found", "That message is not in this channel.");
        };
        tx.execute(
            "INSERT INTO read_markers (member_id,channel_id,last_read_id,mentions) VALUES (?1,?2,?3,0)
            ON CONFLICT (member_id,channel_id) DO UPDATE SET last_read_id=MAX(last_read_id,excluded.last_read_id)",
            params![self.me.id, channel, found.id],
        )
        .map_err(failed)?;
        tx.execute(
            "UPDATE read_markers SET mentions=(SELECT COUNT(*) FROM message_mentions x JOIN messages g ON g.id=x.message_id
            WHERE x.member_id=?1 AND g.channel_id=?2 AND g.id>read_markers.last_read_id AND g.deleted_at IS NULL)
            WHERE member_id=?1 AND channel_id=?2",
            params![self.me.id, channel],
        )
        .map_err(failed)?;
        self.out
            .members
            .push((self.request.actor, marker(tx, self.me.id, &channel)?));
        Ok(())
    }

    /// A thread off a text or voice channel, from a message or on its own.
    fn create_thread(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let record = &self.request.record;
        let channel = self.me.visible(tx, &record["channelId"])?;
        if channel.kind == "thread" {
            return stop("invalid", "A thread can't have threads of its own.");
        }
        let name = &channel.name;
        self.me.require(
            &channel.id,
            Permission::CreateThread,
            format!("You can't start threads in {name}."),
        )?;
        self.me.require(
            &channel.id,
            Permission::Send,
            format!("You can't send messages in {name}."),
        )?;
        self.me.not_timed_out(tx, at)?;
        let title = name_text(&record["name"], 100, "A thread name")?;
        // Counted in the message window, so threads can't be started in a
        // flood; slow mode is left to the thread's messages, which share
        // the parent's slot.
        self.window()?;
        let mut origin = None;
        if !record["messageId"].is_null() {
            let found = row(tx, &record["messageId"])?
                .filter(|found| !found.deleted && found.channel == channel.id);
            let Some(found) = found else {
                return stop("not_found", "That message no longer exists.");
            };
            if !thread(tx, "c.origin_id=?1", &found.id)?.is_empty() {
                return stop("invalid", "That message already has a thread.");
            }
            origin = Some(found.id);
        }
        self.counted(0);
        let id = random_id("th_", 12)?;
        tx.execute(
            "INSERT INTO channels (id,name,kind,topic,position,parent_id,bitrate,screenshare,is_default,created_at,origin_id,creator_id,active_at)
            VALUES (?1,?2,'thread','',0,?3,64000,0,0,?4,?5,?6,?4)",
            params![id, title, channel.id, at, origin, self.me.id],
        )
        .map_err(failed)?;
        let made = self.thread_changed(&id)?;
        if let Some(origin) = origin {
            self.tell(
                &channel.id,
                json!({"event":"message.updated","message":message(tx, origin)?}),
            );
        }
        // Everyone who sees the channel sees its new thread too.
        self.out.threads = true;
        self.out.reply.insert("thread".into(), made);
        Ok(())
    }

    /// Its starter renames and archives it; text.manage does anything,
    /// including lock.
    fn update_thread(&mut self) -> Result<(), Stop> {
        let (tx, at) = (self.tx, self.at);
        let record = &self.request.record;
        let found = self.me.visible(tx, &record["threadId"])?;
        if found.kind != "thread" {
            return stop("not_found", "That thread no longer exists.");
        }
        let given = |field: &str| record.get(field);
        if !self.me.can(&found.id, Permission::ManageText) {
            if found.creator != Some(self.me.id) {
                return stop(
                    "forbidden",
                    "Only whoever started the thread, or a moderator, can change it.",
                );
            }
            if given("locked").is_some() {
                return stop("forbidden", "Only a moderator can lock or unlock a thread.");
            }
            if record["archived"] == false && found.locked {
                return stop("forbidden", "This thread is locked.");
            }
        }
        let truthy = |value: &Value| match value {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
            Value::String(s) => !s.is_empty(),
            _ => true,
        };
        if let Some(name) = given("name") {
            tx.execute(
                "UPDATE channels SET name=?1 WHERE id=?2",
                params![name_text(name, 100, "A thread name")?, found.id],
            )
            .map_err(failed)?;
        }
        if let Some(archived) = given("archived") {
            // Unarchiving restarts the idle clock.
            let reopened = record["archived"] == false && found.archived;
            tx.execute(
                "UPDATE channels SET archived=?1, active_at=CASE WHEN ?2 THEN ?3 ELSE active_at END WHERE id=?4",
                params![truthy(archived), reopened, at, found.id],
            )
            .map_err(failed)?;
        }
        if let Some(locked) = given("locked") {
            tx.execute(
                "UPDATE channels SET locked=?1 WHERE id=?2",
                params![truthy(locked), found.id],
            )
            .map_err(failed)?;
        }
        // A moderator changing someone else's thread goes in the audit log.
        if found.creator != Some(self.me.id) {
            let mut changed = Vec::new();
            if let Some(name) = given("name") {
                let name = name_text(name, 100, "A thread name")?;
                changed.push(format!("renamed to {name}"));
            }
            for (field, on, off) in [
                ("archived", "archived", "unarchived"),
                ("locked", "locked", "unlocked"),
            ] {
                if let Some(value) = given(field) {
                    changed.push((if truthy(value) { on } else { off }).to_owned());
                }
            }
            if !changed.is_empty() {
                let detail = format!("{}: {}", found.name, changed.join(", "));
                self.log(&self.request.label(), "thread.update", &detail)?;
            }
        }
        let updated = self.thread_changed(&found.id)?;
        if given("name").is_some() {
            self.origin_changed(&found)?;
        }
        self.out.reply.insert("thread".into(), updated);
        Ok(())
    }

    fn run(&mut self) -> Result<(), Stop> {
        let tx = self.tx;
        let record = &self.request.record;
        match record["op"].as_str().unwrap_or("") {
            "text.history" => self.history(),
            "text.send" => self.send(),
            "text.edit" => self.edit(),
            "text.delete" => self.delete(),
            "reaction.add" => self.react(true),
            "reaction.remove" => self.react(false),
            "read.mark" => self.mark(),
            "message.pin" => self.pin(true),
            "message.unpin" => self.pin(false),
            "pins.list" => {
                let channel = self.me.visible(tx, &record["channelId"])?.id;
                let pinned = rows(
                    tx,
                    "WHERE g.channel_id=?1 AND g.pinned_at IS NOT NULL ORDER BY g.pinned_at DESC, g.id DESC",
                    &[&channel],
                )?;
                self.out
                    .reply
                    .insert("messages".into(), messages(tx, pinned)?.into());
                Ok(())
            }
            // Someone who can't post there, or is timed out, types to nobody.
            "typing" => {
                let channel = self.me.visible(tx, &record["channelId"])?.id;
                let last = self
                    .state
                    .typed
                    .get(&self.request.device)
                    .copied()
                    .unwrap_or(0);
                if self.me.can(&channel, Permission::Send)
                    && self.me.not_timed_out(tx, self.at).is_ok()
                    && self.at - last >= TYPING
                {
                    if self.state.typed.len() > 10_000 {
                        self.state.typed.clear();
                    }
                    self.state
                        .typed
                        .insert(self.request.device.clone(), self.at);
                    self.out.typing = Some((channel, self.request.actor));
                }
                Ok(())
            }
            "thread.create" => self.create_thread(),
            "thread.update" => self.update_thread(),
            "poll.create" => self.create_poll(),
            "poll.vote" => self.vote(),
            "poll.end" => self.end_poll(),
            _ => {
                let channel = self.me.visible(tx, &record["channelId"])?;
                if channel.kind == "thread" {
                    return stop("invalid", "A thread has no threads of its own.");
                }
                // Threads with no message for a week are archived as they are listed.
                let idle: Vec<String> = tx
                    .prepare_cached("UPDATE channels SET archived=1 WHERE kind='thread' AND archived=0 AND COALESCE(active_at,created_at)<?1 RETURNING id")
                    .and_then(|mut s| s.query_map([self.at - THREAD_IDLE], |r| r.get(0))?.collect())
                    .map_err(failed)?;
                for id in idle {
                    self.thread_changed(&id)?;
                }
                let filter = match record["archived"] == true {
                    true => {
                        "c.parent_id=?1 AND c.archived=1 ORDER BY COALESCE(c.active_at,c.created_at) DESC"
                    }
                    false => {
                        "c.parent_id=?1 AND c.archived=0 ORDER BY COALESCE(c.active_at,c.created_at) DESC"
                    }
                };
                let list = thread(tx, filter, &channel.id)?;
                self.out.reply.insert("threads".into(), list.into());
                Ok(())
            }
        }
    }
}

/// Tells the people who can see a thread's channel what it is like now.
pub(super) fn thread_changed(
    tx: &Transaction<'_>,
    id: &str,
    out: &mut Applied,
) -> Result<Value, Refused> {
    let thread = thread(tx, "c.id=?1", &id)?
        .into_iter()
        .next()
        .ok_or_else(|| failed(()))?;
    let parent = thread["parentId"].as_str().unwrap_or("").to_owned();
    (out.viewers).push((parent, json!({"event":"thread","thread":thread})));
    Ok(thread)
}

/// `channel.delete` for a thread: someone who manages its text, or the
/// server's channels, removes it with what it kept. False for any other
/// channel, which is not this module's to delete.
pub(super) fn delete_thread(
    tx: &Transaction<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<bool, Refused> {
    let id = i64::try_from(request.actor).map_err(failed)?;
    let found = match request.record["channelId"].as_str() {
        Some(id) => channel(tx, id)?,
        None => None,
    };
    let Some(gone) = found.filter(|found| found.kind == "thread") else {
        return Ok(false);
    };
    let mut access = read_access(tx, id).map_err(failed)?;
    let grants = access.channel(&gone.id);
    let moderates = grants.is_some_and(|grants| {
        grants.contains(Permission::View) && grants.contains(Permission::ManageText)
    });
    if !moderates && !access.server().contains(Permission::ManageChannels) {
        return Err(("forbidden", "You don't have permission to do that.".into()));
    }
    for table in ["files", "attachments"] {
        let stored: Vec<String> = tx
            .prepare(&format!("SELECT id FROM {table} WHERE channel_id=?1"))
            .and_then(|mut s| s.query_map([&gone.id], |r| r.get(0))?.collect())
            .map_err(failed)?;
        out.remove.extend(stored);
        tx.execute(
            &format!("DELETE FROM {table} WHERE channel_id=?1"),
            [&gone.id],
        )
        .map_err(failed)?;
    }
    tx.execute(
        "DELETE FROM channels WHERE id=?1 AND kind='thread'",
        [&gone.id],
    )
    .map_err(failed)?;
    tx.execute(
        "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,'thread.delete',?3)",
        params![now(), request.label(), gone.name],
    )
    .map_err(failed)?;
    if let Some(parent) = &gone.parent {
        out.viewers.push((
            parent.clone(),
            json!({"event":"thread.deleted","threadId":gone.id,"parentId":parent}),
        ));
        if let Some(origin) = gone.origin
            && let Some(found) = rows(tx, "WHERE g.id=?1", &[&origin])?.into_iter().next()
        {
            let updated = messages(tx, vec![found])?.remove(0);
            out.viewers.push((
                parent.clone(),
                json!({"event":"message.updated","message":updated}),
            ));
        }
    }
    Ok(true)
}

/// The name in `:name:`, written as a server emoji's name is.
pub(super) fn custom_emoji(text: &str) -> Option<&str> {
    (text
        .strip_prefix(':')
        .and_then(|rest| rest.strip_suffix(':')))
    .filter(|name| (2..=32).contains(&name.len()))
    .filter(|name| {
        name.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

/// One emoji character with its modifiers and joiners.
pub(super) fn standard_emoji(text: &str) -> bool {
    let all: Vec<char> = text.chars().collect();
    let regional = |c: char| ('\u{1f1e6}'..='\u{1f1ff}').contains(&c);
    let keycap = |c: char| matches!(c, '#' | '*' | '0'..='9');
    let start = match all.as_slice() {
        [first, ..] if pictographic(*first) || regional(*first) => 1,
        [first, '\u{fe0f}', '\u{20e3}', ..] if keycap(*first) => 3,
        [first, '\u{20e3}', ..] if keycap(*first) => 2,
        _ => return false,
    };
    all[start..].iter().all(|c| {
        pictographic(*c)
            || regional(*c)
            || ('\u{1f3fb}'..='\u{1f3ff}').contains(c)
            || matches!(c, '\u{200d}' | '\u{fe0f}' | '\u{20e3}')
    })
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    state: &mut State,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let id = i64::try_from(request.actor).map_err(failed)?;
    let mut work = Work {
        tx,
        state,
        request,
        out,
        me: Me {
            id,
            name: &request.actor_name,
            access: read_access(tx, id).map_err(failed)?,
        },
        at: now(),
    };
    match work.run() {
        Ok(()) => Ok(()),
        Err(Stop::Plain(refused)) => Err(refused),
        Err(Stop::Extra(code, message, extra)) => {
            let extra = extra.as_object().cloned().unwrap_or_else(Map::new);
            // Only what the refusal itself decided is kept: a time-out.
            let states = std::mem::take(&mut work.out.states);
            *work.out = Applied {
                states,
                refusal: Some((code, message, extra)),
                ..Applied::default()
            };
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn preview_ids_name_one_image_apart_from_the_attachments() {
        let attached = vec!["att_a".to_owned()];
        let code = |value: Value| preview_id(&value, &attached);
        assert_eq!(code(Value::Null), Ok(None));
        assert_eq!(code(json!([])), Ok(None));
        assert_eq!(code(json!(["att_b"])), Ok(Some("att_b".to_owned())));
        for (value, text) in [
            (
                json!(["att_a"]),
                "A link preview can't also be an attachment.",
            ),
            (
                json!(["att_b", "att_c"]),
                "A message can carry one link preview.",
            ),
            (
                json!(["att_b", "att_b"]),
                "A message can carry one link preview.",
            ),
            (json!([7]), "The link preview is missing. Make it again."),
            (json!("att_b"), "`previewIds` is a list of attachment ids."),
            (json!({}), "`previewIds` is a list of attachment ids."),
        ] {
            assert_eq!(code(value), Err(("invalid", text.to_owned())));
        }
    }

    /// A new store with ana (1), ben (2) and cy (3), and its Lobby.
    fn server() -> (std::path::PathBuf, Connection, String) {
        let dir =
            std::env::temp_dir().join(format!("invid-polls-{}", crate::store::token(8).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let db = crate::store::open(&dir.join("voice.db")).unwrap();
        db.execute_batch(
            "INSERT INTO members (id,username,first_seen,last_seen) VALUES (1,'ana',0,0),(2,'ben',0,0),(3,'cy',0,0)",
        )
        .unwrap();
        let lobby = db
            .query_row("SELECT id FROM channels WHERE name='Lobby'", [], |r| {
                r.get(0)
            })
            .unwrap();
        (dir, db, lobby)
    }

    /// What a request answered, and what it told each channel's viewers.
    #[derive(Debug)]
    struct Done {
        reply: Map<String, Value>,
        viewers: Vec<(String, Value)>,
    }

    /// One request from `actor`, committed unless refused.
    fn ask(
        db: &mut Connection,
        state: &mut State,
        actor: u64,
        record: Value,
    ) -> Result<Done, (&'static str, String)> {
        let tx = db.transaction().unwrap();
        let request = Request {
            actor,
            actor_name: format!("member{actor}"),
            panel: false,
            record,
            online: vec![1, 2, 3],
            device: format!("device{actor}"),
            devices: Vec::new(),
            kicked: Vec::new(),
            storage: false,
            generations: HashMap::new(),
        };
        let mut out = Applied::default();
        apply(&tx, state, &request, &mut out)?;
        if let Some((code, message, _)) = out.refusal.take() {
            return Err((code, message));
        }
        tx.commit().unwrap();
        Ok(Done {
            reply: out.reply,
            viewers: out.viewers,
        })
    }

    fn create(lobby: &str, multi: bool) -> Value {
        json!({"op":"poll.create","channelId":lobby,"question":"  Lunch? ","answers":["Pizza"," Tacos ","Soup"],"multi":multi,"hours":24})
    }

    fn voters(message: &Value) -> Vec<Vec<i64>> {
        (message["poll"]["answers"].as_array().unwrap().iter())
            .map(|answer| {
                (answer["voters"].as_array().unwrap().iter())
                    .map(|v| v.as_i64().unwrap())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn a_poll_is_a_message_with_a_question_answers_and_an_end() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        let made = ask(&mut db, &mut state, 1, create(&lobby, false)).unwrap();
        let sent = &made.reply["message"];
        assert_eq!(made.viewers.len(), 1);
        assert_eq!(
            made.viewers[0],
            (lobby.clone(), json!({"event":"message","message":sent}))
        );
        assert_eq!(
            sent["body"],
            "\u{1f4ca} Poll: Lunch? (update Invid Desktop to vote)"
        );
        assert_eq!(sent["sealed"], Value::Null);
        let created = sent["createdAt"].as_i64().unwrap();
        assert_eq!(
            sent["poll"],
            json!({"question":"Lunch?","multi":false,"endsAt":created + 24 * 3_600_000,"ended":false,
                "answers":[{"text":"Pizza","voters":[]},{"text":"Tacos","voters":[]},{"text":"Soup","voters":[]}]})
        );
        // History, and a reply's preview, carry it too.
        let history = ask(
            &mut db,
            &mut state,
            2,
            json!({"op":"text.history","channelId":lobby}),
        )
        .unwrap();
        assert_eq!(history.reply["messages"][0]["poll"], sent["poll"]);
        let id = sent["id"].as_i64().unwrap();
        db.execute(
            "INSERT INTO messages (channel_id,author_id,body,sealed,created_at,reply_to) VALUES (?1,2,'',NULL,1,?2)",
            params![lobby, id],
        )
        .unwrap();
        let history = ask(
            &mut db,
            &mut state,
            2,
            json!({"op":"text.history","channelId":lobby}),
        )
        .unwrap();
        let reply = &history.reply["messages"][1];
        assert_eq!(reply["replyTo"]["body"], "Lunch?");
        assert!(reply.get("poll").is_none());
        // A poll can't be edited.
        let edit = json!({"op":"text.edit","messageId":id,"sealed":{}});
        assert_eq!(
            ask(&mut db, &mut state, 1, edit).unwrap_err().1,
            "A poll can't be edited."
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn polls_are_checked_before_they_are_made() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        let with = |change: Value| {
            let mut record = create(&lobby, false);
            for (key, value) in change.as_object().unwrap() {
                record[key] = value.clone();
            }
            record
        };
        for change in [
            json!({"question":"   "}),
            json!({"question":"q".repeat(301)}),
            json!({"answers":["Only one"]}),
            json!({"answers":(0..11).map(|n| n.to_string()).collect::<Vec<_>>()}),
            json!({"answers":["Fine", " "]}),
            json!({"answers":["Fine", "a".repeat(56)]}),
            json!({"answers":"Pizza"}),
            json!({"hours":2}),
            json!({"hours":24.5}),
            json!({"hours":null}),
            json!({"multi":"yes"}),
        ] {
            let refused = ask(&mut db, &mut state, 1, with(change.clone()));
            assert_eq!(refused.unwrap_err().0, "invalid", "{change}");
        }
        // The longest of each is fine.
        let longest = with(
            json!({"question":"q".repeat(300),"answers":(0..10).map(|_| "a".repeat(55)).collect::<Vec<_>>(),"hours":336}),
        );
        assert!(ask(&mut db, &mut state, 1, longest).is_ok());
        let unknown = with(json!({"channelId":"ch_nowhere"}));
        assert_eq!(
            ask(&mut db, &mut state, 1, unknown).unwrap_err().0,
            "not_found"
        );
        // A role without poll.create, or a channel that takes it away, can't.
        db.execute_batch(
            "UPDATE roles SET permissions='[\"channel.view\",\"text.send\"]' WHERE id='everyone'",
        )
        .unwrap();
        let refused = ask(&mut db, &mut state, 2, create(&lobby, false)).unwrap_err();
        assert_eq!(
            refused,
            ("forbidden", "You can't create polls in Lobby.".into())
        );
        db.execute_batch(
            "INSERT INTO roles (id,name,permissions,position) VALUES ('pollsters','Pollsters','[\"poll.create\"]',1);
            INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (2,'pollsters',0,'test');",
        )
        .unwrap();
        assert!(ask(&mut db, &mut state, 2, create(&lobby, false)).is_ok());
        db.execute(
            "INSERT INTO channel_overrides (channel_id,target,allow,deny) VALUES (?1,'pollsters','[]','[\"poll.create\"]')",
            [&lobby],
        )
        .unwrap();
        assert_eq!(
            ask(&mut db, &mut state, 2, create(&lobby, false))
                .unwrap_err()
                .0,
            "forbidden"
        );
        // poll.create alone isn't enough: it needs text.send.
        db.execute_batch(
            "DELETE FROM channel_overrides;
            UPDATE roles SET permissions='[\"channel.view\",\"poll.create\"]' WHERE id='everyone'",
        )
        .unwrap();
        let refused = ask(&mut db, &mut state, 3, create(&lobby, false)).unwrap_err();
        assert_eq!(
            refused,
            ("forbidden", "You can't send messages in Lobby.".into())
        );
        // Someone timed out can't, and slow mode holds.
        db.execute_batch(
            "UPDATE roles SET permissions='[\"channel.view\",\"text.send\",\"poll.create\"]' WHERE id='everyone';
            UPDATE members SET timeout_until=9e15 WHERE id=3",
        )
        .unwrap();
        assert_eq!(
            ask(&mut db, &mut state, 3, create(&lobby, false))
                .unwrap_err()
                .0,
            "timed_out"
        );
        db.execute("UPDATE channels SET slowmode=60 WHERE id=?1", [&lobby])
            .unwrap();
        db.execute("UPDATE members SET timeout_until=NULL", [])
            .unwrap();
        assert!(ask(&mut db, &mut state, 3, create(&lobby, false)).is_ok());
        assert_eq!(
            ask(&mut db, &mut state, 3, create(&lobby, false))
                .unwrap_err()
                .0,
            "slow_mode"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn votes_change_come_back_and_stop_when_the_poll_ends() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        let single = ask(&mut db, &mut state, 1, create(&lobby, false))
            .unwrap()
            .reply["message"]["id"]
            .clone();
        let multi = ask(&mut db, &mut state, 1, create(&lobby, true))
            .unwrap()
            .reply["message"]["id"]
            .clone();
        let mut vote = |who: u64, id: &Value, answers: Value| {
            ask(
                &mut db,
                &mut state,
                who,
                json!({"op":"poll.vote","messageId":id,"answers":answers}),
            )
        };
        // One vote each, in the order they came.
        let voted = vote(2, &single, json!([1])).unwrap();
        assert_eq!(voters(&voted.reply["message"]), [vec![], vec![2], vec![]]);
        assert_eq!(voted.viewers[0].1["event"], "message.updated");
        assert_eq!(voted.viewers[0].1["message"], voted.reply["message"]);
        let voted = vote(3, &single, json!([1])).unwrap();
        assert_eq!(
            voters(&voted.reply["message"]),
            [vec![], vec![2, 3], vec![]]
        );
        // A changed vote moves; an empty one takes it back.
        let voted = vote(2, &single, json!([0])).unwrap();
        assert_eq!(voters(&voted.reply["message"]), [vec![2], vec![3], vec![]]);
        let voted = vote(3, &single, json!([])).unwrap();
        assert_eq!(voters(&voted.reply["message"]), [vec![2], vec![], vec![]]);
        // One answer only, each once, and only answers that exist.
        for answers in [
            json!([0, 1]),
            json!([3]),
            json!([-1]),
            json!(["0"]),
            json!(0),
            json!([0.5]),
        ] {
            assert_eq!(
                vote(2, &single, answers.clone()).unwrap_err().0,
                "invalid",
                "{answers}"
            );
        }
        assert_eq!(vote(2, &multi, json!([1, 1])).unwrap_err().0, "invalid");
        // Several when the poll takes several; keeping one keeps its place.
        let voted = vote(2, &multi, json!([0, 2])).unwrap();
        assert_eq!(voters(&voted.reply["message"]), [vec![2], vec![], vec![2]]);
        vote(3, &multi, json!([0])).unwrap();
        let voted = vote(2, &multi, json!([1, 0])).unwrap();
        assert_eq!(
            voters(&voted.reply["message"]),
            [vec![2, 3], vec![2], vec![]]
        );
        // Not a poll, or not visible.
        let other = json!(9999);
        assert_eq!(vote(2, &other, json!([0])).unwrap_err().0, "not_found");
        drop(vote);
        db.execute(
            "INSERT INTO messages (id,channel_id,author_id,body,created_at) VALUES (500,?1,1,'',1)",
            [&lobby],
        )
        .unwrap();
        let plain = json!({"op":"poll.vote","messageId":500,"answers":[0]});
        assert_eq!(
            ask(&mut db, &mut state, 2, plain).unwrap_err().1,
            "That message is not a poll."
        );
        // Someone timed out can't vote.
        db.execute("UPDATE members SET timeout_until=9e15 WHERE id=3", [])
            .unwrap();
        let timed = json!({"op":"poll.vote","messageId":single,"answers":[2]});
        assert_eq!(
            ask(&mut db, &mut state, 3, timed).unwrap_err().0,
            "timed_out"
        );
        // Only its author, or someone who manages messages, ends a poll.
        let end = json!({"op":"poll.end","messageId":single});
        let refused = ask(&mut db, &mut state, 2, end.clone()).unwrap_err();
        assert_eq!(
            refused,
            ("forbidden", "You can only end your own polls.".into())
        );
        let ended = ask(&mut db, &mut state, 1, end.clone()).unwrap();
        assert_eq!(ended.reply["message"]["poll"]["ended"], true);
        assert_eq!(ended.viewers[0].1["event"], "message.updated");
        assert_eq!(voters(&ended.reply["message"]), [vec![2], vec![], vec![]]);
        let late = json!({"op":"poll.vote","messageId":single,"answers":[1]});
        assert_eq!(
            ask(&mut db, &mut state, 2, late).unwrap_err().1,
            "This poll has ended."
        );
        let take_back = json!({"op":"poll.vote","messageId":single,"answers":[]});
        assert_eq!(
            ask(&mut db, &mut state, 2, take_back).unwrap_err().1,
            "This poll has ended."
        );
        // Ending it again changes nothing and tells nobody.
        assert!(ask(&mut db, &mut state, 1, end).unwrap().viewers.is_empty());
        db.execute_batch(
            "INSERT INTO roles (id,name,permissions,position) VALUES ('mods','Mods','[\"text.manage\"]',1);
            INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (2,'mods',0,'test');",
        )
        .unwrap();
        let by_mod = json!({"op":"poll.end","messageId":multi});
        assert_eq!(
            ask(&mut db, &mut state, 2, by_mod).unwrap().reply["message"]["poll"]["ended"],
            true
        );
        let logged: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action='poll.end'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(logged, 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_poll_past_its_end_has_ended_and_its_channel_is_told_once() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        let id = ask(&mut db, &mut state, 1, create(&lobby, false))
            .unwrap()
            .reply["message"]["id"]
            .clone();
        ask(
            &mut db,
            &mut state,
            2,
            json!({"op":"poll.vote","messageId":id,"answers":[2]}),
        )
        .unwrap();
        db.execute("UPDATE polls SET ends_at=?1", [now() - 1])
            .unwrap();
        // Read before anything marks it, it has already ended.
        let history = ask(
            &mut db,
            &mut state,
            2,
            json!({"op":"text.history","channelId":lobby}),
        )
        .unwrap();
        assert_eq!(history.reply["messages"][0]["poll"]["ended"], true);
        let late = json!({"op":"poll.vote","messageId":id,"answers":[1]});
        assert_eq!(
            ask(&mut db, &mut state, 2, late).unwrap_err().1,
            "This poll has ended."
        );
        let expire = |db: &mut Connection| {
            let tx = db.transaction().unwrap();
            let mut out = Applied::default();
            expire_polls(&tx, &mut out).unwrap();
            tx.commit().unwrap();
            out.viewers
        };
        let told = expire(&mut db);
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].0, lobby);
        assert_eq!(told[0].1["event"], "message.updated");
        assert_eq!(told[0].1["message"]["poll"]["ended"], true);
        assert_eq!(voters(&told[0].1["message"]), [vec![], vec![], vec![2]]);
        assert!(expire(&mut db).is_empty());
        // A deleted poll is a deleted message with no poll left.
        ask(
            &mut db,
            &mut state,
            1,
            json!({"op":"text.delete","messageId":id}),
        )
        .unwrap();
        let history = ask(
            &mut db,
            &mut state,
            2,
            json!({"op":"text.history","channelId":lobby}),
        )
        .unwrap();
        assert_eq!(history.reply["messages"][0]["deleted"], true);
        assert!(history.reply["messages"][0].get("poll").is_none());
        for table in ["polls", "poll_answers", "poll_votes"] {
            let left: i64 = db
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(left, 0, "{table}");
        }
        // Removing a channel takes its polls with it.
        let other = ask(&mut db, &mut state, 1, create(&lobby, true))
            .unwrap()
            .reply["message"]["id"]
            .clone();
        ask(
            &mut db,
            &mut state,
            3,
            json!({"op":"poll.vote","messageId":other,"answers":[0,1]}),
        )
        .unwrap();
        db.execute("DELETE FROM channels WHERE id=?1", [&lobby])
            .unwrap();
        let left: i64 = db
            .query_row(
                "SELECT (SELECT COUNT(*) FROM polls)+(SELECT COUNT(*) FROM poll_votes)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A plain message from `author`, with no text to unseal.
    fn post(db: &Connection, channel: &str, author: i64) -> i64 {
        db.execute(
            "INSERT INTO messages (channel_id,author_id,body,sealed,created_at) VALUES (?1,?2,'',NULL,1)",
            params![channel, author],
        )
        .unwrap();
        db.last_insert_rowid()
    }

    fn reactions(message: &Value) -> Value {
        message["reactions"].clone()
    }

    #[test]
    fn a_deleted_emoji_takes_its_reactions_and_can_still_be_taken_back() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        db.execute(
            "INSERT INTO emojis (id,name,type,size,created_at) VALUES ('em_gg','gg','image/png',1,0),('em_ok','ok','image/png',1,0)",
            [],
        )
        .unwrap();
        let first = post(&db, &lobby, 1);
        let second = post(&db, &lobby, 1);
        let react = |db: &mut Connection, state: &mut State, who, message, emoji: &str, on| {
            let op = if on {
                "reaction.add"
            } else {
                "reaction.remove"
            };
            ask(
                db,
                state,
                who,
                json!({"op":op,"messageId":message,"emoji":emoji}),
            )
        };
        for (who, message, emoji) in [
            (1, first, ":gg:"),
            (2, first, ":gg:"),
            (2, first, ":ok:"),
            (3, second, ":gg:"),
        ] {
            react(&mut db, &mut state, who, message, emoji, true).unwrap();
        }
        // Taken out of the server, the emoji can't be added again but can be taken back.
        db.execute("DELETE FROM emojis WHERE id='em_ok'", [])
            .unwrap();
        assert_eq!(
            react(&mut db, &mut state, 1, first, ":ok:", true)
                .unwrap_err()
                .1,
            "That is not an emoji."
        );
        let back = react(&mut db, &mut state, 2, first, ":ok:", false).unwrap();
        assert_eq!(back.viewers[0].1["event"], "message.updated");
        assert!(
            !reactions(&back.viewers[0].1["message"])
                .to_string()
                .contains(":ok:")
        );
        // Deleting one from the panel takes every reaction made with it,
        // and each message's viewers are told.
        let tx = db.transaction().unwrap();
        let request = Request {
            actor: 0,
            actor_name: "panel".into(),
            panel: true,
            record: json!({"op":"emoji.delete","id":"em_gg"}),
            online: vec![],
            device: String::new(),
            devices: Vec::new(),
            kicked: Vec::new(),
            storage: false,
            generations: HashMap::new(),
        };
        let done = crate::admin::apply(&tx, &mut state, &request).unwrap();
        tx.commit().unwrap();
        let told: Vec<(String, i64)> = (done.viewers.iter())
            .map(|(channel, record)| {
                assert_eq!(record["event"], "message.updated");
                assert_eq!(reactions(&record["message"]), json!([]));
                (channel.clone(), record["message"]["id"].as_i64().unwrap())
            })
            .collect();
        assert_eq!(told, [(lobby.clone(), first), (lobby.clone(), second)]);
        let left: i64 = db
            .query_row("SELECT COUNT(*) FROM reactions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A thread of `parent` made directly, as `creator`'s.
    fn thread_in(db: &Connection, parent: &str, id: &str) {
        db.execute(
            "INSERT INTO channels (id,name,kind,topic,position,parent_id,bitrate,screenshare,is_default,created_at,creator_id,active_at)
            VALUES (?1,?1,'thread','',0,?2,64000,0,0,0,1,0)",
            params![id, parent],
        )
        .unwrap();
    }

    fn code(done: Result<Done, (&'static str, String)>) -> &'static str {
        done.map(|_| "ok").unwrap_or_else(|(code, _)| code)
    }

    #[test]
    fn a_channel_and_its_threads_share_one_slow_mode() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        db.execute("UPDATE channels SET slowmode=30 WHERE id=?1", [&lobby])
            .unwrap();
        thread_in(&db, &lobby, "th_a");
        thread_in(&db, &lobby, "th_b");
        assert_eq!(
            code(ask(&mut db, &mut state, 2, create("th_a", false))),
            "ok"
        );
        // Another thread of the same channel, or the channel itself, waits too.
        for place in ["th_b", lobby.as_str()] {
            let refused = ask(&mut db, &mut state, 2, create(place, false)).unwrap_err();
            assert_eq!(refused.0, "slow_mode", "{place}");
        }
        // Starting a thread is neither held back by slow mode nor stamps it:
        // the first message in the new thread can follow at once, and still
        // uses the parent's one slot.
        let start = json!({"op":"thread.create","channelId":lobby,"name":"More"});
        assert_eq!(code(ask(&mut db, &mut state, 2, start.clone())), "ok");
        let made = ask(&mut db, &mut state, 3, start).unwrap();
        let new = made.reply["thread"]["id"].as_str().unwrap().to_owned();
        assert_eq!(code(ask(&mut db, &mut state, 3, create(&new, false))), "ok");
        let refused = ask(&mut db, &mut state, 3, create(&lobby, false)).unwrap_err();
        assert_eq!(refused.0, "slow_mode");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn starting_threads_counts_in_the_message_window() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        // Slow mode doesn't apply to starting threads, the message window does.
        db.execute("UPDATE channels SET slowmode=30 WHERE id=?1", [&lobby])
            .unwrap();
        for n in 0..8 {
            let start = json!({"op":"thread.create","channelId":lobby,"name":format!("T{n}")});
            assert_eq!(code(ask(&mut db, &mut state, 2, start)), "ok", "{n}");
        }
        let start = json!({"op":"thread.create","channelId":lobby,"name":"One more"});
        let refused = ask(&mut db, &mut state, 2, start).unwrap_err();
        assert_eq!(
            refused,
            ("slow_down", "You're sending messages too quickly.".into())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn editing_needs_what_posting_does() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        thread_in(&db, &lobby, "th_a");
        let (here, there) = (post(&db, &lobby, 2), post(&db, "th_a", 2));
        let edit = |id: i64| json!({"op":"text.edit","messageId":id,"sealed":{}});
        // Not held back by a full message window, never counted in it and
        // never a strike: fixing typos is no flood. (These get as far as
        // the sealed text, which the test doesn't make.)
        state.spam.entry(2).or_default().messages = vec![now(); 8];
        for _ in 0..4 {
            assert_eq!(code(ask(&mut db, &mut state, 2, edit(here))), "invalid");
        }
        assert_eq!(state.spam[&2].messages.len(), 8);
        assert!(state.spam[&2].strikes.is_empty());
        state.spam.clear();
        // In a locked thread.
        db.execute("UPDATE channels SET locked=1 WHERE id='th_a'", [])
            .unwrap();
        assert_eq!(
            ask(&mut db, &mut state, 2, edit(there)).unwrap_err(),
            ("forbidden", "This thread is locked.".into())
        );
        // Without text.send.
        db.execute(
            "INSERT INTO channel_overrides (channel_id,target,allow,deny) VALUES (?1,'everyone','[]','[\"text.send\"]')",
            [&lobby],
        )
        .unwrap();
        let refused = ask(&mut db, &mut state, 2, edit(here)).unwrap_err();
        assert_eq!(refused.0, "forbidden");
        assert!(
            refused.1.starts_with("You can't send messages"),
            "{}",
            refused.1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nobody_votes_in_a_locked_thread() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        thread_in(&db, &lobby, "th_a");
        let made = ask(&mut db, &mut state, 1, create("th_a", false)).unwrap();
        let id = made.reply["message"]["id"].as_i64().unwrap();
        let vote = json!({"op":"poll.vote","messageId":id,"answers":[0]});
        db.execute("UPDATE channels SET locked=1 WHERE id='th_a'", [])
            .unwrap();
        assert_eq!(
            ask(&mut db, &mut state, 2, vote.clone()).unwrap_err(),
            ("forbidden", "This thread is locked.".into())
        );
        db.execute("UPDATE channels SET locked=0 WHERE id='th_a'", [])
            .unwrap();
        assert_eq!(code(ask(&mut db, &mut state, 2, vote)), "ok");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn anti_spam_forgets_people_who_went_quiet() {
        let (dir, mut db, lobby) = server();
        let mut state = State::default();
        for id in 100..10_101 {
            let spam = state.spam.entry(id).or_default();
            spam.messages.push(1);
            spam.strikes.push(1);
        }
        assert_eq!(
            code(ask(&mut db, &mut state, 2, create(&lobby, false))),
            "ok"
        );
        assert_eq!(state.spam.len(), 1);
        assert!(state.spam.contains_key(&2));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_reaction_is_one_emoji_with_its_modifiers() {
        for emoji in [
            "\u{1f44d}",
            "\u{1f44d}\u{1f3fd}",
            "\u{2764}\u{fe0f}",
            "\u{1f1e6}\u{1f1fa}",
            "#\u{fe0f}\u{20e3}",
            "7\u{20e3}",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
        ] {
            assert!(standard_emoji(emoji), "{emoji}");
        }
        for text in [
            "",
            "a",
            "ok\u{1f44d}",
            "\u{1f44d} ",
            "#",
            "\u{200d}\u{1f44d}",
            "\u{1f44d}a",
        ] {
            assert!(!standard_emoji(text), "{text:?}");
        }
    }

    #[test]
    fn a_webhook_is_an_author_and_never_mentioned() {
        let (dir, mut db, lobby) = server();
        let id = 1i64 << 52;
        db.execute(
            "INSERT INTO members (id,username,first_seen,last_seen,kind) VALUES (?1,'GitHub',0,0,'webhook')",
            [id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO messages (id,channel_id,author_id,body,created_at) VALUES (500,?1,?2,'',1)",
            params![lobby, id],
        )
        .unwrap();
        let mut state = State::default();
        let history = json!({"op":"text.history","channelId":lobby});
        let read = ask(&mut db, &mut state, 1, history).unwrap();
        let author = &read.reply["messages"][0]["author"];
        assert_eq!(
            (&author["id"], &author["username"]),
            (&json!(id), &json!("GitHub"))
        );
        // Named outright or with everyone, only people are told.
        let tx = db.transaction().unwrap();
        let request = Request {
            actor: 1,
            actor_name: "ana".into(),
            panel: false,
            record: json!({}),
            online: vec![1, 2, 3],
            device: "device1".into(),
            devices: Vec::new(),
            kicked: Vec::new(),
            storage: false,
            generations: HashMap::new(),
        };
        let mut out = Applied::default();
        let mentions = parse_mentions(&json!({"everyone":true,"users":[2, id]}));
        let mentions = mentions.unwrap_or_else(|_| panic!("mentions")).unwrap();
        let mut work = Work {
            tx: &tx,
            state: &mut state,
            request: &request,
            out: &mut out,
            me: Me {
                id: 1,
                name: "ana",
                access: read_access(&tx, 1).unwrap(),
            },
            at: 1,
        };
        work.notify(500, &lobby, Some(&mentions)).unwrap();
        let told: Vec<i64> = tx
            .prepare("SELECT member_id FROM message_mentions ORDER BY member_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(told, [2, 3]);
        drop(tx);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mentions_are_distinct_ids_within_the_limits() {
        let parsed = parse_mentions(&json!({"users":[3,3,4],"roles":["mods"],"here":true}))
            .ok()
            .flatten()
            .unwrap();
        assert_eq!(
            parsed.json(),
            json!({"users":[3,4],"roles":["mods"],"everyone":false,"here":true})
        );
        assert!(parse_mentions(&Value::Null).ok().flatten().is_none());
        for bad in [
            json!([]),
            json!({"users":[0]}),
            json!({"users":"3"}),
            json!({"roles":[""]}),
            json!({"roles":["everyone"]}),
            json!({"users":(1..=21).collect::<Vec<i64>>()}),
            json!({"roles":["a","b","c","d","e","f"]}),
        ] {
            assert!(parse_mentions(&bad).is_err(), "{bad}");
        }
    }
}
