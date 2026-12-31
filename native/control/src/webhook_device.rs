//! The webhook device (docs/e2ee.md, "Webhook messages"). A program outside
//! posts plain text, so the server seals it: it holds one device of its own
//! that applications give the text key of each channel with a webhook, and of
//! no other. The device only ever receives keys. It is never a sender of a
//! commit, it is not in `devices`, and nobody registers or removes it.
//!
//! It is made with the first webhook and kept for the server's life, because
//! it signs every webhook's messages and applications check old ones by it.
use crate::{
    admin::{Applied, Request, failed, now},
    device::Refused,
    history::{Keys, open, random},
    keys::{Commit, Need, Viewers, WEBHOOK, latest, own, own_keys},
    permissions::{Access, Permission},
    webhook_seal::{Content, Place, Unsealed, message, text_key},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// The `userId` in its bundle: the last number every application holds
/// exactly. No voice pass may name it, webhooks are numbered from 2^52 and
/// stop before it, and the history device is 0.
pub(super) const USER: u64 = (1 << 53) - 1;
/// What an app that wraps text keys for this device declares in `client.caps`.
pub(super) const CAPABILITY: &str = "webhook";

pub(super) fn keys(tx: &Transaction<'_>) -> Result<Option<Keys>, Refused> {
    own_keys(tx, WEBHOOK)
}

/// Whether a webhook posts in `channel` now. Never so for a thread.
pub(super) fn posts_in(tx: &Transaction<'_>, channel: &str) -> Result<bool, Refused> {
    tx.prepare_cached("SELECT 1 FROM webhooks WHERE channel_id=?1 AND deleted_at IS NULL")
        .and_then(|mut s| s.exists([channel]))
        .map_err(failed)
}

fn channels(tx: &Transaction<'_>) -> rusqlite::Result<Vec<String>> {
    tx.prepare_cached(
        "SELECT DISTINCT channel_id FROM webhooks WHERE deleted_at IS NULL ORDER BY channel_id",
    )?
    .query_map([], |r| r.get(0))?
    .collect()
}

/// The `webhooks` record for one person: the device's bundle, and those of the
/// channels with a webhook that they can see, and the port posts are taken on.
pub(super) fn event(
    tx: &Transaction<'_>,
    access: &mut Access,
) -> Result<Value, Box<dyn std::error::Error>> {
    let device = own(tx, WEBHOOK)?.map(|(_, bundle)| bundle);
    let seen: Vec<String> = (channels(tx)?.into_iter())
        .filter(|id| (access.channel(id)).is_some_and(|grants| grants.contains(Permission::View)))
        .collect();
    let port = crate::integrations::port(tx)?;
    Ok(json!({"event":"webhooks","device":device,"channels":seen,"integrationsPort":port}))
}

/// How long an app has to answer before another is asked for the same key,
/// and the least time between two requests for one channel.
pub(super) const ASK: Duration = Duration::from_secs(5);
/// How long until apps that did not answer are asked again.
pub(super) const AGAIN: Duration = Duration::from_secs(30);
/// The most channels looked at in one go.
const CHANNELS: i64 = 20;

/// Who was asked for a channel's key, so that apps are asked one at a time.
/// Each answer is a signed commit for the database worker to check, and
/// anyone who can see the channel may make epochs that need one.
#[derive(Default)]
pub(super) struct Asking {
    epoch: u64,
    tried: HashSet<String>,
    at: Option<Instant>,
}

impl Asking {
    /// Which of the devices able to answer to ask now, if any, and whether to
    /// look again soon. `able` are the holders' devices, first choice first.
    pub fn next(&mut self, epoch: u64, able: &[&str], now: Instant) -> (Option<String>, bool) {
        if able.is_empty() {
            return (None, false);
        }
        let within = |time| (self.at).is_some_and(|at| now.saturating_duration_since(at) < time);
        if within(ASK) {
            return (None, true);
        }
        let mut next = able.iter().find(|device| !self.tried.contains(**device));
        if next.is_none() && (self.epoch != epoch || !within(AGAIN)) {
            self.tried.clear();
            next = able.first();
        }
        let Some(next) = next else {
            return (None, false);
        };
        self.epoch = epoch;
        self.at = Some(now);
        self.tried.insert((*next).to_owned());
        (Some((*next).to_owned()), true)
    }

    /// Whether it was used lately enough to keep.
    pub fn recent(&self, now: Instant) -> bool {
        (self.at).is_some_and(|at| now.saturating_duration_since(at) < AGAIN * 10)
    }
}

/// Holders of the newest text key of `channel` to ask for it, when a webhook
/// posts there and the device lacks it. Older keys are never asked for.
pub(super) fn need(
    tx: &Transaction<'_>,
    viewers: &mut Viewers,
    request: &Request,
    channel: &str,
) -> Result<Option<Need>, Refused> {
    if !posts_in(tx, channel)? {
        return Ok(None);
    }
    let Some((device, _)) = own(tx, WEBHOOK).map_err(failed)? else {
        return Ok(None);
    };
    let newest = latest(tx, channel)?;
    let holders: HashSet<String> = tx
        .prepare_cached("SELECT device_id FROM epoch_wraps WHERE channel_id=?1 AND epoch=?2")
        .and_then(|mut s| {
            s.query_map(params![channel, newest as i64], |r| r.get(0))?
                .collect()
        })
        .map_err(failed)?;
    if holders.contains(&device) {
        return Ok(None);
    }
    let mut tells = Vec::new();
    for (holder, user) in &request.devices {
        if holders.contains(holder) && viewers.can(*user as i64, channel)? {
            tells.push((holder.clone(), vec![newest]));
        }
    }
    Ok((!tells.is_empty()).then(|| Need {
        channel: channel.to_owned(),
        device,
        tells,
        webhook: true,
    }))
}

/// Looks through the channels with a webhook, a few at a time from the one
/// named in `after`: a key that what people wrote shows to be wrong is
/// dropped, and one that is lacking is asked for. Answers `next` when there
/// are more to look at.
pub(super) fn keep(
    tx: &Transaction<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let after = request.record["after"].as_str().unwrap_or("");
    let channels: Vec<String> = tx
        .prepare_cached(
            "SELECT DISTINCT channel_id FROM webhooks WHERE deleted_at IS NULL AND channel_id>?1
            ORDER BY channel_id LIMIT ?2",
        )
        .and_then(|mut s| {
            s.query_map(params![after, CHANNELS], |r| r.get(0))?
                .collect()
        })
        .map_err(failed)?;
    if channels.is_empty() {
        return Ok(());
    }
    let mut viewers = Viewers::load(tx)?;
    let ours = keys(tx)?;
    for channel in &channels {
        if let Some(ours) = &ours {
            recheck(tx, ours, channel)?;
        }
        out.needs.extend(need(tx, &mut viewers, request, channel)?);
    }
    if channels.len() as i64 == CHANNELS {
        out.reply.insert("next".into(), json!(channels.last()));
    }
    Ok(())
}

/// A webhook was made in `channel` or moved there.
pub(super) fn arrived(
    tx: &Transaction<'_>,
    request: &Request,
    channel: &str,
    out: &mut Applied,
) -> Result<(), Refused> {
    if own(tx, WEBHOOK).map_err(failed)?.is_none() {
        let (_, stored) = Keys::create(USER, now()).map_err(failed)?;
        tx.execute(
            "INSERT INTO settings (key,value) VALUES (?1,?2)",
            params![WEBHOOK, stored],
        )
        .map_err(failed)?;
        crate::log::info(
            "e2ee",
            "Webhook device made: it gets the text keys of channels with a webhook",
        );
    }
    let mut viewers = Viewers::load(tx)?;
    let need = need(tx, &mut viewers, request, channel)?;
    out.needs.extend(need);
    Ok(())
}

/// A webhook in `channel` was deleted or moved away. With the last one goes
/// what the device held there, and the channel gets a key it does not have.
pub(super) fn departed(
    tx: &Transaction<'_>,
    channel: &str,
    out: &mut Applied,
) -> Result<(), Refused> {
    if posts_in(tx, channel)? {
        return Ok(());
    }
    if let Some((device, _)) = own(tx, WEBHOOK).map_err(failed)? {
        tx.execute(
            "DELETE FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2",
            [channel, &device],
        )
        .map_err(failed)?;
    }
    // Kept until that key is made, also through a restart: until then people
    // go on writing under one the server had.
    tx.execute(
        "INSERT INTO text_rekeys (channel_id,owed,asked_at) SELECT ?1,1,0
        WHERE EXISTS (SELECT 1 FROM text_epochs WHERE channel_id=?1)
        ON CONFLICT(channel_id) DO UPDATE SET owed=1",
        [channel],
    )
    .map_err(failed)?;
    remake(channel, out);
    Ok(())
}

/// Asks for a new text epoch in `channel`.
fn remake(channel: &str, out: &mut Applied) {
    match &mut out.rekey {
        None => out.rekey = Some(Some(vec![channel.to_owned()])),
        Some(Some(channels)) => channels.push(channel.to_owned()),
        // Every channel is getting one.
        Some(None) => {}
    }
}

/// A new text epoch was made in `channel`, so none is owed any more.
pub(super) fn remade(tx: &Transaction<'_>, channel: &str) -> Result<(), Refused> {
    tx.execute(
        "UPDATE text_rekeys SET owed=0 WHERE channel_id=?1",
        [channel],
    )
    .map_err(failed)?;
    Ok(())
}

/// Asks again for the epochs still owed when the server last stopped.
pub(super) fn owed(tx: &Transaction<'_>, out: &mut Applied) -> Result<(), Refused> {
    let channels: Vec<String> = tx
        .prepare_cached("SELECT channel_id FROM text_rekeys WHERE owed=1 ORDER BY channel_id")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(failed)?;
    for channel in channels {
        remake(&channel, out);
    }
    Ok(())
}

/// Asks for a new epoch where the newest is over a day old, at most once an
/// hour. People's apps do this when they write, but in a channel that only
/// webhooks post in nobody does.
fn rotate(tx: &Transaction<'_>, channel: &str, at: i64, out: &mut Applied) -> Result<(), Refused> {
    const DAY: i64 = 24 * 3_600_000;
    const HOUR: i64 = 3_600_000;
    let asked = tx
        .execute(
            "INSERT INTO text_rekeys (channel_id,owed,asked_at) SELECT ?1,1,?2
            WHERE (SELECT created_at FROM text_epochs WHERE channel_id=?1 ORDER BY epoch DESC LIMIT 1)<?3
            ON CONFLICT(channel_id) DO UPDATE SET owed=1,asked_at=excluded.asked_at
            WHERE asked_at<=?4 OR asked_at>?2",
            params![channel, at, at - DAY, at - HOUR],
        )
        .map_err(failed)?;
    if asked > 0 {
        remake(channel, out);
    }
    Ok(())
}

/// What messages people wrote under an epoch say of a secret given for it.
#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    /// It opens something that someone wrote who has no part in this.
    Right,
    /// It opens nothing that others wrote, and those are the maker of the
    /// epoch or two people at least.
    Wrong,
    /// Nobody else wrote anything, or one person did who may be making it up.
    Unknown,
}

/// The newest messages of the people and bots who wrote under an epoch, two of
/// each. A damaged one is passed over.
fn written(tx: &Transaction<'_>, channel: &str, epoch: u64) -> Result<Vec<(i64, Value)>, Refused> {
    let found: Vec<(i64, String)> = tx
        .prepare_cached(
            "SELECT author_id,sealed FROM (
                SELECT m.author_id,m.sealed,m.id,row_number() OVER (PARTITION BY m.author_id ORDER BY m.id DESC) AS n
                FROM (SELECT id FROM messages WHERE channel_id=?1 ORDER BY id DESC LIMIT 500) newest
                JOIN messages m ON m.id=newest.id JOIN members a ON a.id=m.author_id
                WHERE a.kind!='webhook' AND m.sealed IS NOT NULL 
                    AND CASE WHEN json_valid(m.sealed) THEN json_extract(m.sealed,'$.epoch') END=?2)
            WHERE n<=2 ORDER BY id DESC LIMIT 32",
        )
        .and_then(|mut s| {
            s.query_map(params![channel, epoch as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect()
        })
        .map_err(failed)?;
    Ok((found.into_iter())
        .filter_map(|(author, sealed)| Some((author, serde_json::from_str(&sealed).ok()?)))
        .collect())
}

/// Who made an epoch, and so its key. None once that device is removed.
fn maker(tx: &Transaction<'_>, channel: &str, epoch: u64) -> Result<Option<i64>, Refused> {
    tx.prepare_cached(
        "SELECT d.user_id FROM text_epochs e JOIN devices d ON d.device_id=e.sender
        WHERE e.channel_id=?1 AND e.epoch=?2",
    )
    .and_then(|mut s| {
        s.query_row(params![channel, epoch as i64], |r| r.get(0))
            .optional()
    })
    .map_err(failed)
}

/// What a person's message is bound to, by the version it was sealed in, as
/// apps do (docs/e2ee.md, "Messages", and docs/native-communications.md, "Text
/// and history"). None for a version this server doesn't know.
fn bound(sealed: &Value, channel: &str, epoch: u64, author: i64) -> Option<Vec<u8>> {
    let field = |name: &str| sealed[name].as_str();
    let device = field("device")?;
    match &sealed["v"] {
        Value::Null => {
            let text = format!("invid-e2ee-msg-v1\0{channel}\0{epoch}\0{author}\0{device}");
            Some(text.into_bytes())
        }
        v if *v == 2 => {
            let (generation, mls) = (field("generation")?, field("mls")?);
            let label = "invid-archive-v2";
            let all = json!([label, channel, epoch, author, device, generation, mls]);
            Some(all.to_string().into_bytes())
        }
        _ => None,
    }
}

/// Tries a secret on what people wrote. The messages of those in `besides` are
/// left out: whoever gave it could have sealed theirs with the same made-up
/// secret, and whoever offers another could have sealed theirs with that one.
/// The server passes on what it can't open, so anyone can write a message that
/// no key opens. One person's therefore don't show that a key is wrong, unless
/// that is the `maker` of the epoch, who could spoil it for everyone anyway.
/// One that this server can't tell how to open shows nothing.
///
/// A bot is not one more person: whoever made it can have it write. So its
/// messages show nothing, but that a key is wrong for an epoch it made; and a
/// key that `bot` says a bot gave is only right by what two people wrote.
fn judge(
    written: &[(i64, Value)],
    channel: &str,
    epoch: u64,
    secret: &[u8; 32],
    besides: &[Option<i64>],
    maker: Option<i64>,
    bot: bool,
) -> Verdict {
    let (mut closed, mut opened) = (HashSet::new(), HashSet::new());
    for (author, sealed) in written {
        let person = !is_bot(Some(*author));
        if besides.contains(&Some(*author)) || !(person || maker == Some(*author)) {
            continue;
        }
        let Some(aad) = bound(sealed, channel, epoch, *author) else {
            continue;
        };
        let place = Place {
            channel,
            epoch,
            author: *author,
        };
        let bytes = |field: &str| B64.decode(sealed[field].as_str()?).ok();
        let opens = || {
            let iv = bytes("iv")?.try_into().ok()?;
            open(&text_key(&place, secret), iv, &aad, &bytes("ct")?).ok()
        };
        if opens().is_none() {
            closed.insert(*author);
        } else if person {
            opened.insert(*author);
        }
        if opened.len() >= if bot { 2 } else { 1 } {
            return Verdict::Right;
        }
    }
    match closed.len() >= 2 || maker.is_some_and(|maker| closed.contains(&maker)) {
        true => Verdict::Wrong,
        false => Verdict::Unknown,
    }
}

fn is_bot(user: Option<i64>) -> bool {
    user.is_some_and(|user| crate::bot::is(user as u64))
}

/// A key the device holds, and who gave it.
struct Held {
    sender: String,
    giver: Option<i64>,
    name: Option<String>,
    wrap: String,
}

fn held(
    tx: &Transaction<'_>,
    device: &str,
    channel: &str,
    epoch: u64,
) -> Result<Option<Held>, Refused> {
    tx.prepare_cached(
        "SELECT w.sender,d.user_id,m.username,w.wrap FROM epoch_wraps w
        LEFT JOIN devices d ON d.device_id=w.sender LEFT JOIN members m ON m.id=d.user_id
        WHERE w.channel_id=?1 AND w.epoch=?2 AND w.device_id=?3",
    )
    .and_then(|mut s| {
        s.query_row(params![channel, epoch as i64, device], |r| {
            let giver: Option<i64> = r.get(1)?;
            let name: Option<String> = r.get(2)?;
            Ok(Held {
                sender: r.get(0)?,
                giver,
                // As the audit log names them.
                name: name.map(|name| match giver {
                    Some(giver) => crate::bot::label(giver as u64, &name),
                    None => name,
                }),
                wrap: r.get(3)?,
            })
        })
        .optional()
    })
    .map_err(failed)
}

impl Held {
    fn secret(&self, keys: &Keys, channel: &str, epoch: u64) -> Option<Zeroizing<[u8; 32]>> {
        let wrap = serde_json::from_str(&self.wrap).ok()?;
        keys.unwrap(&wrap, channel, epoch, &self.sender).ok()
    }
}

/// What became of a key someone gave, for the audit log. Said once, however
/// often they send it.
fn note(tx: &Transaction<'_>, who: &str, channel: &str, what: &str) -> Result<(), Refused> {
    let place: Option<String> = tx
        .query_row("SELECT name FROM channels WHERE id=?1", [channel], |r| {
            r.get(0)
        })
        .optional()
        .map_err(failed)?;
    let detail = format!("{}: {what}", place.unwrap_or_default());
    tx.execute(
        "INSERT INTO audit_log (at,actor,action,detail) SELECT ?1,?2,'webhook.key',?3
        WHERE NOT EXISTS (SELECT 1 FROM (SELECT actor,action,detail FROM audit_log ORDER BY id DESC LIMIT 200)
            WHERE actor=?2 AND action='webhook.key' AND detail=?3)",
        params![now(), who, detail],
    )
    .map_err(failed)?;
    Ok(())
}

/// Drops the key held for the newest epoch if what others wrote since shows
/// that it is wrong, so that it is asked for again.
fn recheck(tx: &Transaction<'_>, keys: &Keys, channel: &str) -> Result<(), Refused> {
    let epoch = latest(tx, channel)?;
    let Some(held) = held(tx, &keys.device, channel, epoch)? else {
        return Ok(());
    };
    let written = written(tx, channel, epoch)?;
    if written.is_empty() {
        return Ok(());
    }
    let maker = maker(tx, channel, epoch)?;
    let secret = held.secret(keys, channel, epoch);
    let verdict = secret.map_or(Verdict::Wrong, |secret| {
        let bot = is_bot(held.giver);
        judge(&written, channel, epoch, &secret, &[held.giver], maker, bot)
    });
    if verdict == Verdict::Wrong {
        drop_held(tx, keys, channel, epoch)?;
        note(
            tx,
            held.name.as_deref().unwrap_or("someone who left"),
            channel,
            &format!(
                "key {epoch} from device {} opens nothing others wrote, dropped",
                held.sender
            ),
        )?;
    }
    Ok(())
}

/// Forgets the device's keys of a channel, up to an epoch.
fn drop_held(tx: &Transaction<'_>, keys: &Keys, channel: &str, epoch: u64) -> Result<(), Refused> {
    tx.execute(
        "DELETE FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2 AND epoch<=?3",
        params![channel, keys.device, epoch as i64],
    )
    .map_err(failed)?;
    Ok(())
}

/// Whether a commit's wrap for this device is to be stored: only of the
/// newest epoch, so that the server reads nothing from before a webhook came,
/// and only if it opens and is not shown to be wrong, or it would keep out a
/// good one. What it takes the place of, older keys included, is deleted.
pub(super) fn takes(
    tx: &Transaction<'_>,
    request: &Request,
    commit: &Commit,
    wrap: &Value,
) -> Result<bool, Refused> {
    let (channel, epoch) = (commit.channel.as_str(), commit.epoch);
    if epoch != latest(tx, channel)? {
        return Ok(false);
    }
    let Some((device, _)) = own(tx, WEBHOOK).map_err(failed)? else {
        return Ok(false);
    };
    let giver = i64::try_from(request.actor).map_err(failed)?;
    let held = held(tx, &device, channel, epoch)?;
    // Whoever gave the key that is held has nothing to add to it, and no bot
    // has a say over one that someone else gave.
    let bot = is_bot(Some(giver));
    if (held.as_ref()).is_some_and(|held| bot || held.giver == Some(giver)) {
        return Ok(false);
    }
    let Some(keys) = keys(tx)? else {
        return Ok(false);
    };
    let (who, from) = (&*request.label(), commit.sender.as_str());
    let Ok(secret) = keys.unwrap(wrap, channel, epoch, from) else {
        note(
            tx,
            who,
            channel,
            &format!("key {epoch} from device {from} does not open, refused"),
        )?;
        return Ok(false);
    };
    let before = (held.as_ref()).and_then(|held| held.secret(&keys, channel, epoch));
    let same = before.as_ref().is_some_and(|before| **before == *secret);
    // A person who gives what a bot gave stands for it from then on.
    if same && !(held.as_ref()).is_some_and(|held| is_bot(held.giver)) {
        return Ok(false);
    }
    let written = written(tx, channel, epoch)?;
    let maker = maker(tx, channel, epoch)?;
    let verdict = judge(
        &written,
        channel,
        epoch,
        &secret,
        &[Some(giver)],
        maker,
        bot,
    );
    if verdict == Verdict::Wrong {
        note(
            tx,
            who,
            channel,
            &format!("key {epoch} from device {from} opens nothing others wrote, refused"),
        )?;
        return Ok(false);
    }
    if let (false, Some(held), Some(before)) = (same, &held, &before) {
        let besides = [held.giver, Some(giver)];
        // While neither is shown to be right, a person's word goes before a bot's.
        let by_bot = is_bot(held.giver);
        let first = judge(&written, channel, epoch, before, &besides, maker, by_bot);
        let neither = first == Verdict::Unknown && verdict == Verdict::Unknown;
        if first == Verdict::Right || (neither && !by_bot) {
            note(
                tx,
                who,
                channel,
                &format!(
                    "key {epoch} from device {from} is not the one {} gave from device {}, which stays",
                    held.name.as_deref().unwrap_or("someone who left"),
                    held.sender
                ),
            )?;
            return Ok(false);
        }
    }
    drop_held(tx, &keys, channel, epoch)?;
    note(
        tx,
        who,
        channel,
        &format!("the server got key {epoch} from device {from}"),
    )?;
    Ok(true)
}

/// An epoch and its secret.
type Epoch = (u64, Zeroizing<[u8; 32]>);

/// The newest text key the device holds for `channel`, with its epoch.
pub(super) fn newest(
    tx: &Transaction<'_>,
    keys: &Keys,
    channel: &str,
) -> Result<Option<Epoch>, Refused> {
    let held: Vec<(i64, String, String)> = tx
        .prepare_cached(
            "SELECT epoch,sender,wrap FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2 ORDER BY epoch DESC",
        )
        .and_then(|mut s| {
            s.query_map([channel, keys.device.as_str()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect()
        })
        .map_err(failed)?;
    for (epoch, sender, wrap) in held {
        let wrap: Value = serde_json::from_str(&wrap).map_err(failed)?;
        if let Ok(secret) = keys.unwrap(&wrap, channel, epoch as u64, &sender) {
            return Ok(Some((epoch as u64, secret)));
        }
    }
    Ok(None)
}

/// What a program outside posted, already checked by whoever took it in.
#[derive(Clone, Debug, Default)]
pub(super) struct Post {
    /// The webhook's id.
    pub webhook: u64,
    /// The hash of the token it came with, compared again as it is stored.
    pub hash: String,
    pub body: String,
    /// The name this one message goes under (Discord's `username`).
    pub name: Option<String>,
    /// The id of the one of `pictures` shown as its avatar.
    pub avatar: Option<String>,
    /// Discord's embed objects. Numbers must be whole and member names plain
    /// (letters, digits and underscores), or they can't be signed.
    pub embeds: Vec<Value>,
    /// Pictures the server fetched, each `{ id, key, iv, type, size }`.
    pub pictures: Vec<Value>,
}

impl Post {
    pub fn record(self) -> Value {
        json!({"op":"webhook.post","webhookId":self.webhook,"hash":self.hash,"body":self.body,"name":self.name,
            "avatar":self.avatar,"embeds":self.embeds,"pictures":self.pictures})
    }
}

/// Why a post was not made. Nothing of it was kept.
#[derive(Debug, PartialEq)]
pub(super) enum Unposted {
    /// No app has given the server a key for the channel yet: try again later.
    NoKey,
    /// More than a message holds once sealed.
    TooLarge,
    /// The webhook was deleted.
    Gone,
    /// The token is not the webhook's, or no longer.
    WrongToken,
    /// The post is empty, or has something in it that can't be signed.
    Invalid(String),
    /// The server is busy or could not save it: try again.
    Unavailable(String),
}

impl From<Refused> for Unposted {
    fn from((code, message): Refused) -> Self {
        match code {
            "no_key" => Self::NoKey,
            "too_large" => Self::TooLarge,
            "not_found" => Self::Gone,
            "wrong_token" => Self::WrongToken,
            "invalid" => Self::Invalid(message),
            _ => Self::Unavailable(message),
        }
    }
}

/// What a post shows besides its text, while pictures can still be left out.
struct Shown {
    avatar: Option<String>,
    embeds: Vec<Value>,
    pictures: Vec<Value>,
}

/// What a picture takes in storage: its bytes and the tag they are sealed with.
fn stored_size(picture: &Value) -> i64 {
    (picture["size"].as_i64().unwrap_or(0)).saturating_add(crate::pictures::TAG)
}

impl Shown {
    /// Takes out picture `at` and every mention of it, and has its file deleted.
    fn leave_out(&mut self, at: usize, out: &mut Applied) {
        let id = self.pictures.remove(at)["id"].take();
        if self.avatar.as_deref() == id.as_str() {
            self.avatar = None;
        }
        for part in (self.embeds.iter_mut())
            .filter_map(Value::as_object_mut)
            .flat_map(|embed| embed.values_mut())
            .filter_map(Value::as_object_mut)
        {
            part.retain(|name, value| {
                !matches!(name.as_str(), "picture" | "icon_picture") || *value != id
            });
        }
        out.remove.extend(id.as_str().map(str::to_owned));
    }

    /// Leaves out what the server's storage has no room for, or takes no
    /// picture as large as. `incoming` is all that is on its way there, these
    /// pictures included.
    fn fit(
        &mut self,
        tx: &Transaction<'_>,
        incoming: i64,
        out: &mut Applied,
    ) -> Result<(), Refused> {
        if self.pictures.is_empty() {
            return Ok(());
        }
        let (spare, most) = (crate::files::spare(tx)?, crate::files::largest_picture(tx)?);
        let mine: i64 = self.pictures.iter().map(stored_size).sum();
        let (mut used, mut at) = (incoming.saturating_sub(mine).max(0), 0);
        while let Some(size) = self.pictures.get(at).map(stored_size) {
            if (used + size) as f64 > spare || size as f64 > most {
                self.leave_out(at, out);
            } else {
                used += size;
                at += 1;
            }
        }
        Ok(())
    }

    /// Records the pictures as the message's. Like a link preview's, their
    /// rows have its id negated, which is what deletes them with it; what the
    /// author is says which of the two they are.
    fn store(
        &self,
        tx: &Transaction<'_>,
        channel: &str,
        webhook: i64,
        message: i64,
        at: i64,
    ) -> Result<(), Refused> {
        for (position, picture) in self.pictures.iter().enumerate() {
            tx.execute(
                "INSERT INTO attachments (id,channel_id,message_id,uploader_id,kind,type,name,size,created_at,position)
                VALUES (?1,?2,?3,?4,'image','application/octet-stream','attachment',?5,?6,?7)",
                params![
                    picture["id"].as_str(),
                    channel,
                    -message,
                    webhook,
                    stored_size(picture),
                    at,
                    position as i64
                ],
            )
            .map_err(failed)?;
        }
        Ok(())
    }
}

/// `webhook.post`: seals a post with the newest key the device holds, which
/// may be older than the channel's newest, and sends it like any message. With
/// `trial` it is only sealed: nothing is stored or sent.
pub(super) fn post(tx: &Transaction<'_>, record: &Value, out: &mut Applied) -> Result<(), Refused> {
    let gone = || ("not_found", "That webhook no longer exists.".to_owned());
    let id = (record["webhookId"].as_u64())
        .and_then(|id| i64::try_from(id).ok())
        .ok_or_else(gone)?;
    let (channel, kept): (String, String) = tx
        .query_row(
            "SELECT w.channel_id,w.token_hash FROM webhooks w JOIN channels c ON c.id=w.channel_id
            WHERE w.id=?1 AND w.deleted_at IS NULL",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(failed)?
        .ok_or_else(gone)?;
    // Again, and with what is stored here: it may have been replaced since.
    if !crate::webhook::matches(Some(&kept), &record["hash"]) {
        return Err(("wrong_token", "That token is not the webhook's.".into()));
    }
    let body = record["body"].as_str().unwrap_or("");
    let list = |field: &str| record[field].as_array().map_or(&[][..], Vec::as_slice);
    if body.is_empty() && list("embeds").is_empty() {
        return Err(("invalid", "A message needs text or an embed.".into()));
    }
    let held = match keys(tx)? {
        Some(keys) => newest(tx, &keys, &channel)?.map(|key| (keys, key)),
        None => None,
    };
    let Some((keys, (epoch, secret))) = held else {
        return Err((
            "no_key",
            "No one has shared this channel's key with the server yet.".into(),
        ));
    };
    let at = now();
    let uid = B64.encode(random::<16>().map_err(failed)?);
    let mut shown = Shown {
        avatar: record["avatar"].as_str().map(str::to_owned),
        embeds: list("embeds").to_vec(),
        pictures: list("pictures").to_vec(),
    };
    shown.fit(tx, record["incoming"].as_i64().unwrap_or(0), out)?;
    let place = Place {
        channel: &channel,
        epoch,
        author: id,
    };
    let sealed = loop {
        let content = Content {
            uid: &uid,
            body,
            sent_at: at,
            name: record["name"].as_str(),
            avatar: shown.avatar.as_deref(),
            embeds: &shown.embeds,
            pictures: &shown.pictures,
        };
        let iv = random().map_err(failed)?;
        match message(&keys, &secret, &place, &content, iv) {
            // Too long only for what its pictures add: it goes without the last.
            Err(Unsealed::TooLarge) if !shown.pictures.is_empty() => {
                shown.leave_out(shown.pictures.len() - 1, out);
            }
            done => break done,
        }
    };
    let sealed = sealed.map_err(|why| match why {
        Unsealed::TooLarge => ("too_large", "That message is too long.".to_owned()),
        Unsealed::Shape => (
            "invalid",
            "An embed has something in it that this server can't pass on.".to_owned(),
        ),
        Unsealed::Failed => failed(()),
    })?;
    if record["trial"] == true {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO messages (channel_id,author_id,body,sealed,created_at) VALUES (?1,?2,'',?3,?4)",
        params![channel, id, sealed.to_string(), at],
    )
    .map_err(failed)?;
    let message = tx.last_insert_rowid();
    shown.store(tx, &channel, id, message, at)?;
    let sent = crate::messages::message(tx, message)?;
    tx.execute("UPDATE webhooks SET last_used=?1 WHERE id=?2", [at, id])
        .map_err(failed)?;
    rotate(tx, &channel, at, out)?;
    out.viewers
        .push((channel, json!({"event":"message","message":sent})));
    out.reply.insert("message".into(), sent);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admin::tests::{audited, server},
        history::seal,
        messages::State,
        webhook_seal::tests::opened,
    };
    use rusqlite::Connection;

    const HOOK: u64 = 1 << 52;
    const SECRET: [u8; 32] = [7; 32];
    const WRONG: [u8; 32] = [8; 32];
    const GENERATION: &str = "generation";

    /// One request with everyone in `devices` connected, kept unless refused.
    fn act(
        db: &mut Connection,
        actor: u64,
        devices: &[(&Keys, u64)],
        mut record: Value,
    ) -> Result<Applied, Refused> {
        // A post with no hash comes with the right one.
        if record["op"] == "webhook.post" && record["hash"].as_str().unwrap_or("").is_empty() {
            let hash = "SELECT token_hash FROM webhooks WHERE id=?1";
            let hash = db.query_row(hash, [record["webhookId"].as_i64()], |r| r.get(0));
            record["hash"] = hash.unwrap_or_else(|_| "0".repeat(64)).into();
        }
        let device = devices.iter().find(|(_, user)| *user == actor);
        let request = Request {
            actor,
            actor_name: "test".into(),
            panel: false,
            record,
            online: vec![1, 2, 3],
            device: device.map_or_else(String::new, |(keys, _)| keys.device.clone()),
            devices: (devices.iter())
                .map(|(keys, user)| (keys.device.clone(), *user))
                .collect(),
            kicked: Vec::new(),
            storage: false,
            // Every channel's text group is ready.
            generations: (db.prepare("SELECT id FROM channels").unwrap())
                .query_map([], |r| Ok((r.get(0)?, GENERATION.to_owned())))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap(),
        };
        let tx = db.transaction().unwrap();
        let mut done = crate::admin::apply(&tx, &mut State::default(), &request)?;
        if let Some((code, message, _)) = done.refusal.take() {
            return Err((code, message));
        }
        tx.commit().unwrap();
        Ok(done)
    }

    fn device(db: &Connection, user: u64) -> Keys {
        let (keys, _) = Keys::create(user, 1).unwrap();
        db.execute(
            "INSERT INTO devices (device_id,user_id,bundle,created_at,last_seen) VALUES (?1,?2,?3,0,0)",
            params![keys.device, user as i64, keys.bundle.to_string()],
        )
        .unwrap();
        keys
    }

    /// `from` gives `to` the key of an epoch: a new one, or a share.
    fn gives(from: &Keys, to: &Value, channel: &str, epoch: u64, share: bool) -> Value {
        says_key(from, to, channel, epoch, &SECRET, share)
    }

    fn says_key(
        from: &Keys,
        to: &Value,
        channel: &str,
        epoch: u64,
        secret: &[u8; 32],
        share: bool,
    ) -> Value {
        let (mut commit, wrap) = from.share(channel, epoch, secret, to, 5).unwrap();
        commit["wraps"] = json!([wrap]);
        commit["share"] = share.into();
        json!({"op":"e2ee.commit","commit":commit})
    }

    /// What someone writes, sealed for the archive with a secret; not sent,
    /// but as it would be stored.
    fn writes(db: &Connection, author: &Keys, channel: &str, epoch: u64, secret: &[u8; 32]) {
        let user = author.bundle["userId"].as_i64().unwrap();
        let sealed = by_person(author, channel, epoch, secret);
        db.execute(
            "INSERT INTO messages (channel_id,author_id,body,sealed,created_at) VALUES (?1,?2,'',?3,1)",
            params![channel, user, sealed.to_string()],
        )
        .unwrap();
    }

    /// Sealed as apps do it now (`Sealed::seal` in the desktop's e2ee.rs).
    /// Written out here, so that it is not what is tested that says how.
    fn by_person(author: &Keys, channel: &str, epoch: u64, secret: &[u8; 32]) -> Value {
        let user = author.bundle["userId"].as_i64().unwrap();
        let (device, mls) = (&author.device, B64.encode([1; 32]));
        let aad = format!(
            r#"["invid-archive-v2","{channel}",{epoch},{user},"{device}","{GENERATION}","{mls}"]"#
        );
        let ct = by(user, channel, epoch, secret, aad.as_bytes());
        json!({"v":2,"epoch":epoch,"device":device,"iv":B64.encode([3; 12]),
            "ct":ct,"generation":GENERATION,"mls":mls})
    }

    /// Sealed as apps before protocol 2 did, which history still has.
    fn by_person_before(author: &Keys, channel: &str, epoch: u64, secret: &[u8; 32]) -> Value {
        let user = author.bundle["userId"].as_i64().unwrap();
        let device = &author.device;
        let aad = format!("invid-e2ee-msg-v1\0{channel}\0{epoch}\0{user}\0{device}");
        let ct = by(user, channel, epoch, secret, aad.as_bytes());
        json!({"epoch":epoch,"device":device,"iv":B64.encode([3; 12]),"ct":ct})
    }

    fn by(author: i64, channel: &str, epoch: u64, secret: &[u8; 32], aad: &[u8]) -> String {
        let place = Place {
            channel,
            epoch,
            author,
        };
        B64.encode(seal(&text_key(&place, secret), [3; 12], aad, b"hello").unwrap())
    }

    #[test]
    fn a_key_is_judged_by_each_message_as_its_version_was_sealed() {
        let (dir, db) = server();
        let (ana, ben, cy) = (device(&db, 1), device(&db, 2), device(&db, 3));
        let now = |who: &Keys, secret| by_person(who, "c", 4, secret);
        let before = |who: &Keys, secret| by_person_before(who, "c", 4, secret);
        let judged =
            |written: &[(i64, Value)]| judge(written, "c", 4, &SECRET, &[Some(1)], Some(2), false);
        let mut newer = now(&ben, &SECRET);
        newer["v"] = 9.into();
        // The same record by another version's rules opens nothing.
        let mut taken = now(&ben, &SECRET);
        taken["generation"] = "another".into();
        // Ana gave the key, and ben made the epoch.
        for (written, wanted) in [
            (vec![], Verdict::Unknown),
            (vec![(3, now(&cy, &WRONG))], Verdict::Unknown),
            (vec![(1, now(&ana, &SECRET))], Verdict::Unknown),
            (
                vec![(1, now(&ana, &SECRET)), (2, now(&ben, &SECRET))],
                Verdict::Right,
            ),
            (vec![(2, before(&ben, &SECRET))], Verdict::Right),
            (
                vec![(3, now(&cy, &WRONG)), (2, before(&ben, &SECRET))],
                Verdict::Right,
            ),
            (
                vec![(3, before(&cy, &WRONG)), (2, now(&ben, &SECRET))],
                Verdict::Right,
            ),
            (
                vec![(2, now(&ben, &WRONG)), (3, before(&cy, &WRONG))],
                Verdict::Wrong,
            ),
            (vec![(2, taken)], Verdict::Wrong),
            // One from a later app says nothing either way.
            (vec![(2, newer.clone())], Verdict::Unknown),
            (vec![(2, newer), (3, now(&cy, &WRONG))], Verdict::Unknown),
        ] {
            assert!(judged(&written) == wanted, "{written:?}");
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_webhook_is_ready_in_a_channel_where_two_people_have_talked() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let (ana, ben) = (device(&db, 1), device(&db, 2));
        let on = [(&ana, 1), (&ben, 2)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        writes(&db, &ana, &lobby, 1, &SECRET);
        writes(&db, &ben, &lobby, 1, &SECRET);
        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, false)).unwrap();
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        // Nor is it dropped when the keys are looked through again.
        writes(&db, &ben, &lobby, 1, &SECRET);
        act(&mut db, 0, &on, json!({"op":"webhook.keys"})).unwrap();
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn holds(db: &mut Connection, channel: &str) -> Option<(u64, [u8; 32])> {
        let tx = db.transaction().unwrap();
        let keys = keys(&tx).unwrap().unwrap();
        (newest(&tx, &keys, channel).unwrap()).map(|(epoch, secret)| (epoch, *secret))
    }

    fn keys_noted(db: &Connection) -> Vec<String> {
        (audited(db).into_iter())
            .filter(|line| line.contains("|webhook.key|"))
            .collect()
    }

    fn named(db: &Connection, name: &str) -> String {
        db.query_row("SELECT id FROM channels WHERE name=?1", [name], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn make(channel: &str) -> Value {
        json!({"op":"webhook.create","name":"GitHub","channelId":channel})
    }

    fn says(body: &str) -> Value {
        Post {
            webhook: HOOK,
            body: body.into(),
            name: Some("CI".into()),
            embeds: vec![json!({"title":"Passed","color":5})],
            ..Default::default()
        }
        .record()
    }

    /// Who is asked for which epochs of which channel.
    fn asked(done: &Applied) -> Vec<(String, String, Vec<u64>)> {
        (done.needs.iter())
            .flat_map(|need| {
                assert!(need.webhook);
                (need.tells.iter())
                    .map(|(holder, epochs)| (need.channel.clone(), holder.clone(), epochs.clone()))
            })
            .collect()
    }

    fn ready(db: &mut Connection) -> Value {
        let done = act(db, 1, &[], json!({"op":"webhook.list"})).unwrap();
        done.reply["webhooks"][0]["ready"].clone()
    }

    fn wraps(db: &Connection, device: &str) -> Vec<(String, i64)> {
        db.prepare("SELECT channel_id,epoch FROM epoch_wraps WHERE device_id=?1 ORDER BY 1,2")
            .unwrap()
            .query_map([device], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn ours(db: &mut Connection) -> Keys {
        keys(&db.transaction().unwrap()).unwrap().unwrap()
    }

    #[test]
    fn a_post_waits_for_a_key_and_then_reads_as_any_message_does() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let ana = device(&db, 1);
        let on = [(&ana, 1)];
        act(&mut db, 1, &on, gives(&ana, &ana.bundle, &lobby, 1, false)).unwrap();
        act(&mut db, 1, &on, gives(&ana, &ana.bundle, &lobby, 2, false)).unwrap();
        let made = act(&mut db, 1, &on, make(&lobby)).unwrap();
        // Only the newest key is asked for.
        assert_eq!(asked(&made), [(lobby.clone(), ana.device.clone(), vec![2])]);
        assert!(made.rekey.is_none());
        let hook = ours(&mut db);
        assert_eq!(hook.bundle["userId"], USER);
        assert_eq!(ready(&mut db), false);
        assert_eq!(
            act(&mut db, 0, &on, says("hi")).err().map(Unposted::from),
            Some(Unposted::NoKey)
        );
        let kept = act(&mut db, 0, &on, json!({"op":"webhook.keys"})).unwrap();
        assert_eq!(asked(&kept), asked(&made));

        // An older key is not kept, nor one that does not open.
        let given = |done: Applied| done.reply["stored"].as_array().unwrap().len();
        let old = act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, true)).unwrap();
        assert_eq!(given(old), 0);
        let mut elsewhere = ana.bundle.clone();
        elsewhere["deviceId"] = hook.device.clone().into();
        let bad = act(&mut db, 1, &on, gives(&ana, &elsewhere, &lobby, 2, true)).unwrap();
        assert_eq!(given(bad), 0);
        assert_eq!(ready(&mut db), false);
        let good = act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 2, true)).unwrap();
        // Nobody is told of it: the device is the server itself.
        assert!(good.deliveries.is_empty());
        assert_eq!(given(good), 1);
        assert_eq!(ready(&mut db), true);
        let kept = act(&mut db, 0, &on, json!({"op":"webhook.keys"})).unwrap();
        assert!(kept.needs.is_empty());

        // A newer epoch without it: asked for, and posts go on.
        let next = act(&mut db, 1, &on, gives(&ana, &ana.bundle, &lobby, 3, false)).unwrap();
        assert_eq!(asked(&next), [(lobby.clone(), ana.device.clone(), vec![3])]);
        let done = act(&mut db, 0, &on, says("it's @everyone")).unwrap();
        let sent = done.reply["message"].clone();
        assert_eq!(
            done.viewers,
            [(lobby.clone(), json!({"event":"message","message":sent}))]
        );
        assert_eq!(
            sent["author"],
            json!({"id":HOOK,"username":"GitHub","avatar":null,"kind":"webhook"})
        );
        assert_eq!(
            (&sent["body"], &sent["mentions"]),
            (&json!(""), &Value::Null)
        );
        assert_eq!(sent["sealed"]["epoch"], 2);
        assert!(done.members.is_empty() && done.states.is_empty());
        let place = Place {
            channel: &lobby,
            epoch: 2,
            author: HOOK as i64,
        };
        let plain = opened(&hook.bundle, &SECRET, &place, &sent["sealed"]).unwrap();
        assert_eq!(plain["body"], "it's @everyone");
        assert_eq!(plain["webhook"], json!({"name":"CI","avatar":null}));
        assert_eq!(plain["embeds"], json!([{"title":"Passed","color":5}]));
        assert_eq!(plain["sentAt"], sent["createdAt"]);
        let used: i64 = db
            .query_row("SELECT last_used FROM webhooks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sent["createdAt"], used);

        // What can't be posted, and leaves nothing behind.
        for (post, why) in [
            (says(&"a".repeat(12_288)), "too_large"),
            (
                json!({"op":"webhook.post","webhookId":HOOK,"body":""}),
                "invalid",
            ),
            (
                json!({"op":"webhook.post","webhookId":HOOK,"embeds":[{"a":0.5}]}),
                "invalid",
            ),
            (
                json!({"op":"webhook.post","webhookId":1,"body":"x"}),
                "not_found",
            ),
            (
                json!({"op":"webhook.post","webhookId":HOOK + 1,"body":"x"}),
                "not_found",
            ),
        ] {
            assert_eq!(act(&mut db, 0, &on, post).err().unwrap().0, why);
        }
        // Only tried, a post is refused for the same reasons, or leaves nothing.
        let mut long = says(&"\u{1f680}".repeat(4000));
        let mut fine = says("tried");
        (long["trial"], fine["trial"]) = (true.into(), true.into());
        assert_eq!(act(&mut db, 0, &on, long).err().unwrap().0, "too_large");
        let tried = act(&mut db, 0, &on, fine).unwrap();
        assert!(tried.reply.is_empty() && tried.viewers.is_empty());
        let count: i64 = db
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        // A token replaced after it was checked is no longer good.
        let mut checked = says("late");
        let hash: String = db
            .query_row("SELECT token_hash FROM webhooks", [], |r| r.get(0))
            .unwrap();
        checked["hash"] = hash.into();
        let known = json!({"op":"webhook.check","webhookId":HOOK,"hash":checked["hash"]});
        assert_eq!(act(&mut db, 0, &on, known).unwrap().reply["known"], true);
        let renew = json!({"op":"webhook.token","webhookId":HOOK});
        act(&mut db, 1, &on, renew).unwrap();
        assert_eq!(
            act(&mut db, 0, &on, checked).err().map(Unposted::from),
            Some(Unposted::WrongToken)
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM messages", [], |r| r.get::<_, i64>(0)),
            Ok(1)
        );
        // A token's hash left in place would still be no way in once deleted.
        db.execute("UPDATE webhooks SET deleted_at=1", []).unwrap();
        assert_eq!(
            act(&mut db, 0, &on, says("hi")).err().map(Unposted::from),
            Some(Unposted::Gone)
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pictures_go_with_a_message_as_far_as_there_is_room() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let ana = device(&db, 1);
        let on = [(&ana, 1)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, false)).unwrap();
        let place = Place {
            channel: &lobby,
            epoch: 1,
            author: HOOK as i64,
        };
        // Six pictures, `p0` the avatar and the others in an embed each.
        const SIZE: i64 = 1 << 20;
        let ids: Vec<String> = (0..6).map(|n| format!("{:020}", n)).collect();
        let six = |body: &str, incoming: i64| {
            let pictures: Vec<Value> = (ids.iter())
                .map(|id| json!({"id":id,"key":"k".repeat(43),"iv":"i".repeat(16),"type":"image/jpeg","size":SIZE}))
                .collect();
            let embeds: Vec<Value> = (ids[1..].iter())
                .map(|id| json!({"title":"t","image":{"url":"https://example.org","picture":id},"footer":{"text":"f","icon_picture":id}}))
                .collect();
            json!({"op":"webhook.post","webhookId":HOOK,"body":body,"avatar":ids[0],"embeds":embeds,"pictures":pictures,"incoming":incoming})
        };
        // The message as stored, the ids listed inside and outside, and the files to delete.
        let post = |db: &mut Connection, record: Value| {
            let done = act(db, 0, &on, record).unwrap();
            let sent = done.reply["message"].clone();
            let plain = opened(&hook.bundle, &SECRET, &place, &sent["sealed"]).unwrap();
            let list = |value: &Value| -> Vec<String> {
                (value.as_array().into_iter().flatten())
                    .map(|p| p["id"].as_str().unwrap().to_owned())
                    .collect()
            };
            let inside = list(&plain["pictures"]);
            assert_eq!(list(&sent["pictures"]), inside);
            assert_eq!(
                plain["webhook"]["avatar"].is_string(),
                inside.contains(&ids[0])
            );
            for (id, embed) in ids[1..].iter().zip(plain["embeds"].as_array().unwrap()) {
                let there = json!(inside.contains(id).then_some(id));
                assert_eq!(embed["image"]["picture"], there);
                assert_eq!(embed["footer"]["icon_picture"], there);
                assert_eq!(embed["image"]["url"], "https://example.org");
            }
            (sent, inside, done.remove)
        };
        let all = 6 * (SIZE + 16);
        let (first, inside, gone) = post(&mut db, six("hi", all));
        assert_eq!((inside, gone), (ids.clone(), vec![]));
        assert!(first.get("previews").is_none());
        assert_eq!(first["attachments"], json!([]));
        assert_eq!(
            first["pictures"][0],
            json!({"id":ids[0],"kind":"image","type":"application/octet-stream","name":"attachment","size":SIZE + 16})
        );
        // They go with it.
        let delete = json!({"op":"text.delete","messageId":first["id"]});
        let mut gone = act(&mut db, 1, &on, delete).unwrap().remove;
        gone.sort();
        assert_eq!(gone, ids);
        let left = |db: &Connection| {
            db.query_row("SELECT count(*) FROM attachments", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
        };
        assert_eq!(left(&db), 0);
        let set =
            |db: &Connection, key: &str, value: &str| crate::store::set(db, key, value).unwrap();
        let clear = |db: &Connection| db.execute("DELETE FROM attachments", []).unwrap();

        // Too long with all their keys: the last ones go, and the avatar would go last.
        let body = "a".repeat(10_800);
        let (_, inside, gone) = post(&mut db, six(&body, all));
        assert!((1..6).contains(&inside.len()), "{inside:?}");
        assert_eq!(inside, ids[..inside.len()]);
        let mut left_out = ids[inside.len()..].to_vec();
        left_out.reverse();
        assert_eq!(gone, left_out);
        assert_eq!(left(&db), inside.len() as i64);
        clear(&db);
        // Too long without any.
        let long = act(&mut db, 0, &on, six(&"a".repeat(12_288), all));
        assert_eq!(long.err().map(Unposted::from), Some(Unposted::TooLarge));

        // Storage has room for three, and then for one, as uploads are arriving.
        set(&db, "filesQuotaMb", "4");
        for (others, fit) in [(0, 3), (2 * SIZE, 1), (4 * SIZE, 0)] {
            let (sent, inside, gone) = post(&mut db, six("hi", all + others));
            assert_eq!((inside, gone), (ids[..fit].to_vec(), ids[fit..].to_vec()));
            assert_eq!(sent.get("pictures").is_some(), fit > 0);
            clear(&db);
        }
        // None where people may attach none, or none that large.
        set(&db, "filesQuotaMb", "2048");
        for most in ["0", "1"] {
            set(&db, "maxImageMb", most);
            assert_eq!(post(&mut db, six("hi", all)).1, Vec::<String>::new());
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn people_do_with_its_messages_what_they_may_with_anyones() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let (ana, ben) = (device(&db, 1), device(&db, 2));
        let on = [(&ana, 1), (&ben, 2)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, false)).unwrap();
        let sent = act(&mut db, 0, &on, says("hi")).unwrap().reply["message"].clone();
        let id = &sent["id"];
        // Nobody edits it, not even an Admin, and only text.manage deletes or pins it.
        let edit = json!({"op":"text.edit","messageId":id,"sealed":sent["sealed"]});
        assert_eq!(act(&mut db, 1, &on, edit).err().unwrap().0, "forbidden");
        for op in ["text.delete", "message.pin"] {
            let record = json!({"op":op,"messageId":id});
            assert_eq!(act(&mut db, 2, &on, record).err().unwrap().0, "forbidden");
        }
        act(
            &mut db,
            2,
            &on,
            json!({"op":"reaction.add","messageId":id,"emoji":"\u{1f44d}"}),
        )
        .unwrap();
        act(
            &mut db,
            2,
            &on,
            json!({"op":"read.mark","channelId":lobby,"messageId":id}),
        )
        .unwrap();
        act(&mut db, 1, &on, json!({"op":"message.pin","messageId":id})).unwrap();
        let thread = json!({"op":"thread.create","channelId":lobby,"messageId":id,"name":"Why"});
        let thread = act(&mut db, 2, &on, thread).unwrap().reply["thread"]["id"].clone();
        db.execute(
            "INSERT INTO messages (channel_id,author_id,body,created_at,reply_to) VALUES (?1,2,'ok',1,?2)",
            params![lobby, id.as_i64()],
        )
        .unwrap();
        let read = json!({"op":"text.history","channelId":lobby});
        let page = act(&mut db, 2, &on, read).unwrap().reply["messages"].clone();
        assert_eq!(page[0]["sealed"], sent["sealed"]);
        assert_eq!(page[0]["reactions"][0]["userIds"], json!([2]));
        assert_eq!(page[0]["thread"]["id"], thread);
        assert!(page[0]["pinnedAt"].is_i64());
        assert_eq!(
            page[1]["replyTo"]["author"],
            json!({"id":HOOK,"username":"GitHub","kind":"webhook"})
        );
        assert!(page[1]["author"].get("kind").is_none());

        // Its thread has keys of its own, which the device is not given.
        let thread = thread.as_str().unwrap();
        let there = gives(&ana, &hook.bundle, thread, 1, false);
        assert_eq!(act(&mut db, 1, &on, there).err().unwrap().0, "invalid");
        let made = act(&mut db, 1, &on, gives(&ana, &ana.bundle, thread, 1, false)).unwrap();
        assert!(made.needs.is_empty());

        // Only the server seals like this. What a person may send, with nothing
        // changed but the version, is refused; so is the server's own.
        let mut sealed = by_person(&ana, &lobby, 1, &SECRET);
        let send = |db: &mut Connection, op: &str, id: &Value, sealed: &Value| {
            let record = json!({"op":op,"channelId":lobby,"messageId":id,"sealed":sealed});
            act(db, 1, &on, record)
        };
        let own = send(&mut db, "text.send", &Value::Null, &sealed).unwrap();
        let own = own.reply["message"]["id"].clone();
        send(&mut db, "text.edit", &own, &sealed).unwrap();
        sealed["v"] = 3.into();
        for op in ["text.send", "text.edit"] {
            let refused = send(&mut db, op, &own, &sealed).err().unwrap();
            assert_eq!(refused.0, "invalid", "{op}");
        }
        sealed["v"] = 2.into();
        send(&mut db, "text.send", &Value::Null, &sealed).unwrap();
        sealed["device"] = hook.device.clone().into();
        for sealed in [&sealed, &sent["sealed"]] {
            let refused = send(&mut db, "text.send", &Value::Null, sealed)
                .err()
                .unwrap();
            assert_eq!(refused.0, "invalid");
        }
        act(&mut db, 1, &on, json!({"op":"text.delete","messageId":id})).unwrap();
        let sealed: Option<String> = db
            .query_row(
                "SELECT sealed FROM messages WHERE id=?1",
                [id.as_i64()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sealed, None);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn apps_are_asked_one_at_a_time() {
        let mut asking = Asking::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let some = |device: &str| (Some(device.to_owned()), true);
        assert_eq!(asking.next(1, &[], at(0)), (None, false));
        assert_eq!(asking.next(1, &["a", "b"], at(0)), some("a"));
        // However often it is wanted, and whatever epochs are made meanwhile.
        for epoch in 1..50 {
            assert_eq!(asking.next(epoch, &["a", "b"], at(4)), (None, true));
        }
        assert_eq!(asking.next(50, &["a", "b"], at(5)), some("b"));
        // Both asked: they are left alone for a while, unless the key is new.
        assert_eq!(asking.next(50, &["a", "b"], at(10)), (None, false));
        assert_eq!(asking.next(50, &["a", "b", "c"], at(11)), some("c"));
        assert_eq!(asking.next(51, &["a", "b"], at(16)), some("a"));
        assert_eq!(asking.next(51, &["a"], at(40)), (None, false));
        assert_eq!(asking.next(51, &["a"], at(46)), some("a"));
    }

    #[test]
    fn a_bad_key_for_it_spoils_nothing_for_people_in_the_same_commit() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let (ana, ben) = (device(&db, 1), device(&db, 2));
        let on = [(&ana, 1), (&ben, 2)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        // Sealed for ben's keys under the hook's name: it can't be opened.
        let mut elsewhere = ben.bundle.clone();
        elsewhere["deviceId"] = hook.device.clone().into();
        let all: Vec<(Value, Value)> = [&ana.bundle, &ben.bundle, &elsewhere]
            .map(|to| ana.share(&lobby, 1, &SECRET, to, 5).unwrap())
            .into();
        let mut pairs: Vec<Value> = all
            .iter()
            .map(|(head, _)| head["pairs"][0].clone())
            .collect();
        pairs.sort_by_key(|pair| pair[0].as_str().unwrap().to_owned());
        let mut commit = all[0].0.clone();
        let signed = json!(["text", lobby, 1, ana.device, 5, pairs]);
        let signed = format!("invid-e2ee-commit-v1\n{signed}");
        commit["sig"] = ana.sign(signed.as_bytes()).unwrap().into();
        commit["pairs"] = pairs.into();
        commit["wraps"] = all.into_iter().map(|(_, wrap)| wrap).collect();
        let done = act(&mut db, 1, &on, json!({"op":"e2ee.commit","commit":commit})).unwrap();
        let mut people = vec![ana.device.clone(), ben.device.clone()];
        people.sort();
        let mut stored: Vec<String> = serde_json::from_value(done.reply["stored"].clone()).unwrap();
        stored.sort();
        assert_eq!(
            (stored, &done.reply["created"]),
            (people.clone(), &json!(true))
        );
        let mut told: Vec<String> = done.deliveries.iter().map(|(to, _)| to.clone()).collect();
        told.sort();
        assert_eq!(told, people);
        assert_eq!(wraps(&db, &ben.device), [(lobby.clone(), 1)]);
        assert_eq!(wraps(&db, &hook.device), []);
        assert_eq!(asked(&done).len(), 2);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_made_up_key_is_found_out_by_what_people_wrote() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let (ana, ben, cy) = (device(&db, 1), device(&db, 2), device(&db, 3));
        let on = [(&ana, 1), (&ben, 2), (&cy, 3)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        let first = says_key(&ana, &ana.bundle, &lobby, 1, &SECRET, false);
        act(&mut db, 1, &on, first).unwrap();
        let give = |db: &mut Connection, from: &Keys, secret: &[u8; 32], epoch: u64| {
            let user = from.bundle["userId"].as_u64().unwrap();
            let record = says_key(from, &hook.bundle, &lobby, epoch, secret, true);
            let done = act(db, user, &on, record).unwrap();
            done.reply["stored"] == json!([hook.device])
        };
        // Nobody wrote yet, so nothing tells ben's made-up key from a good one.
        // It stays when cy gives another, and the log says that they differ.
        assert!(give(&mut db, &ben, &WRONG, 1));
        assert!(!give(&mut db, &ben, &SECRET, 1));
        for _ in 0..3 {
            assert!(!give(&mut db, &cy, &SECRET, 1));
        }
        assert_eq!(holds(&mut db, &lobby), Some((1, WRONG)));
        let noted = keys_noted(&db);
        assert_eq!(noted.len(), 2, "{noted:?}");
        let got = format!(
            "|webhook.key|Lobby: the server got key 1 from device {}",
            ben.device
        );
        assert!(noted[0].ends_with(&got), "{noted:?}");
        assert!(
            noted[1].contains(&cy.device)
                && noted[1].contains(&format!("the one ben gave from device {}", ben.device)),
            "{noted:?}"
        );
        // His own messages under it prove nothing, and once ana wrote, the key
        // is dropped at the next look and someone is asked again.
        writes(&db, &ben, &lobby, 1, &WRONG);
        let look = || json!({"op":"webhook.keys"});
        assert!(act(&mut db, 0, &on, look()).unwrap().needs.is_empty());
        writes(&db, &ana, &lobby, 1, &SECRET);
        let looked = act(&mut db, 0, &on, look()).unwrap();
        assert_eq!(
            asked(&looked),
            [(lobby.clone(), ana.device.clone(), vec![1])]
        );
        assert_eq!(ready(&mut db), false);
        // Now it is refused outright, and a good one is taken and stays.
        assert!(!give(&mut db, &ben, &WRONG, 1));
        assert!(give(&mut db, &cy, &SECRET, 1));
        assert!(!give(&mut db, &ben, &WRONG, 1));
        assert!(act(&mut db, 0, &on, look()).unwrap().needs.is_empty());
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));

        // One still held when the good key comes makes way for it at once.
        let second = says_key(&ana, &ana.bundle, &lobby, 2, &SECRET, false);
        act(&mut db, 1, &on, second).unwrap();
        assert!(give(&mut db, &ben, &WRONG, 2));
        writes(&db, &ana, &lobby, 2, &SECRET);
        assert!(give(&mut db, &cy, &SECRET, 2));
        // With a newer key held, the older ones are gone.
        assert_eq!(wraps(&db, &hook.device), [(lobby.clone(), 2)]);
        assert_eq!(holds(&mut db, &lobby), Some((2, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Ana made epoch 1 of the lobby. `give` has someone share a secret for it
    /// with the server, and says whether that was stored.
    fn lobby_with_a_webhook() -> (std::path::PathBuf, Connection, String, [Keys; 4]) {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let who = [1, 2, 3, 4].map(|user| device(&db, user));
        act(&mut db, 1, &[(&who[0], 1)], make(&lobby)).unwrap();
        let first = says_key(&who[0], &who[0].bundle, &lobby, 1, &SECRET, false);
        act(&mut db, 1, &[(&who[0], 1)], first).unwrap();
        (dir, db, lobby, who)
    }

    fn give(db: &mut Connection, from: &Keys, lobby: &str, secret: &[u8; 32]) -> bool {
        let user = from.bundle["userId"].as_u64().unwrap();
        let hook = ours(db);
        let record = says_key(from, &hook.bundle, lobby, 1, secret, true);
        let done = act(db, user, &[(from, user)], record).unwrap();
        done.reply["stored"] == json!([hook.device])
    }

    fn look(db: &mut Connection) {
        act(db, 0, &[], json!({"op":"webhook.keys"})).unwrap();
    }

    #[test]
    fn one_member_cant_put_a_key_of_their_own_in_a_good_ones_place() {
        // Whether whoever gave the good key made the epoch or not.
        for giver in [0, 2] {
            let (dir, mut db, lobby, who) = lobby_with_a_webhook();
            assert!(give(&mut db, &who[giver], &lobby, &SECRET));
            writes(&db, &who[1], &lobby, 1, &WRONG);
            assert!(!give(&mut db, &who[1], &lobby, &WRONG));
            writes(&db, &who[1], &lobby, 1, &WRONG);
            assert!(!give(&mut db, &who[1], &lobby, &WRONG));
            assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
            drop(db);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn one_member_cant_have_a_good_key_dropped_or_refused() {
        let (dir, mut db, lobby, who) = lobby_with_a_webhook();
        assert!(give(&mut db, &who[2], &lobby, &SECRET));
        for _ in 0..3 {
            writes(&db, &who[1], &lobby, 1, &WRONG);
            look(&mut db);
            assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        }
        // Nor kept out, when what is held is lost.
        let hook = ours(&mut db).device;
        db.execute("DELETE FROM epoch_wraps WHERE device_id=?1", [hook])
            .unwrap();
        assert!(give(&mut db, &who[2], &lobby, &SECRET));
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_made_up_key_goes_when_its_epochs_maker_or_two_others_wrote() {
        // Whoever made the epoch knows its key: ana's own message is enough.
        // Of the others it takes two, or one whose message a better key opens.
        for (writers, dropped) in [(&[0][..], true), (&[2], false), (&[2, 3], true)] {
            let (dir, mut db, lobby, who) = lobby_with_a_webhook();
            assert!(give(&mut db, &who[1], &lobby, &WRONG));
            writes(&db, &who[1], &lobby, 1, &WRONG);
            for writer in writers {
                writes(&db, &who[*writer], &lobby, 1, &SECRET);
            }
            look(&mut db);
            let left = (!dropped).then_some((1, WRONG));
            assert_eq!(holds(&mut db, &lobby), left, "{writers:?}");
            assert!(give(&mut db, &who[0], &lobby, &SECRET), "{writers:?}");
            assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
            assert!(!give(&mut db, &who[1], &lobby, &WRONG));
            drop(db);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The lobby with a bot in it, made by ben (`who[1]`).
    fn lobby_with_a_bot() -> (std::path::PathBuf, Connection, String, [Keys; 4], Keys) {
        let (dir, mut db, lobby, who) = lobby_with_a_webhook();
        db.execute_batch("UPDATE roles SET permissions='[\"server.manage\"]' WHERE id='mods'")
            .unwrap();
        let made = json!({"op":"bot.create","name":"Helper"});
        let made = act(&mut db, 2, &[], made).unwrap();
        let bot = device(&db, made.reply["bot"]["id"].as_u64().unwrap());
        (dir, db, lobby, who, bot)
    }

    #[test]
    fn a_bots_key_has_its_owner_alone_for_a_witness() {
        let (dir, mut db, lobby, who, bot) = lobby_with_a_bot();
        // Ben's own message opens with what his bot gives. That is one person.
        writes(&db, &who[1], &lobby, 1, &WRONG);
        assert!(give(&mut db, &bot, &lobby, &WRONG));
        // So a person's key takes its place, and the bot's never takes a person's.
        assert!(give(&mut db, &who[2], &lobby, &SECRET));
        assert!(!give(&mut db, &bot, &lobby, &WRONG));
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        look(&mut db);
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();

        // With two others who can't be read by it, it is refused and dropped.
        let (dir, mut db, lobby, who, bot) = lobby_with_a_bot();
        writes(&db, &who[1], &lobby, 1, &WRONG);
        assert!(give(&mut db, &bot, &lobby, &WRONG));
        for writer in [&who[2], &who[3]] {
            writes(&db, writer, &lobby, 1, &SECRET);
        }
        look(&mut db);
        assert_eq!(holds(&mut db, &lobby), None);
        assert!(!give(&mut db, &bot, &lobby, &WRONG));
        // A right one from it, which two people's messages show, is taken.
        assert!(give(&mut db, &bot, &lobby, &SECRET));
        assert!(!give(&mut db, &who[1], &lobby, &WRONG));
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_person_who_gives_a_bots_key_too_stands_for_it() {
        let (dir, mut db, lobby, who, bot) = lobby_with_a_bot();
        let hook = ours(&mut db).device;
        let kept = |db: &Connection| -> String {
            db.query_row(
                "SELECT sender FROM epoch_wraps WHERE device_id=?1",
                [&hook],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert!(give(&mut db, &bot, &lobby, &SECRET));
        assert_eq!(kept(&db), bot.device);
        assert!(give(&mut db, &who[1], &lobby, &SECRET));
        assert_eq!(kept(&db), who[1].device);
        assert!(!give(&mut db, &who[1], &lobby, &SECRET));
        // So another person's word is no longer enough to replace it.
        assert!(!give(&mut db, &who[2], &lobby, &WRONG));
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_log_says_that_a_key_was_a_bots() {
        let (dir, mut db, lobby, who, bot) = lobby_with_a_bot();
        assert!(give(&mut db, &bot, &lobby, &WRONG));
        writes(&db, &who[0], &lobby, 1, &SECRET);
        writes(&db, &who[1], &lobby, 1, &SECRET);
        look(&mut db);
        assert_eq!(holds(&mut db, &lobby), None);
        let log = crate::admin::tests::audited(&db);
        let log: Vec<_> = (log.iter())
            .filter(|line| line.contains("webhook.key") && line.contains("Helper"))
            .collect();
        assert!(!log.is_empty(), "{log:?}");
        assert!(
            log.iter().all(|line| line.contains("Helper (bot)")),
            "{log:?}"
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bot_that_made_the_epoch_shows_a_key_to_be_wrong_and_never_right() {
        let (dir, mut db, lobby, who, bot) = lobby_with_a_bot();
        let id = bot.bundle["userId"].as_u64().unwrap();
        db.execute(
            "UPDATE text_epochs SET sender=?1 WHERE channel_id=?2",
            [&bot.device, &lobby],
        )
        .unwrap();
        assert_eq!(
            maker(&db.transaction().unwrap(), &lobby, 1).unwrap(),
            Some(id as i64)
        );
        // Another's bot is nobody's witness; the maker's word is enough.
        assert!(give(&mut db, &who[1], &lobby, &WRONG));
        writes(&db, &bot, &lobby, 1, &SECRET);
        look(&mut db);
        assert_eq!(holds(&mut db, &lobby), None);
        assert!(!give(&mut db, &who[1], &lobby, &WRONG));
        assert!(give(&mut db, &who[2], &lobby, &SECRET));
        // What opens the bot's messages is not shown to be right by that: ben's
        // bot could have made and written it all.
        let secret = |db: &mut Connection| {
            let tx = db.transaction().unwrap();
            let written = written(&tx, &lobby, 1).unwrap();
            judge(
                &written,
                &lobby,
                1,
                &SECRET,
                &[Some(3)],
                Some(id as i64),
                false,
            )
        };
        assert!(secret(&mut db) == Verdict::Unknown);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_damaged_message_keeps_no_key_away() {
        let (dir, mut db, lobby, who) = lobby_with_a_webhook();
        writes(&db, &who[0], &lobby, 1, &SECRET);
        for sealed in [
            "",
            "{",
            "not JSON",
            "7",
            "null",
            r#"{"epoch":1}"#,
            r#"{"epoch":1,"v":2}"#,
        ] {
            db.execute(
                "INSERT INTO messages (channel_id,author_id,body,sealed,created_at) VALUES (?1,3,'',?2,1)",
                params![lobby, sealed],
            )
            .unwrap();
        }
        assert!(!give(&mut db, &who[1], &lobby, &WRONG));
        assert!(give(&mut db, &who[1], &lobby, &SECRET));
        look(&mut db);
        assert_eq!(holds(&mut db, &lobby), Some((1, SECRET)));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_channel_only_webhooks_write_in_gets_new_keys_too() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let ana = device(&db, 1);
        let on = [(&ana, 1)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, false)).unwrap();
        let post = |db: &mut Connection| act(db, 0, &on, says("hi")).unwrap().rekey;
        assert_eq!(post(&mut db), None);
        let day = now() - 24 * 3_600_000;
        db.execute("UPDATE text_epochs SET created_at=?1", [day])
            .unwrap();
        assert_eq!(post(&mut db), Some(Some(vec![lobby.clone()])));
        // Once an hour, however much is posted and whatever was made since.
        assert_eq!(post(&mut db), None);
        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 2, false)).unwrap();
        db.execute("UPDATE text_epochs SET created_at=?1", [day])
            .unwrap();
        assert_eq!(post(&mut db), None);
        db.execute("UPDATE text_rekeys SET asked_at=asked_at-3600000", [])
            .unwrap();
        assert_eq!(post(&mut db), Some(Some(vec![lobby])));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_epoch_owed_for_a_webhook_that_left_outlives_a_restart() {
        let (dir, mut db) = server();
        let lobby = named(&db, "Lobby");
        let ana = device(&db, 1);
        let on = [(&ana, 1)];
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, false)).unwrap();
        let owed =
            |db: &mut Connection| act(db, 0, &[], json!({"op":"webhook.owed"})).unwrap().rekey;
        let delete = |id: u64| json!({"op":"webhook.delete","webhookId":id});
        act(&mut db, 1, &on, delete(HOOK)).unwrap();
        assert_eq!(owed(&mut db), None);
        act(&mut db, 1, &on, delete(HOOK + 1)).unwrap();
        for _ in 0..2 {
            assert_eq!(owed(&mut db), Some(Some(vec![lobby.clone()])));
        }
        act(&mut db, 1, &on, gives(&ana, &ana.bundle, &lobby, 2, false)).unwrap();
        assert_eq!(owed(&mut db), None);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_look_at_its_keys_takes_a_few_channels_at_a_time() {
        let (dir, mut db) = server();
        let ana = device(&db, 1);
        let on = [(&ana, 1)];
        let lobby = named(&db, "Lobby");
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        for n in 0..25 {
            db.execute_batch(&format!(
                "INSERT INTO channels (id,name,position,created_at) VALUES ('ch{n:02}','c{n}',{n},0);
                INSERT INTO members (id,username,first_seen,last_seen,kind) VALUES ({0},'w',0,0,'webhook');
                INSERT INTO webhooks (id,channel_id,name,token_hash,creator,created_at) VALUES ({0},'ch{n:02}','w','',1,0);",
                HOOK + 1 + n
            ))
            .unwrap();
            act(
                &mut db,
                1,
                &on,
                gives(&ana, &ana.bundle, &format!("ch{n:02}"), 1, false),
            )
            .unwrap();
        }
        let look = json!({"op":"webhook.keys","after":null});
        let some = act(&mut db, 0, &on, look).unwrap();
        assert!(some.needs.len() >= 19 && some.needs.len() <= 20);
        let look = json!({"op":"webhook.keys","after":some.reply["next"]});
        let rest = act(&mut db, 0, &on, look).unwrap();
        assert_eq!(some.needs.len() + rest.needs.len(), 25);
        assert!(!rest.reply.contains_key("next"));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn it_holds_keys_only_where_a_webhook_posts() {
        let (dir, mut db) = server();
        let (lobby, gaming) = (named(&db, "Lobby"), named(&db, "Gaming"));
        let ana = device(&db, 1);
        let on = [(&ana, 1)];
        // None before the first webhook, and then it is not a member's device.
        assert!(keys(&db.transaction().unwrap()).unwrap().is_none());
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        act(&mut db, 1, &on, make(&lobby)).unwrap();
        let hook = ours(&mut db);
        assert!(
            crate::device::bundles(&db.transaction().unwrap())
                .unwrap()
                .iter()
                .all(|bundle| bundle["deviceId"] != hook.device.as_str())
        );
        let refused = |db: &mut Connection, record: Value| {
            act(db, 1, &on, record).err().map(|(code, _)| code)
        };
        // Not a recipient elsewhere, never a sender, and not to be removed.
        let elsewhere = gives(&ana, &hook.bundle, &gaming, 1, false);
        assert_eq!(refused(&mut db, elsewhere.clone()), Some("invalid"));
        let sender = gives(&hook, &ana.bundle, &lobby, 1, false);
        assert_eq!(refused(&mut db, sender), Some("invalid"));
        let remove = json!({"op":"device.remove","deviceId":hook.device});
        assert_eq!(refused(&mut db, remove), Some("not_found"));
        assert!(crate::keys::is_own(&db.transaction().unwrap(), &hook.device).unwrap());

        act(&mut db, 1, &on, gives(&ana, &hook.bundle, &lobby, 1, false)).unwrap();
        // One of two gone changes nothing; the last takes the key with it.
        let delete = |id: u64| json!({"op":"webhook.delete","webhookId":id});
        let first = act(&mut db, 1, &on, delete(HOOK)).unwrap();
        assert!(first.rekey.is_none());
        assert_eq!(wraps(&db, &hook.device), [(lobby.clone(), 1)]);
        let to = json!({"op":"webhook.update","webhookId":HOOK + 1,"channelId":gaming});
        let moved = act(&mut db, 1, &on, to).unwrap();
        assert_eq!(moved.rekey, Some(Some(vec![lobby.clone()])));
        assert_eq!(wraps(&db, &hook.device), []);
        // The next epoch there is for people alone, and Gaming's is for it too.
        let owed = {
            let tx = db.transaction().unwrap();
            crate::keys::rekeys(&tx, moved.rekey, std::slice::from_ref(&gaming), &[1], &[]).unwrap()
        };
        assert_eq!(owed.requested, std::slice::from_ref(&lobby));
        let lobbys = &owed.channels[&lobby];
        assert_eq!(
            (lobbys.webhook, &lobbys.devices),
            (false, &vec![ana.device.clone()])
        );
        assert!(owed.channels[&gaming].webhook);
        assert!(owed.channels[&gaming].devices.contains(&hook.device));
        assert_eq!(refused(&mut db, elsewhere), None);
        // It is the same device for good, also with no webhook left.
        let last = act(&mut db, 1, &on, delete(HOOK + 1)).unwrap();
        assert_eq!(last.rekey, Some(Some(vec![gaming])));
        assert_eq!(wraps(&db, &hook.device), []);
        assert_eq!(ours(&mut db).bundle, hook.bundle);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn each_person_is_told_only_of_channels_they_can_see() {
        let (dir, mut db) = server();
        let (lobby, gaming) = (named(&db, "Lobby"), named(&db, "Gaming"));
        db.execute(
            "INSERT INTO channel_overrides (channel_id,target,allow,deny) VALUES (?1,'everyone','[]','[\"channel.view\"]')",
            [&gaming],
        )
        .unwrap();
        let told = |done: &Applied, user: u64| {
            let mut events = done.states[&user].events.iter();
            let mut found = events.find(|e| e["event"] == "webhooks").unwrap().clone();
            assert!(events.all(|e| e["event"] != "webhooks"));
            (found["channels"].take(), found["device"]["userId"].clone())
        };
        let one = act(&mut db, 1, &[], make(&gaming)).unwrap();
        assert_eq!(told(&one, 1), (json!([gaming]), json!(USER)));
        assert_eq!(told(&one, 2), (json!([]), json!(USER)));
        let mut both = [lobby.clone(), gaming.clone()];
        both.sort();
        let two = act(&mut db, 1, &[], make(&lobby)).unwrap();
        assert_eq!(told(&two, 1).0, json!(both));
        assert_eq!(told(&two, 2).0, json!([lobby]));
        // Deleting a channel takes it off the list as well.
        let gone = json!({"op":"channel.delete","channelId":gaming});
        let gone = act(&mut db, 1, &[], gone).unwrap();
        assert_eq!(told(&gone, 1).0, json!([lobby]));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
