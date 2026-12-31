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
    history::{Keys, random},
    keys::{Commit, Need, Viewers, WEBHOOK, ask, latest, own, own_keys},
    permissions::{Access, Permission},
    webhook_seal::{Content, Place, Unsealed, message},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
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

/// Holders of the newest text key of `channel` to ask for it, when a webhook
/// posts there and the device lacks it. Older keys are never asked for.
pub(super) fn need(
    tx: &Transaction<'_>,
    viewers: &mut Viewers,
    request: &Request,
    channel: &str,
    fresh: bool,
) -> Result<Option<Need>, Refused> {
    if !posts_in(tx, channel)? {
        return Ok(None);
    }
    let Some((device, _)) = own(tx, WEBHOOK).map_err(failed)? else {
        return Ok(None);
    };
    let newest = latest(tx, channel)?;
    let held = tx
        .prepare_cached(
            "SELECT 1 FROM epoch_wraps WHERE channel_id=?1 AND epoch=?2 AND device_id=?3",
        )
        .and_then(|mut s| s.exists(params![channel, newest as i64, device]))
        .map_err(failed)?;
    if newest == 0 || held {
        return Ok(None);
    }
    let found = ask(tx, viewers, request, channel, &device, &[newest], "")?;
    // With nobody to ask, whoever comes next is asked at once.
    Ok((found.filter(|need| !need.tells.is_empty())).map(|need| Need { fresh, ..need }))
}

/// Asks for whatever the device lacks, in every channel with a webhook.
pub(super) fn keep(
    tx: &Transaction<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let channels = channels(tx).map_err(failed)?;
    if channels.is_empty() || request.devices.is_empty() {
        return Ok(());
    }
    let mut viewers = Viewers::load(tx)?;
    for channel in channels {
        let need = need(tx, &mut viewers, request, &channel, true)?;
        out.needs.extend(need);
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
    let need = need(tx, &mut viewers, request, channel, true)?;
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
    match &mut out.rekey {
        None => out.rekey = Some(Some(vec![channel.to_owned()])),
        Some(Some(channels)) => channels.push(channel.to_owned()),
        // Every channel is getting one.
        Some(None) => {}
    }
    Ok(())
}

/// Whether a commit's wrap for this device is kept: only of the newest epoch,
/// so that the server reads nothing from before a webhook came, and only if it
/// opens, or it would keep out a good one.
pub(super) fn takes(tx: &Transaction<'_>, commit: &Commit, wrap: &Value) -> Result<bool, Refused> {
    if commit.epoch != latest(tx, &commit.channel)? {
        return Ok(false);
    }
    let Some(keys) = keys(tx)? else {
        return Ok(false);
    };
    let opens = keys
        .unwrap(wrap, &commit.channel, commit.epoch, &commit.sender)
        .is_ok();
    if !opens {
        crate::log::warn(
            "e2ee",
            format!(
                "Device {} gave the webhook device a key for {} that does not open",
                commit.sender, commit.channel
            ),
        );
    }
    Ok(opens)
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

/// `webhook.post`: seals a post with the newest key the device holds, which
/// may be older than the channel's newest, and sends it like any message.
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
    let content = Content {
        uid: &uid,
        body,
        sent_at: at,
        name: record["name"].as_str(),
        avatar: record["avatar"].as_str(),
        embeds: list("embeds"),
        pictures: list("pictures"),
    };
    let place = Place {
        channel: &channel,
        epoch,
        author: id,
    };
    let iv = random().map_err(failed)?;
    let sealed = message(&keys, &secret, &place, &content, iv).map_err(|why| match why {
        Unsealed::TooLarge => ("too_large", "That message is too long.".to_owned()),
        Unsealed::Shape => (
            "invalid",
            "An embed has something in it that this server can't pass on.".to_owned(),
        ),
        Unsealed::Failed => failed(()),
    })?;
    tx.execute(
        "INSERT INTO messages (channel_id,author_id,body,sealed,created_at) VALUES (?1,?2,'',?3,?4)",
        params![channel, id, sealed.to_string(), at],
    )
    .map_err(failed)?;
    let sent = crate::messages::message(tx, tx.last_insert_rowid())?;
    tx.execute("UPDATE webhooks SET last_used=?1 WHERE id=?2", [at, id])
        .map_err(failed)?;
    out.viewers
        .push((channel, json!({"event":"message","message":sent})));
    out.reply.insert("message".into(), sent);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admin::tests::server, messages::State, webhook_seal::tests::opened};
    use rusqlite::Connection;
    use std::collections::HashMap;

    const HOOK: u64 = 1 << 52;
    const SECRET: [u8; 32] = [7; 32];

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
            generations: HashMap::new(),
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
        let (mut commit, wrap) = from.share(channel, epoch, &SECRET, to, 5).unwrap();
        commit["wraps"] = json!([wrap]);
        commit["share"] = share.into();
        json!({"op":"e2ee.commit","commit":commit})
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
                assert!(need.fresh);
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

        // A newer epoch without it: asked for at once, and posts go on.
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

        // Only the server seals like this: not a person, in anyone's name.
        for device in [&ana.device, &hook.device] {
            let mut sealed = sent["sealed"].clone();
            sealed["device"] = device.clone().into();
            let record = json!({"op":"text.send","channelId":lobby,"sealed":sealed});
            assert_eq!(act(&mut db, 1, &on, record).err().unwrap().0, "invalid");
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
