//! Text archive keys (docs/e2ee.md). The server is only a delivery service:
//! it checks that commits are well formed and signed by a device of the
//! person sending them, stores the wraps and passes them on. It holds a key
//! that opens one only for its own devices: the history device, when the
//! operator turned it on, and the webhook device, for channels with a webhook.
use crate::{
    admin::{Actor, Applied, Request, audit, failed},
    bot::READS,
    device::Refused,
    permissions::{Access, Permission, Policy},
};
use aws_lc_rs::{
    digest::{SHA256, digest},
    signature::{ED25519, UnparsedPublicKey},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

/// The most wraps one commit carries; larger groups send a commit and then shares.
const WRAPS_MAX: usize = 1000;

/// Holders of epochs a device lacks, each to be asked to share them.
pub(super) struct Need {
    pub channel: String,
    pub device: String,
    /// The holder's device and the epochs it holds.
    pub tells: Vec<(String, Vec<u64>)>,
    /// For the webhook device: only apps that know of it are asked, and one
    /// at a time (webhook_device.rs, `Asking`).
    pub webhook: bool,
}

pub(super) fn handles(op: &str) -> bool {
    matches!(op, "e2ee.keys" | "e2ee.commit" | "device.remove")
}

fn invalid(message: String) -> Refused {
    ("invalid", message)
}

/// A base64url value without padding, of `min` to `max` bytes.
pub(super) fn b64(value: &Value, min: usize, max: usize, what: &str) -> Result<String, Refused> {
    let shape = || invalid(format!("{what} is not valid base64url."));
    let text = value.as_str().ok_or_else(shape)?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    if text.len() > (max * 4).div_ceil(3) || !text.bytes().all(plain) {
        return Err(shape());
    }
    match B64.decode(text) {
        Ok(bytes) if (min..=max).contains(&bytes.len()) => Ok(text.to_owned()),
        _ => Err(invalid(format!("{what} has the wrong length."))),
    }
}

pub(super) fn integer(value: &Value, min: u64, what: &str) -> Result<u64, Refused> {
    let found = value.as_u64().or_else(|| {
        (value.as_f64())
            .filter(|n| n.fract() == 0.0 && *n >= 0.0)
            .map(|n| n as u64)
    });
    found
        .filter(|n| *n >= min && *n < (1 << 53))
        .ok_or_else(|| invalid(format!("{what} is not valid.")))
}

pub(super) struct Commit {
    scope: String,
    pub channel: String,
    pub epoch: u64,
    pub sender: String,
    created_at: u64,
    pairs: Vec<(String, String)>,
    sig: String,
    wraps: Vec<Value>,
    share: bool,
}

impl Commit {
    /// What the sender signed.
    fn signed(&self) -> Vec<u8> {
        let head = (
            &self.scope,
            &self.channel,
            self.epoch,
            &self.sender,
            self.created_at,
            &self.pairs,
        );
        let mut bytes = b"invid-e2ee-commit-v1\n".to_vec();
        bytes.extend(serde_json::to_vec(&head).unwrap_or_default());
        bytes
    }

    fn header(&self) -> Value {
        json!({"scope":self.scope,"channelId":self.channel,"epoch":self.epoch,"sender":self.sender,
            "createdAt":self.created_at,"pairs":self.pairs,"sig":self.sig})
    }

    /// Whether the device with this Ed25519 key signed it.
    pub fn verify(&self, key: &str) -> Result<(), Refused> {
        let key = B64.decode(key).map_err(failed)?;
        let sig = B64.decode(&self.sig).map_err(failed)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.signed(), &sig)
            .map_err(|_| invalid("The commit's signature is wrong.".into()))
    }

    /// How many devices it has a wrap for.
    pub fn count(&self) -> usize {
        self.wraps.len()
    }

    pub fn wraps_for(&self, device: &str) -> bool {
        self.pairs.iter().any(|(named, _)| named == device)
    }

    /// As it is delivered to one device: with only that device's wrap, and
    /// every pair, so that the signature still verifies.
    pub fn trimmed(&self, device: &str) -> Value {
        let mut commit = self.header();
        let own = |wrap: &&Value| wrap["device"].as_str() == Some(device);
        commit["wraps"] = self.wraps.iter().filter(own).cloned().collect();
        commit
    }

    /// A commit's shape: its signed header and its wraps. `pairs` must list
    /// every wrap, strictly sorted by device, each with the hash of that wrap.
    /// `scopes` are those the request takes, and `most` the wraps it may carry.
    pub fn parse(value: &Value, scopes: &[&str], most: usize) -> Result<Self, Refused> {
        if !value.is_object() {
            return Err(invalid("The commit is missing.".into()));
        }
        let scope = (value["scope"].as_str())
            .filter(|scope| scopes.contains(scope))
            .ok_or_else(|| invalid(format!("A commit's scope is {}.", scopes.join(" or "))))?;
        let channel = (value["channelId"].as_str())
            .filter(|id| id.encode_utf16().count() <= 64)
            .ok_or_else(|| invalid("The commit names no channel.".into()))?;
        let list = (value["wraps"].as_array())
            .filter(|wraps| !wraps.is_empty() && wraps.len() <= most)
            .ok_or_else(|| invalid(format!("A commit carries 1 to {most} wraps.")))?;
        let mut wraps = Vec::new();
        let mut computed = Vec::new();
        for wrap in list {
            if !wrap.is_object() {
                return Err(invalid("A wrap is missing.".into()));
            }
            let device = b64(&wrap["device"], 16, 16, "A wrap's device")?;
            let eph = b64(&wrap["eph"], 32, 32, "A wrap's ephemeral key")?;
            let kem = b64(&wrap["kem"], 1088, 1088, "A wrap's ML-KEM ciphertext")?;
            let iv = b64(&wrap["iv"], 12, 12, "A wrap's IV")?;
            let ct = b64(&wrap["ct"], 48, 48, "A wrap's ciphertext")?;
            let mut all = Vec::new();
            for part in [&eph, &kem, &iv, &ct] {
                all.extend(B64.decode(part).map_err(failed)?);
            }
            computed.push((device.clone(), B64.encode(digest(&SHA256, &all))));
            wraps.push(json!({"device":device,"eph":eph,"kem":kem,"iv":iv,"ct":ct}));
        }
        // Plain string order, as the applications sort them.
        computed.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
        if computed.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(invalid("A commit has two wraps for one device.".into()));
        }
        let listed = (value["pairs"].as_array())
            .filter(|pairs| pairs.len() == wraps.len())
            .and_then(|pairs| {
                (pairs.iter())
                    .map(|pair| match pair.as_array().map(Vec::as_slice) {
                        Some([Value::String(device), Value::String(hash)]) => Some((device, hash)),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| {
                invalid("A commit lists a signed hash for each of its wraps in pairs.".into())
            })?;
        if listed
            .windows(2)
            .any(|pair| pair[0].0.encode_utf16().ge(pair[1].0.encode_utf16()))
        {
            return Err(invalid("A commit's pairs must be sorted by device.".into()));
        }
        if (computed.iter().zip(&listed))
            .any(|((device, hash), (named, signed))| device != *named || hash != *signed)
        {
            return Err(invalid("A wrap does not match its signed hash.".into()));
        }
        Ok(Self {
            scope: scope.to_owned(),
            channel: channel.to_owned(),
            epoch: integer(&value["epoch"], 1, "The commit's epoch")?,
            sender: b64(&value["sender"], 16, 16, "The commit's sender")?,
            created_at: integer(&value["createdAt"], 0, "The commit's time")?,
            pairs: computed,
            sig: b64(&value["sig"], 64, 64, "The commit's signature")?,
            wraps,
            share: value["share"] == true,
        })
    }
}

/// The channel `id`, when `user` can see it.
fn visible(tx: &Transaction<'_>, user: i64, id: &Value) -> Result<String, Refused> {
    let gone = || ("not_found", "That channel no longer exists.".to_owned());
    let id = id.as_str().ok_or_else(gone)?;
    let mut access = crate::permissions::read_access(tx, user).map_err(failed)?;
    match access.channel(id) {
        Some(grants) if grants.contains(Permission::View) => Ok(id.to_owned()),
        _ => Err(gone()),
    }
}

/// Where the server's own devices are kept, in `settings`.
pub(super) const HISTORY: &str = "secret.historyDevice";
pub(super) const WEBHOOK: &str = "secret.webhookDevice";

fn stored(tx: &Transaction<'_>, which: &str) -> rusqlite::Result<Option<String>> {
    tx.prepare_cached("SELECT value FROM settings WHERE key=?1")?
        .query_row([which], |r| r.get(0))
        .optional()
}

/// One of the server's own devices, by id and public bundle, if there is one.
pub(super) fn own(
    tx: &Transaction<'_>,
    which: &str,
) -> Result<Option<(String, Value)>, Box<dyn std::error::Error>> {
    let Some(stored) = stored(tx, which)? else {
        return Ok(None);
    };
    let mut keys: Value = serde_json::from_str(&stored)?;
    let bundle = keys["bundle"].take();
    let id = bundle["deviceId"]
        .as_str()
        .ok_or("a server device without an id")?
        .to_owned();
    Ok(Some((id, bundle)))
}

/// The history device's id and public bundle, while the operator has it on.
pub(super) fn history(
    tx: &Transaction<'_>,
) -> Result<Option<(String, Value)>, Box<dyn std::error::Error>> {
    own(tx, HISTORY)
}

/// Whether `device` is one of the server's own, whose id nobody else may use.
pub(super) fn is_own(
    tx: &Transaction<'_>,
    device: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    for which in [HISTORY, WEBHOOK] {
        if own(tx, which)?.is_some_and(|(id, _)| id == device) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The keys of one of the server's own devices, if there is one.
pub(super) fn own_keys(
    tx: &Transaction<'_>,
    which: &str,
) -> Result<Option<crate::history::Keys>, Refused> {
    let Some(stored) = stored(tx, which).map_err(failed)? else {
        return Ok(None);
    };
    match crate::history::Keys::parse(&stored) {
        Ok(keys) => Ok(Some(keys)),
        Err(problem) => {
            crate::log::warn(
                "e2ee",
                format!("The keys in {which} cannot be read: {problem}"),
            );
            Ok(None)
        }
    }
}

/// Shares the epochs in `lacking` that the history device holds with
/// `device`, signed by the history device. Returns the epochs shared.
fn share_from_history(
    tx: &Transaction<'_>,
    channel: &str,
    device: &str,
    lacking: &[u64],
    out: &mut Applied,
) -> Result<HashSet<u64>, Refused> {
    let mut shared = HashSet::new();
    if lacking.is_empty() {
        return Ok(shared);
    }
    let Some(keys) = own_keys(tx, HISTORY)? else {
        return Ok(shared);
    };
    let recipient: Option<String> = tx
        .query_row(
            "SELECT bundle FROM devices WHERE device_id=?1",
            [device],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)?;
    let Some(recipient) = recipient else {
        return Ok(shared);
    };
    let recipient: Value = serde_json::from_str(&recipient).map_err(failed)?;
    let held: Vec<(i64, String, String)> = tx
        .prepare_cached("SELECT epoch,sender,wrap FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2 ORDER BY epoch")
        .and_then(|mut s| {
            s.query_map([channel, keys.device.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect()
        })
        .map_err(failed)?;
    for (epoch, sender, wrap) in held {
        let epoch = epoch as u64;
        if !lacking.contains(&epoch) {
            continue;
        }
        let wrap: Value = serde_json::from_str(&wrap).map_err(failed)?;
        let secret = match keys.unwrap(&wrap, channel, epoch, &sender) {
            Ok(secret) => secret,
            Err(_) => {
                crate::log::warn(
                    "e2ee",
                    format!(
                        "The history device could not open its key for epoch {epoch} in {channel}"
                    ),
                );
                continue;
            }
        };
        let now = crate::admin::now();
        let (header, wrap) = keys
            .share(channel, epoch, &secret, &recipient, now)
            .map_err(failed)?;
        let added = tx
            .execute(
                "INSERT OR IGNORE INTO epoch_wraps (channel_id,epoch,device_id,wrap,sender,sig,created_at,pairs)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![channel, epoch as i64, device, wrap.to_string(), keys.device,
                    header["sig"].as_str(), now, header["pairs"].to_string()],
            )
            .map_err(failed)?;
        if added > 0 {
            let mut delivered = header;
            delivered["wraps"] = json!([wrap]);
            out.deliveries.push((
                device.to_owned(),
                json!({"event":"e2ee.commit","commit":delivered}),
            ));
        }
        shared.insert(epoch);
    }
    Ok(shared)
}

/// Makes or removes the history device to match the `historyEscrow`
/// setting. The apps hear of it in the state the resync sends each of them. Turning it off deletes its keys and every wrap addressed to it;
/// shares it already made stay with their recipients.
pub(super) fn sync_history(
    tx: &Transaction<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let wanted = tx
        .query_row(
            "SELECT value FROM settings WHERE key='historyEscrow'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(failed)?
        .is_some_and(|value| value == "1");
    let held = history(tx).map_err(failed)?;
    match (wanted, held) {
        (true, None) => {
            let (keys, stored) =
                crate::history::Keys::create(0, crate::admin::now()).map_err(failed)?;
            tx.execute(
                "INSERT INTO settings (key,value) VALUES ('secret.historyDevice',?1)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [stored],
            )
            .map_err(failed)?;
            crate::log::info(
                "e2ee",
                "History device made: newcomers can read text history straight away",
            );
            // Apps online are asked for every epoch it lacks.
            let mut viewers = Viewers::load(tx)?;
            for channel in epoch_channels(tx)? {
                let lacking = missing(tx, &channel, &keys.device)?;
                out.needs.extend(ask(
                    tx,
                    &mut viewers,
                    request,
                    &channel,
                    &keys.device,
                    &lacking,
                    "",
                )?);
            }
        }
        (false, Some((device, _))) => {
            tx.execute("DELETE FROM epoch_wraps WHERE device_id=?1", [&device])
                .map_err(failed)?;
            tx.execute("DELETE FROM settings WHERE key='secret.historyDevice'", [])
                .map_err(failed)?;
            crate::log::info("e2ee", "History device deleted");
        }
        _ => {}
    }
    Ok(())
}

/// Who can see channels, worked out once for many people.
pub(super) struct Viewers {
    policy: Policy,
    seen: HashMap<i64, Access>,
}

impl Viewers {
    pub fn load(tx: &Transaction<'_>) -> Result<Self, Refused> {
        Ok(Self {
            policy: Policy::load(tx).map_err(failed)?,
            seen: HashMap::new(),
        })
    }

    pub fn can(&mut self, user: i64, channel: &str) -> Result<bool, Refused> {
        if !self.seen.contains_key(&user) {
            self.seen
                .insert(user, self.policy.access(user).map_err(failed)?);
        }
        let access = self.seen.get_mut(&user).ok_or_else(|| failed(()))?;
        Ok(access
            .channel(channel)
            .is_some_and(|grants| grants.contains(Permission::View)))
    }
}

/// Every registered device of someone not banned, with its owner.
fn devices(tx: &Transaction<'_>) -> Result<Vec<(String, i64)>, Refused> {
    tx.prepare_cached(
        "SELECT device_id,user_id FROM devices d WHERE NOT EXISTS
        (SELECT 1 FROM bans b WHERE b.member_id=d.user_id)",
    )
    .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
    .map_err(failed)
}

/// Devices a channel's text epoch may be wrapped for: those of everyone not
/// banned who can view it, the history device, and the webhook device where a
/// webhook posts.
fn eligible(
    tx: &Transaction<'_>,
    viewers: &mut Viewers,
    channel: &str,
) -> Result<HashSet<String>, Refused> {
    let mut found = HashSet::new();
    for (device, user) in devices(tx)? {
        if viewers.can(user, channel)? {
            found.insert(device);
        }
    }
    found.extend(history(tx).map_err(failed)?.map(|(id, _)| id));
    if crate::webhook_device::posts_in(tx, channel)? {
        found.extend(own(tx, WEBHOOK).map_err(failed)?.map(|(id, _)| id));
    }
    Ok(found)
}

/// Devices of people kicked and not yet back: their new wraps are withheld.
fn withheld(tx: &Transaction<'_>, users: &[u64]) -> Result<HashSet<String>, Refused> {
    let mut found = HashSet::new();
    for user in users {
        let list = tx
            .prepare_cached("SELECT device_id FROM devices WHERE user_id=?1")
            .and_then(|mut s| {
                s.query_map([*user as i64], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()
            })
            .map_err(failed)?;
        found.extend(list);
    }
    Ok(found)
}

pub(super) fn latest(tx: &Transaction<'_>, channel: &str) -> Result<u64, Refused> {
    tx.query_row(
        "SELECT COALESCE(MAX(epoch),0) FROM text_epochs WHERE channel_id=?1",
        [channel],
        |r| r.get::<_, i64>(0),
    )
    .map(|latest| latest.max(0) as u64)
    .map_err(failed)
}

/// Epochs of a channel `device` holds no wrap for.
fn missing(tx: &Transaction<'_>, channel: &str, device: &str) -> Result<Vec<u64>, Refused> {
    let held: HashSet<i64> = tx
        .prepare_cached("SELECT epoch FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2")
        .and_then(|mut s| s.query_map([channel, device], |r| r.get(0))?.collect())
        .map_err(failed)?;
    Ok((1..=latest(tx, channel)?)
        .filter(|epoch| !held.contains(&(*epoch as i64)))
        .collect())
}

/// Connected holders of the epochs `device` lacks, who can still see the
/// channel; `except` is the device asking.
fn ask(
    tx: &Transaction<'_>,
    viewers: &mut Viewers,
    request: &Request,
    channel: &str,
    device: &str,
    lacking: &[u64],
    except: &str,
) -> Result<Option<Need>, Refused> {
    if lacking.is_empty() {
        return Ok(None);
    }
    let mut tells = Vec::new();
    for (holder, user) in &request.devices {
        if holder == except || !viewers.can(*user as i64, channel)? {
            continue;
        }
        let held: Vec<i64> = tx
            .prepare_cached(
                "SELECT epoch FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2 ORDER BY epoch",
            )
            .and_then(|mut s| {
                s.query_map([channel, holder.as_str()], |r| r.get(0))?
                    .collect()
            })
            .map_err(failed)?;
        let held: Vec<u64> = (held.into_iter())
            .map(|epoch| epoch as u64)
            .filter(|epoch| lacking.contains(epoch))
            .collect();
        if !held.is_empty() {
            tells.push((holder.clone(), held));
        }
    }
    Ok(Some(Need {
        channel: channel.to_owned(),
        device: device.to_owned(),
        tells,
        webhook: false,
    }))
}

/// Who can view each channel with text keys, to see whose readers change.
/// A webhook reads nothing; a bot reads as anyone does, until it is deleted.
pub(super) fn readers(tx: &Transaction<'_>) -> Result<HashMap<String, String>, Refused> {
    let channels = epoch_channels(tx)?;
    let mut found = HashMap::new();
    if channels.is_empty() {
        return Ok(found);
    }
    let members: Vec<i64> = tx
        .prepare(&format!("SELECT id FROM members m WHERE {READS} AND id NOT IN (SELECT member_id FROM bans) ORDER BY id"))
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(failed)?;
    let mut viewers = Viewers::load(tx)?;
    for channel in channels {
        let mut list = String::new();
        for member in &members {
            if viewers.can(*member, &channel)? {
                list.push_str(&format!("{member},"));
            }
        }
        found.insert(channel, list);
    }
    Ok(found)
}

fn epoch_channels(tx: &Transaction<'_>) -> Result<Vec<String>, Refused> {
    tx.prepare("SELECT DISTINCT channel_id FROM text_epochs")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(failed)
}

/// What the scheduler needs to ask a device for a channel's next epoch.
pub(super) struct Rekey {
    pub latest: u64,
    pub exists: bool,
    /// Devices the new epoch is for.
    pub devices: Vec<String>,
    /// Connected people who can see the channel.
    pub viewers: HashSet<u64>,
    /// Whether the webhook device is one of `devices`.
    pub webhook: bool,
}

pub(super) struct Rekeys {
    /// Channels newly owed an epoch.
    pub requested: Vec<String>,
    pub channels: HashMap<String, Rekey>,
}

/// Which channels are owed a new epoch and who may be asked for it.
/// `requested`: all channels with text keys (after a ban, kick or device
/// removal), or the named ones whose readers changed.
pub(super) fn rekeys(
    tx: &Transaction<'_>,
    requested: Option<Option<Vec<String>>>,
    pending: &[String],
    online: &[u64],
    kicked: &[u64],
) -> Result<Rekeys, Refused> {
    let owed = epoch_channels(tx)?;
    let requested: Vec<String> = match requested {
        None => Vec::new(),
        Some(None) => owed,
        Some(Some(named)) => named.into_iter().filter(|id| owed.contains(id)).collect(),
    };
    let mut viewers = Viewers::load(tx)?;
    let held = withheld(tx, kicked)?;
    let mut channels = HashMap::new();
    for channel in requested.iter().chain(pending) {
        if channels.contains_key(channel) {
            continue;
        }
        let exists = tx
            .prepare_cached("SELECT 1 FROM channels WHERE id=?1")
            .and_then(|mut s| s.exists([channel]))
            .map_err(failed)?;
        let mut devices: Vec<String> = (eligible(tx, &mut viewers, channel)?.into_iter())
            .filter(|device| !held.contains(device))
            .collect();
        devices.sort();
        let mut seeing = HashSet::new();
        for user in online {
            if viewers.can(*user as i64, channel)? {
                seeing.insert(*user);
            }
        }
        channels.insert(
            channel.clone(),
            Rekey {
                latest: latest(tx, channel)?,
                exists,
                devices,
                viewers: seeing,
                webhook: crate::webhook_device::posts_in(tx, channel)?,
            },
        );
    }
    Ok(Rekeys {
        requested,
        channels,
    })
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let record = &request.record;
    let user = i64::try_from(request.actor).map_err(failed)?;
    match record["op"].as_str().unwrap_or("") {
        // The text epochs of a channel this device holds. For the ones it
        // lacks, devices that hold them are asked to share.
        "e2ee.keys" => {
            let channel = visible(tx, user, &record["channelId"])?;
            let device = request.device.as_str();
            let mut viewers = Viewers::load(tx)?;
            let mut lacking = missing(tx, &channel, device)?;
            // The history device, when there is one, shares what it holds at once.
            let shared = share_from_history(tx, &channel, device, &lacking, out)?;
            lacking.retain(|epoch| !shared.contains(epoch));
            out.needs.extend(ask(
                tx,
                &mut viewers,
                request,
                &channel,
                device,
                &lacking,
                device,
            )?);
            // The history device needs every epoch too.
            if let Some((history, _)) = history(tx).map_err(failed)? {
                let lacking = missing(tx, &channel, &history)?;
                out.needs.extend(ask(
                    tx,
                    &mut viewers,
                    request,
                    &channel,
                    &history,
                    &lacking,
                    "",
                )?);
            }
            // So does the webhook device, where one posts, but only the latest.
            out.needs.extend(crate::webhook_device::need(
                tx,
                &mut viewers,
                request,
                &channel,
            )?);
            let rows = tx
                .prepare_cached("SELECT epoch,sender,created_at,pairs,sig,wrap FROM epoch_wraps WHERE channel_id=?1 AND device_id=?2 ORDER BY epoch")
                .and_then(|mut s| {
                    s.query_map([channel.as_str(), device], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                    })?
                    .collect::<rusqlite::Result<Vec<(i64, String, i64, String, String, String)>>>()
                })
                .map_err(failed)?;
            let mut epochs = Vec::new();
            for (epoch, sender, created_at, pairs, sig, wrap) in rows {
                let pairs: Value = serde_json::from_str(&pairs).map_err(failed)?;
                let wrap: Value = serde_json::from_str(&wrap).map_err(failed)?;
                epochs.push(
                    json!({"scope":"text","channelId":channel,"epoch":epoch,"sender":sender,
                    "createdAt":created_at,"pairs":pairs,"sig":sig,"wraps":[wrap]}),
                );
            }
            out.reply
                .insert("latest".into(), latest(tx, &channel)?.into());
            out.reply.insert("epochs".into(), epochs.into());
        }
        // A new epoch, or a share of an existing one.
        "e2ee.commit" => {
            let commit = Commit::parse(&record["commit"], &["text", "voice"], WRAPS_MAX)?;
            let channel = visible(tx, user, &json!(commit.channel))?;
            let sender: Option<(i64, String)> = tx
                .query_row(
                    "SELECT user_id,bundle FROM devices WHERE device_id=?1",
                    [&commit.sender],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(failed)?;
            let Some((_, bundle)) = sender.filter(|(owner, _)| *owner == user) else {
                return Err(invalid(
                    "The commit's sender is not one of your registered devices.".into(),
                ));
            };
            let bundle: Value = serde_json::from_str(&bundle).map_err(failed)?;
            commit.verify(bundle["ed25519"].as_str().unwrap_or(""))?;
            if commit.scope != "text" {
                return Err(invalid("Voice requires MLS.".into()));
            }
            let mut viewers = Viewers::load(tx)?;
            let allowed = eligible(tx, &mut viewers, &channel)?;
            if (commit.wraps.iter())
                .any(|wrap| !allowed.contains(wrap["device"].as_str().unwrap_or("")))
            {
                return Err(invalid(
                    "A key can only go to registered devices of people who can see this channel."
                        .into(),
                ));
            }
            let create = commit.epoch == latest(tx, &channel)? + 1;
            let known = tx
                .prepare_cached("SELECT 1 FROM text_epochs WHERE channel_id=?1 AND epoch=?2")
                .and_then(|mut s| s.exists(params![channel, commit.epoch as i64]))
                .map_err(failed)?;
            if !create && !known {
                return Err((
                    "stale",
                    "Someone else's key won. Fetch the channel's keys and try again.".into(),
                ));
            }
            let mut stored = Vec::new();
            if create || commit.share {
                let header = commit.header();
                if create {
                    tx.execute(
                        "INSERT INTO text_epochs (channel_id,epoch,sender,created_at,header) VALUES (?1,?2,?3,?4,?5)",
                        params![channel, commit.epoch as i64, commit.sender, crate::admin::now(), header.to_string()],
                    )
                    .map_err(failed)?;
                    crate::webhook_device::remade(tx, &channel)?;
                    out.created = Some((channel.clone(), commit.epoch));
                }
                // A commit may still be wrapped for someone kicked: their
                // wraps are left out until they reconnect.
                let held = withheld(tx, &request.kicked)?;
                let pairs = json!(commit.pairs).to_string();
                let webhook = own(tx, WEBHOOK).map_err(failed)?.map(|(id, _)| id);
                for wrap in &commit.wraps {
                    let device = wrap["device"].as_str().unwrap_or("");
                    if held.contains(device) {
                        continue;
                    }
                    let ours = webhook.as_deref() == Some(device);
                    if ours && !crate::webhook_device::takes(tx, request, &commit, wrap)? {
                        continue;
                    }
                    let added = tx
                        .execute(
                            "INSERT OR IGNORE INTO epoch_wraps (channel_id,epoch,device_id,wrap,sender,sig,created_at,pairs)
                            VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                            params![channel, commit.epoch as i64, device, wrap.to_string(), commit.sender,
                                commit.sig, commit.created_at as i64, pairs],
                        )
                        .map_err(failed)?;
                    if added > 0 {
                        stored.push(device.to_owned());
                    }
                    if added > 0 && !ours {
                        let mut delivered = header.clone();
                        delivered["wraps"] = json!([wrap]);
                        out.deliveries.push((
                            device.to_owned(),
                            json!({"event":"e2ee.commit","commit":delivered}),
                        ));
                    }
                }
                // Made by an app that left the webhook device out: ask for
                // what it lacks, or posts would stay on the older key.
                if create {
                    out.needs.extend(crate::webhook_device::need(
                        tx,
                        &mut viewers,
                        request,
                        &channel,
                    )?);
                }
            }
            out.reply.insert("created".into(), create.into());
            out.reply.insert("stored".into(), stored.into());
        }
        // A person removes one of their own devices (not the one in use),
        // or someone who may ban removes anyone's that is not connected.
        _ => {
            let id = record["deviceId"].as_str().unwrap_or("");
            let owner: Option<i64> = tx
                .query_row(
                    "SELECT user_id FROM devices WHERE device_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(failed)?;
            let Some(owner) = owner else {
                return Err((
                    "not_found",
                    "That device is not registered on this server.".into(),
                ));
            };
            // A bot that lost its keys twice has no room for another device, and
            // whoever manages bots may make some.
            let bots = crate::bot::is(owner as u64)
                && !crate::bot::is(request.actor)
                && actor.server.contains(Permission::ManageServer);
            if owner != user && !bots {
                actor.require(Permission::Ban)?;
            }
            if crate::bot::is(owner as u64) && owner != user {
                if let Some(name) = crate::bot::name(tx, owner).map_err(failed)? {
                    crate::bot::below(tx, actor, owner, &name)?;
                }
            } else if request.panel {
                return Err(invalid("Only a bot's device is removed here.".into()));
            }
            if id == request.device {
                return Err(invalid(
                    "This is the device you are using now. Remove it from another one.".into(),
                ));
            }
            if request.devices.iter().any(|(device, _)| device == id) {
                return Err(invalid(
                    "That device is connected right now. Disconnect it first.".into(),
                ));
            }
            if owner != user {
                let name: Option<String> = tx
                    .query_row("SELECT username FROM members WHERE id=?1", [owner], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(failed)?;
                let who = name.unwrap_or_else(|| owner.to_string());
                audit(tx, actor, "device.remove", &format!("{who}: {id}"))?;
            }
            tx.execute("DELETE FROM epoch_wraps WHERE device_id=?1", [id])
                .map_err(failed)?;
            tx.execute("DELETE FROM devices WHERE device_id=?1", [id])
                .map_err(failed)?;
            let devices = crate::device::bundles(tx).map_err(failed)?;
            out.everyone
                .push(json!({"event":"devices","devices":devices}));
            // Every channel with text keys gets an epoch it cannot read.
            out.rekey = Some(None);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(device: u8) -> Value {
        let part = |len: usize, byte: u8| B64.encode(vec![byte; len]);
        json!({"device":part(16, device),"eph":part(32, 2),"kem":part(1088, 3),"iv":part(12, 4),"ct":part(48, 5)})
    }

    fn commit(wraps: Vec<Value>) -> Value {
        let mut pairs: Vec<(String, String)> = (wraps.iter())
            .map(|wrap| {
                let mut all = Vec::new();
                for part in ["eph", "kem", "iv", "ct"] {
                    all.extend(B64.decode(wrap[part].as_str().unwrap()).unwrap());
                }
                (
                    wrap["device"].as_str().unwrap().to_owned(),
                    B64.encode(digest(&SHA256, &all)),
                )
            })
            .collect();
        pairs.sort();
        json!({"scope":"text","channelId":"ch_1","epoch":1,"sender":B64.encode([9u8; 16]),"createdAt":5,
            "pairs":pairs,"sig":B64.encode([0u8; 64]),"wraps":wraps})
    }

    #[test]
    fn a_commit_lists_a_matching_hash_for_every_wrap_in_order() {
        let good = commit(vec![wrap(2), wrap(1)]);
        let parse = |value: &Value| Commit::parse(value, &["text", "voice"], WRAPS_MAX);
        let parsed = parse(&good).unwrap();
        assert_eq!(parsed.pairs.len(), 2);
        assert!(parsed.pairs[0].0 < parsed.pairs[1].0 && !parsed.share);
        assert_eq!(
            String::from_utf8(parsed.signed()).unwrap(),
            format!(
                "invid-e2ee-commit-v1\n[\"text\",\"ch_1\",1,\"{}\",5,{}]",
                parsed.sender, good["pairs"]
            )
        );
        let refused = |change: &dyn Fn(&mut Value)| {
            let mut bad = good.clone();
            change(&mut bad);
            parse(&bad).err().map(|(code, _)| code)
        };
        assert_eq!(refused(&|c| c["scope"] = json!("video")), Some("invalid"));
        // A whisper's commit is no text commit, nor the other way round.
        assert_eq!(refused(&|c| c["scope"] = json!("whisper")), Some("invalid"));
        assert!(Commit::parse(&good, &["whisper"], WRAPS_MAX).is_err());
        assert!(Commit::parse(&good, &["text"], 1).is_err());
        assert_eq!(refused(&|c| c["wraps"] = json!([])), Some("invalid"));
        assert_eq!(
            refused(&|c| c["wraps"][1] = c["wraps"][0].clone()),
            Some("invalid")
        );
        assert_eq!(
            refused(&|c| c["pairs"].as_array_mut().unwrap().reverse()),
            Some("invalid")
        );
        assert_eq!(
            refused(&|c| c["wraps"][0]["ct"] = json!(B64.encode([6u8; 48]))),
            Some("invalid")
        );
        assert_eq!(
            refused(&|c| c["wraps"][0]["iv"] = json!(B64.encode([6u8; 11]))),
            Some("invalid")
        );
        assert_eq!(refused(&|c| c["epoch"] = json!(0)), Some("invalid"));
        assert_eq!(
            refused(&|c| c["sig"] = json!("not base64!")),
            Some("invalid")
        );
    }
}
