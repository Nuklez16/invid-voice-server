//! Whispers (feature `voice.whisper`): talking to chosen people in voice,
//! wherever they are on this server. The whisperer's app makes a key, wraps
//! it for each target's device and signs the commit (docs/e2ee.md,
//! "Whispers"). This decides who can be whispered to, checks and passes on
//! the commit, and says whom the relay may send to. Nothing here is stored.
use crate::keys::Commit;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, Instant},
};

/// What an app declares in `client.caps` when it can be whispered to.
pub(super) const CAPABILITY: &str = "whisper";
/// The most people one whisper reaches, and whispers one session has open.
const PEOPLE: usize = 32;
const OPEN: usize = 8;
/// Keys one session may make in a window.
const BURST: usize = 20;
const WINDOW: Duration = Duration::from_secs(60);

/// A person connected to this server.
pub(super) struct Person<'a> {
    pub user: u64,
    pub roles: &'a [String],
    /// Their device in a voice channel, if one is.
    pub voice: Option<Spot<'a>>,
}

pub(super) struct Spot<'a> {
    pub session: &'a str,
    pub device: &'a str,
    pub channel: &'a str,
    /// It is in the AFK channel.
    pub afk: bool,
    /// Declared `whisper`.
    pub capable: bool,
}

/// The session whispering.
pub(super) struct Caller<'a> {
    pub user: u64,
    pub device: &'a str,
    /// Its media sender number.
    pub sender: u64,
    /// The device's Ed25519 key.
    pub key: &'a str,
}

/// A device that can be whispered to. Ordered by user.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Target {
    user: u64,
    device: String,
    /// A device that reconnects is a new target: it has lost its keys.
    session: String,
}

/// Something to carry out, in order.
#[derive(Debug, PartialEq)]
pub(super) enum Act {
    Tell(String, Value),
    /// The sessions the relay may send this media epoch to; none closes it.
    Relay(u32, Vec<String>),
}

/// A refusal's code, sentence and, for `slow_down`, the wait in ms.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refusal(pub &'static str, pub String, pub Option<u64>);

impl Refusal {
    fn new(code: &'static str, message: &str) -> Self {
        Self(code, message.to_owned(), None)
    }

    pub fn reply(self, re: &Value) -> Value {
        let mut reply = json!({"re":re,"ok":false,"error":self.0,"message":self.1});
        if let Some(wait) = self.2 {
            reply["retryAfter"] = wait.into();
        }
        reply
    }
}

fn stale() -> Refusal {
    Refusal::new(
        "stale",
        "Who can be whispered to has changed. Ask for the targets again.",
    )
}

/// Whom a whisper is for: kept, so that someone who joins voice later is
/// noticed too.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Selection {
    Users(Vec<u64>),
    Role(String),
    Channel(String),
}

impl Selection {
    /// `known` says whether the caller can see a voice channel.
    fn read(record: &Value, known: impl Fn(&str) -> bool) -> Result<Self, Refusal> {
        let invalid = |message: &str| Refusal::new("invalid", message);
        match (&record["users"], &record["roleId"], &record["channelId"]) {
            (Value::Array(list), Value::Null, Value::Null) => {
                let users: Option<BTreeSet<u64>> = list.iter().map(Value::as_u64).collect();
                match users {
                    Some(users) if !users.is_empty() && list.len() <= PEOPLE => {
                        Ok(Self::Users(users.into_iter().collect()))
                    }
                    _ => Err(invalid("Name 1 to 32 people to whisper to.")),
                }
            }
            (Value::Null, Value::String(role), Value::Null) => Ok(Self::Role(role.clone())),
            (Value::Null, Value::Null, Value::String(channel)) if known(channel) => {
                Ok(Self::Channel(channel.clone()))
            }
            (Value::Null, Value::Null, Value::String(_)) => Err(Refusal::new(
                "not_found",
                "That voice channel no longer exists.",
            )),
            _ => Err(invalid("Whisper to people, a role or a channel.")),
        }
    }

    /// Who can be whispered to now, the first 32 by user id, and who can't
    /// and why. `people` is in order of user id.
    fn resolve(&self, people: &[Person], me: u64) -> (BTreeSet<Target>, Vec<(u64, &'static str)>) {
        let mut found = BTreeSet::new();
        let mut skipped = Vec::new();
        let mut weigh = |user: u64, voice: Option<&Spot>| match voice {
            _ if user == me => {}
            None => skipped.push((user, "offline")),
            Some(spot) if spot.afk => skipped.push((user, "afk")),
            Some(spot) if !spot.capable => skipped.push((user, "unsupported")),
            Some(spot) if found.len() < PEOPLE => {
                found.insert(Target {
                    user,
                    device: spot.device.to_owned(),
                    session: spot.session.to_owned(),
                });
            }
            Some(_) => {}
        };
        match self {
            Self::Users(users) => {
                for user in users {
                    let person = people.iter().find(|person| person.user == *user);
                    weigh(*user, person.and_then(|person| person.voice.as_ref()));
                }
            }
            Self::Role(role) => {
                for person in people {
                    if role == "everyone" || person.roles.contains(role) {
                        weigh(person.user, person.voice.as_ref());
                    }
                }
            }
            Self::Channel(channel) => {
                for person in people {
                    if let Some(spot) = person.voice.as_ref().filter(|s| s.channel == channel) {
                        weigh(person.user, Some(spot));
                    }
                }
            }
        }
        (found, skipped)
    }
}

/// An id given out by `whisper.targets`, for a whisper not yet opened.
struct Offer {
    id: u64,
    selection: Selection,
    /// Who it answered with, so a change before the whisper opens is noticed.
    seen: BTreeSet<Target>,
}

struct Whisper {
    selection: Selection,
    /// How many keys it has had.
    epoch: u64,
    media: u32,
    /// Who the whisperer last knew could be reached.
    seen: BTreeSet<Target>,
    /// Who holds its key and is sent its media. Only ever shrinks, until the
    /// next key.
    reached: BTreeSet<Target>,
}

/// One session's whispers.
pub(super) struct Whispers {
    offers: VecDeque<Offer>,
    open: BTreeMap<u64, Whisper>,
    /// The next key's media epoch; none is given out twice.
    next: Option<u32>,
    recent: Vec<Instant>,
}

impl Default for Whispers {
    fn default() -> Self {
        Self {
            offers: VecDeque::new(),
            open: BTreeMap::new(),
            next: Some(invid_relay::WHISPER_EPOCHS),
            recent: Vec::new(),
        }
    }
}

fn sessions(targets: &BTreeSet<Target>) -> Vec<String> {
    targets.iter().map(|t| t.session.clone()).collect()
}

fn closed(id: u64, from: u64, targets: &BTreeSet<Target>, out: &mut Vec<Act>) {
    for target in targets {
        out.push(Act::Tell(
            target.session.clone(),
            json!({"event":"whisper.closed","id":id,"from":from}),
        ));
    }
}

impl Whispers {
    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    /// `whisper.targets`: who can be whispered to now. `id` is for the
    /// whisper this may open: its commit names it, so it has to be known
    /// before `whisper.open`. The latest few offers are kept.
    pub fn targets(
        &mut self,
        id: u64,
        record: &Value,
        me: u64,
        people: &[Person],
        known: impl Fn(&str) -> bool,
    ) -> Result<Value, Refusal> {
        let selection = Selection::read(record, known)?;
        let (seen, skipped) = selection.resolve(people, me);
        let devices: Vec<Value> = (seen.iter())
            .map(|t| json!({"userId":t.user,"deviceId":t.device}))
            .collect();
        let skipped: Vec<Value> = (skipped.into_iter())
            .map(|(user, why)| json!({"userId":user,"why":why}))
            .collect();
        if self.offers.len() == OPEN {
            self.offers.pop_front();
        }
        self.offers.push_back(Offer {
            id,
            selection,
            seen,
        });
        Ok(json!({"re":record["id"],"ok":true,"id":id,"devices":devices,"skipped":skipped}))
    }

    /// `whisper.open`: the first key of a whisper offered by
    /// `whisper.targets`, or the next one of `whisperId`.
    pub fn open(
        &mut self,
        record: &Value,
        me: &Caller,
        people: &[Person],
        now: Instant,
        out: &mut Vec<Act>,
    ) -> Result<Value, Refusal> {
        let named = match &record["whisperId"] {
            Value::Null => None,
            id => Some(
                (id.as_u64().filter(|id| self.open.contains_key(id)))
                    .ok_or_else(|| Refusal::new("not_found", "That whisper is closed."))?,
            ),
        };
        if named.is_none() && self.open.len() >= OPEN {
            return Err(Refusal::new("limit", "You can have 8 whispers open."));
        }
        (self.recent).retain(|at| now.saturating_duration_since(*at) < WINDOW);
        if self.recent.len() >= BURST {
            let wait = (self.recent[0] + WINDOW).saturating_duration_since(now);
            return Err(Refusal(
                "slow_down",
                "You're changing whispers too quickly.".into(),
                Some(wait.as_millis() as u64),
            ));
        }
        self.recent.push(now);
        let refused = |(code, message)| Refusal(code, message, None);
        let commit = Commit::parse(&record["commit"], &["whisper"], PEOPLE).map_err(refused)?;
        if commit.sender != me.device {
            return Err(Refusal::new(
                "invalid",
                "The commit's sender is not this device.",
            ));
        }
        commit.verify(me.key).map_err(refused)?;
        // The commit names its whisper: one just offered, or the one asked for.
        let is = |id: u64| commit.channel == format!("whisper:{id}");
        let offer = self.offers.iter().position(|offer| is(offer.id));
        let (id, selection, seen, epoch) = match named {
            Some(id) => {
                let old = &self.open[&id];
                if !is(id) {
                    return Err(Refusal::new(
                        "invalid",
                        "The commit is for another whisper.",
                    ));
                }
                (id, &old.selection, &old.seen, old.epoch + 1)
            }
            None => {
                let offer = &self.offers[offer.ok_or_else(stale)?];
                (offer.id, &offer.selection, &offer.seen, 1)
            }
        };
        if commit.epoch != epoch {
            return Err(stale());
        }
        let (mut reached, _) = selection.resolve(people, me.user);
        reached.retain(|target| commit.wraps_for(&target.device));
        if reached.len() != commit.count() {
            return Err(stale());
        }
        let media = self
            .next
            .ok_or_else(|| Refusal::new("limit", "Reconnect to whisper again."))?;
        let whisper = Whisper {
            selection: selection.clone(),
            epoch,
            media,
            seen: seen.clone(),
            reached,
        };
        self.next = media.checked_add(1);
        if named.is_none() {
            self.offers.retain(|offer| offer.id != id);
        }
        for target in &whisper.reached {
            out.push(Act::Tell(
                target.session.clone(),
                json!({"event":"whisper.key","id":id,"from":me.user,"sender":me.sender,
                    "mediaEpoch":media,"commit":commit.trimmed(&target.device)}),
            ));
        }
        out.push(Act::Relay(media, sessions(&whisper.reached)));
        let to: Vec<u64> = whisper.reached.iter().map(|t| t.user).collect();
        if let Some(old) = self.open.insert(id, whisper) {
            out.push(Act::Relay(old.media, Vec::new()));
            let dropped = &old.reached - &self.open[&id].reached;
            closed(id, me.user, &dropped, out);
        }
        Ok(json!({"re":record["id"],"ok":true,"id":id,"mediaEpoch":media,"to":to}))
    }

    /// `whisper.close`.
    pub fn close(&mut self, record: &Value, me: u64, out: &mut Vec<Act>) -> Result<Value, Refusal> {
        let gone = || Refusal::new("not_found", "That whisper is closed.");
        let id = record["whisperId"].as_u64().ok_or_else(gone)?;
        let whisper = self.open.remove(&id).ok_or_else(gone)?;
        out.push(Act::Relay(whisper.media, Vec::new()));
        closed(id, me, &whisper.reached, out);
        Ok(json!({"re":record["id"],"ok":true}))
    }

    /// Closes them all: the whisperer may not whisper any more, or is gone.
    pub fn clear(&mut self, me: u64, out: &mut Vec<Act>) {
        self.offers.clear();
        for (id, whisper) in std::mem::take(&mut self.open) {
            out.push(Act::Relay(whisper.media, Vec::new()));
            closed(id, me, &whisper.reached, out);
        }
    }

    /// Narrows each whisper to those of its targets still there, and tells
    /// the whisperer when who can be reached has changed.
    pub fn settle(&mut self, me: u64, session: &str, people: &[Person], out: &mut Vec<Act>) {
        for (id, whisper) in &mut self.open {
            let (now, _) = whisper.selection.resolve(people, me);
            let dropped = &whisper.reached - &now;
            if !dropped.is_empty() {
                whisper.reached = &whisper.reached & &now;
                out.push(Act::Relay(whisper.media, sessions(&whisper.reached)));
                closed(*id, me, &dropped, out);
            }
            if whisper.seen != now {
                whisper.seen = now;
                out.push(Act::Tell(
                    session.to_owned(),
                    json!({"event":"whisper.changed","id":id}),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        digest::{SHA256, digest},
        signature::{Ed25519KeyPair, KeyPair},
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};

    const ME: u64 = 1;
    const FIRST: u32 = invid_relay::WHISPER_EPOCHS;

    fn device(user: u64) -> String {
        B64.encode([user as u8; 16])
    }

    /// Someone in voice, connected as `s{user}`, for the tests to change.
    struct Fake {
        user: u64,
        roles: Vec<String>,
        session: String,
        device: String,
        channel: Option<&'static str>,
        afk: bool,
        capable: bool,
    }

    fn fake(user: u64, channel: &'static str) -> Fake {
        Fake {
            user,
            roles: Vec::new(),
            session: format!("s{user}"),
            device: device(user),
            channel: Some(channel),
            afk: false,
            capable: true,
        }
    }

    fn people(fakes: &[Fake]) -> Vec<Person<'_>> {
        (fakes.iter())
            .map(|f| Person {
                user: f.user,
                roles: &f.roles,
                voice: f.channel.map(|channel| Spot {
                    session: &f.session,
                    device: &f.device,
                    channel,
                    afk: f.afk,
                    capable: f.capable,
                }),
            })
            .collect()
    }

    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
    }

    /// A commit signed by the whisperer's device, or by `key` for `sender`.
    fn sign(id: u64, epoch: u64, to: &[u64], sender: &str, key: &Ed25519KeyPair) -> Value {
        let mut wraps = Vec::new();
        let mut pairs = Vec::new();
        for user in to {
            let parts = [vec![1; 32], vec![2; 1088], vec![3; 12], vec![4; 48]];
            pairs.push((device(*user), B64.encode(digest(&SHA256, &parts.concat()))));
            let [eph, kem, iv, ct] = parts.map(|part| B64.encode(part));
            wraps.push(json!({"device":device(*user),"eph":eph,"kem":kem,"iv":iv,"ct":ct}));
        }
        pairs.sort();
        let channel = format!("whisper:{id}");
        let mut signed = b"invid-e2ee-commit-v1\n".to_vec();
        signed
            .extend(serde_json::to_vec(&("whisper", &channel, epoch, sender, 5, &pairs)).unwrap());
        json!({"scope":"whisper","channelId":channel,"epoch":epoch,"sender":sender,"createdAt":5,
            "pairs":pairs,"wraps":wraps,"sig":B64.encode(key.sign(&signed))})
    }

    fn commit(id: u64, epoch: u64, to: &[u64]) -> Value {
        sign(id, epoch, to, &device(ME), &pair())
    }

    /// The whispers of session s1, with a clock.
    struct Bench {
        whispers: Whispers,
        now: Instant,
        out: Vec<Act>,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                whispers: Whispers::default(),
                now: Instant::now(),
                out: Vec::new(),
            }
        }

        fn targets(&mut self, id: u64, ask: Value, fakes: &[Fake]) -> Result<Value, Refusal> {
            let known = |channel: &str| channel != "hidden";
            (self.whispers).targets(id, &ask, ME, &people(fakes), known)
        }

        fn open(
            &mut self,
            id: Option<u64>,
            commit: Value,
            fakes: &[Fake],
        ) -> Result<Value, Refusal> {
            let mut record = json!({"id":9,"commit":commit});
            if let Some(id) = id {
                record["whisperId"] = id.into();
            }
            let key = B64.encode(pair().public_key().as_ref());
            let me = Caller {
                user: ME,
                device: &device(ME),
                sender: 77,
                key: &key,
            };
            self.out.clear();
            (self.whispers).open(&record, &me, &people(fakes), self.now, &mut self.out)
        }

        fn settle(&mut self, fakes: &[Fake]) -> Vec<Act> {
            let mut out = Vec::new();
            (self.whispers).settle(ME, "s1", &people(fakes), &mut out);
            out
        }
    }

    fn code<T: std::fmt::Debug>(result: Result<T, Refusal>) -> &'static str {
        result.unwrap_err().0
    }
    fn gone(user: u64, id: u64) -> Act {
        Act::Tell(
            format!("s{user}"),
            json!({"event":"whisper.closed","id":id,"from":ME}),
        )
    }
    fn changed(id: u64) -> Act {
        Act::Tell("s1".into(), json!({"event":"whisper.changed","id":id}))
    }
    fn relay(media: u32, to: &[&str]) -> Act {
        Act::Relay(media, to.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn targets_are_people_in_voice_whose_app_takes_whispers() {
        let mut fakes = vec![
            fake(1, "a"),
            fake(2, "a"),
            fake(3, "b"),
            fake(4, "a"),
            fake(5, "a"),
        ];
        fakes[2].roles = vec!["mods".into()];
        fakes[3].afk = true;
        fakes[4].capable = false;
        fakes[4].roles = vec!["mods".into()];
        let mut resting = fake(6, "a");
        resting.channel = None;
        resting.roles = vec!["mods".into()];
        fakes.push(resting);
        let mut bench = Bench::new();
        // Oneself is left out; someone unknown reads as offline.
        let ask = json!({"id":1,"users":[9,5,4,3,2,1,6]});
        let reply = bench.targets(40, ask, &fakes).unwrap();
        assert_eq!(reply["id"], 40);
        assert_eq!(
            reply["devices"],
            json!([{"userId":2,"deviceId":device(2)},{"userId":3,"deviceId":device(3)}])
        );
        assert_eq!(
            reply["skipped"],
            json!([{"userId":4,"why":"afk"},{"userId":5,"why":"unsupported"},
                {"userId":6,"why":"offline"},{"userId":9,"why":"offline"}])
        );
        let users = |reply: Value, list: &str| -> Vec<u64> {
            (reply[list].as_array().unwrap().iter())
                .map(|each| each["userId"].as_u64().unwrap())
                .collect()
        };
        let role = bench.targets(41, json!({"roleId":"mods"}), &fakes).unwrap();
        assert_eq!(users(role.clone(), "devices"), [3]);
        assert_eq!(users(role, "skipped"), [5, 6]);
        let room = bench.targets(42, json!({"channelId":"a"}), &fakes).unwrap();
        assert_eq!(users(room.clone(), "devices"), [2]);
        assert_eq!(users(room, "skipped"), [4, 5]);
        for bad in [
            json!({}),
            json!({"users":[]}),
            json!({"users":[2],"roleId":"mods"}),
            json!({"users":["2"]}),
            json!({"users":2}),
            json!({"roleId":5}),
            json!({"users":(1..=33).collect::<Vec<u64>>()}),
        ] {
            assert_eq!(
                code(bench.targets(43, bad.clone(), &fakes)),
                "invalid",
                "{bad}"
            );
        }
        let hidden = bench.targets(43, json!({"channelId":"hidden"}), &fakes);
        assert_eq!(code(hidden), "not_found");
    }

    #[test]
    fn a_whisper_reaches_the_first_32_people() {
        let fakes: Vec<Fake> = (1..=40).map(|user| fake(user, "a")).collect();
        let mut bench = Bench::new();
        let reply = bench.targets(1, json!({"channelId":"a"}), &fakes).unwrap();
        let devices = reply["devices"].as_array().unwrap();
        assert_eq!((devices.len(), &devices[31]["userId"]), (32, &json!(33)));
        let most: Vec<u64> = (2..=33).collect();
        let more: Vec<u64> = (2..=34).collect();
        assert_eq!(
            code(bench.open(None, commit(1, 1, &more), &fakes)),
            "invalid"
        );
        let opened = bench.open(None, commit(1, 1, &most), &fakes).unwrap();
        assert_eq!(opened["to"].as_array().unwrap().len(), 32);
    }

    #[test]
    fn opening_tells_each_target_its_own_wrap_and_then_the_relay() {
        let fakes = [fake(1, "a"), fake(2, "a"), fake(3, "b")];
        let mut bench = Bench::new();
        bench.targets(40, json!({"users":[2,3]}), &fakes).unwrap();
        let sent = commit(40, 1, &[2, 3]);
        let reply = bench.open(None, sent.clone(), &fakes).unwrap();
        assert_eq!(
            reply,
            json!({"re":9,"ok":true,"id":40,"mediaEpoch":FIRST,"to":[2,3]})
        );
        assert_eq!(bench.out.len(), 3);
        for (n, user) in [2u64, 3].into_iter().enumerate() {
            let Act::Tell(to, record) = &bench.out[n] else {
                panic!("a record first");
            };
            let mut own = sent.clone();
            own["wraps"] = json!([sent["wraps"][n]]);
            assert_eq!(to, &format!("s{user}"));
            assert_eq!(
                record,
                &json!({"event":"whisper.key","id":40,"from":1,"sender":77,"mediaEpoch":FIRST,"commit":own})
            );
        }
        assert_eq!(bench.out[2], relay(FIRST, &["s2", "s3"]));
        // An offer opens one whisper.
        assert_eq!(code(bench.open(None, commit(40, 1, &[2]), &fakes)), "stale");
    }

    #[test]
    fn a_commit_must_be_this_devices_for_this_whisper_and_todays_targets() {
        let fakes = [fake(1, "a"), fake(2, "a"), fake(3, "b"), fake(4, "a")];
        let mut bench = Bench::new();
        bench.targets(40, json!({"users":[2,3]}), &fakes).unwrap();
        let stranger = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let mut text = commit(40, 1, &[2]);
        text["scope"] = json!("text");
        let mut altered = commit(40, 1, &[2]);
        altered["createdAt"] = json!(6);
        for (bad, why) in [
            (Value::Null, "invalid"),
            (text, "invalid"),
            (altered, "invalid"),
            (sign(40, 1, &[2], &device(ME), &stranger), "invalid"),
            (sign(40, 1, &[2], &device(2), &pair()), "invalid"),
            // Never offered; not the first key; not one of those asked for.
            (commit(41, 1, &[2]), "stale"),
            (commit(40, 2, &[2]), "stale"),
            (commit(40, 1, &[2, 4]), "stale"),
        ] {
            assert_eq!(code(bench.open(None, bad.clone(), &fakes)), why, "{bad}");
            assert!(bench.out.is_empty() && bench.whispers.is_empty());
        }
        // Gone since the targets were asked for.
        let without = [fake(1, "a"), fake(3, "b")];
        assert_eq!(
            code(bench.open(None, commit(40, 1, &[2, 3]), &without)),
            "stale"
        );
        // None of that used the offer up, and fewer than all may be reached.
        let reply = bench.open(None, commit(40, 1, &[3]), &fakes).unwrap();
        assert_eq!(reply["to"], json!([3]));
    }

    #[test]
    fn the_next_key_has_a_new_media_epoch_and_drops_who_it_leaves_out() {
        let fakes = [fake(1, "a"), fake(2, "a"), fake(3, "b")];
        let mut bench = Bench::new();
        bench.targets(40, json!({"users":[2,3]}), &fakes).unwrap();
        bench.open(None, commit(40, 1, &[2, 3]), &fakes).unwrap();
        for bad in [1, 3] {
            assert_eq!(
                code(bench.open(Some(40), commit(40, bad, &[2]), &fakes)),
                "stale"
            );
        }
        assert_eq!(
            code(bench.open(Some(40), commit(41, 2, &[2]), &fakes)),
            "invalid"
        );
        assert_eq!(
            code(bench.open(Some(41), commit(41, 2, &[2]), &fakes)),
            "not_found"
        );
        let reply = bench.open(Some(40), commit(40, 2, &[2]), &fakes).unwrap();
        assert_eq!(
            (&reply["id"], &reply["mediaEpoch"]),
            (&json!(40), &json!(FIRST + 1))
        );
        assert_eq!(
            bench.out[1..],
            [relay(FIRST + 1, &["s2"]), relay(FIRST, &[]), gone(3, 40)]
        );
        // Not even a closed whisper's epoch comes round again.
        let mut out = Vec::new();
        bench
            .whispers
            .close(&json!({"whisperId":40}), ME, &mut out)
            .unwrap();
        assert_eq!(out, [relay(FIRST + 1, &[]), gone(2, 40)]);
        assert_eq!(
            code(bench.whispers.close(&json!({"whisperId":40}), ME, &mut out)),
            "not_found"
        );
        bench.targets(50, json!({"users":[2]}), &fakes).unwrap();
        let reply = bench.open(None, commit(50, 1, &[2]), &fakes).unwrap();
        assert_eq!(reply["mediaEpoch"], json!(FIRST + 2));
        // At the very end it stops rather than start again.
        bench.whispers.next = Some(u32::MAX);
        let last = bench.open(Some(50), commit(50, 2, &[2]), &fakes).unwrap();
        assert_eq!(last["mediaEpoch"], json!(u32::MAX));
        assert_eq!(
            code(bench.open(Some(50), commit(50, 3, &[2]), &fakes)),
            "limit"
        );
    }

    #[test]
    fn a_target_that_goes_is_cut_off_before_any_new_key() {
        let mut fakes = [fake(1, "a"), fake(2, "a"), fake(3, "b"), fake(4, "b")];
        fakes[3].channel = None;
        let mut bench = Bench::new();
        bench.targets(40, json!({"users":[2,3,4]}), &fakes).unwrap();
        bench.open(None, commit(40, 1, &[2, 3]), &fakes).unwrap();
        assert!(bench.settle(&fakes).is_empty());
        // Another channel is no change; the AFK channel is.
        fakes[1].channel = Some("b");
        assert!(bench.settle(&fakes).is_empty());
        fakes[1].afk = true;
        assert_eq!(
            bench.settle(&fakes),
            [relay(FIRST, &["s3"]), gone(2, 40), changed(40)]
        );
        assert!(bench.settle(&fakes).is_empty(), "told once");
        // Back again, it is a change, but needs the next key to hear more.
        fakes[1].afk = false;
        assert_eq!(bench.settle(&fakes), [changed(40)]);
        // Someone asked for who joins voice only now is noticed too.
        fakes[3].channel = Some("a");
        assert_eq!(bench.settle(&fakes), [changed(40)]);
        // A device that reconnected lost its keys: a new target.
        fakes[2].session = "s3b".into();
        assert_eq!(
            bench.settle(&fakes),
            [relay(FIRST, &[]), gone(3, 40), changed(40)]
        );
        let reply = bench
            .open(Some(40), commit(40, 2, &[2, 3, 4]), &fakes)
            .unwrap();
        assert_eq!(reply["to"], json!([2, 3, 4]));
        assert!(bench.settle(&fakes).is_empty());
        // An app that takes the capability back.
        fakes[3].capable = false;
        assert_eq!(
            bench.settle(&fakes),
            [relay(FIRST + 1, &["s2", "s3b"]), gone(4, 40), changed(40)]
        );
        // The whisperer goes, or may not any more: everything closes.
        let mut out = Vec::new();
        bench.whispers.clear(ME, &mut out);
        assert_eq!(out[0], relay(FIRST + 1, &[]));
        assert_eq!(out.len(), 3);
        assert!(bench.whispers.is_empty());
    }

    #[test]
    fn someone_who_came_between_the_targets_and_the_key_is_told_of() {
        let mut fakes = [fake(1, "a"), fake(2, "a"), fake(3, "b")];
        fakes[2].channel = None;
        let mut bench = Bench::new();
        bench.targets(40, json!({"users":[2,3]}), &fakes).unwrap();
        fakes[2].channel = Some("b");
        bench.open(None, commit(40, 1, &[2]), &fakes).unwrap();
        assert_eq!(bench.settle(&fakes), [changed(40)]);
        // Leaving someone out on purpose is not a change, over and over.
        bench.open(Some(40), commit(40, 2, &[2]), &fakes).unwrap();
        assert!(bench.settle(&fakes).is_empty());
    }

    #[test]
    fn eight_whispers_and_twenty_keys_a_minute() {
        let fakes = [fake(1, "a"), fake(2, "a")];
        let mut bench = Bench::new();
        for id in 1..=9 {
            bench.targets(id, json!({"users":[2]}), &fakes).unwrap();
            let opened = bench.open(None, commit(id, 1, &[2]), &fakes);
            match id {
                9 => assert_eq!(code(opened), "limit"),
                _ => assert!(opened.is_ok()),
            }
        }
        for epoch in 2..=13 {
            assert!(bench.open(Some(1), commit(1, epoch, &[2]), &fakes).is_ok());
        }
        bench.now += Duration::from_secs(20);
        let slow = bench
            .open(Some(1), commit(1, 14, &[2]), &fakes)
            .unwrap_err();
        assert_eq!((slow.0, slow.2), ("slow_down", Some(40_000)));
        assert_eq!(slow.reply(&json!(3))["retryAfter"], 40_000);
        bench.now += Duration::from_secs(40);
        assert!(bench.open(Some(1), commit(1, 14, &[2]), &fakes).is_ok());
    }
}
