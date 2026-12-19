//! Voice rooms. Online membership is ephemeral: a changed roster creates a
//! fresh MLS group, and the relay stays closed to it until every device has
//! confirmed the same exporter. The server only orders and relays opaque MLS
//! bytes. Behaviour is fixed by src/nativeRooms.ts.
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

/// How long people who stay in a channel keep the previous generation's
/// media while the next one is negotiated: two stages and slack.
pub(super) const HOLD: Duration = Duration::from_secs(20);
const STAGE: Duration = Duration::from_secs(8);
const ROTATE: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Participant {
    pub session: String,
    pub device: String,
    pub sender: u64,
    pub user: u64,
    pub channel: String,
    pub microphone: bool,
    pub screenshare: bool,
    pub bitrate: u32,
    pub frame_ms: u32,
    pub audio_mode: String,
    pub signing_key: String,
}

impl Participant {
    fn same(&self, other: &Self) -> bool {
        self.session == other.session
            && self.signing_key == other.signing_key
            && self.user == other.user
            && self.sender == other.sender
            && self.device == other.device
    }
}

/// What the relay is told to forward for one session. An empty room is closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Media {
    pub session: String,
    pub device: String,
    pub user: u64,
    pub sender: u64,
    pub room: String,
    pub microphone: bool,
    pub screenshare: bool,
    pub bitrate: u32,
    pub frame_ms: u32,
    pub audio_mode: String,
}

impl Media {
    fn event(&self, expired: Option<&str>) -> Value {
        let open = !self.room.is_empty();
        let mut event = json!({"event":"voice.grant","device":self.device,"user":self.user,
            "sender":self.sender,"room":self.room,"epoch":u8::from(open),
            "microphone":self.microphone,"screenshare":self.screenshare,
            "bitrate":self.bitrate,"frameMs":self.frame_ms,"audioMode":self.audio_mode});
        if let Some(expired) = expired {
            event["expired"] = expired.into();
        }
        event
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Out {
    /// Update the relay first: a client must never hear of a grant the relay lacks.
    Publish(Media),
    Tell(String, Value),
    /// The leader named a member whose key package failed validation.
    Reject {
        offender: String,
        leader: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refusal(pub &'static str, pub &'static str);

struct Room {
    generation: String,
    members: Vec<Participant>,
    packages: HashMap<String, String>,
    welcome: bool,
    confirmed: HashSet<String>,
    confirmation: Option<String>,
    deadline: Instant,
    retry: bool,
    failed: bool,
}

impl Room {
    fn ready(&self) -> bool {
        self.confirmed.len() == self.members.len()
    }
}

struct Held {
    deadline: Instant,
    generation: String,
}

#[derive(Default)]
pub(super) struct Rooms {
    /// A text group agrees keys for one channel's messages and forwards no
    /// media: its members are told when it is ready instead of being granted.
    text: bool,
    /// The generation each text reader was last told is ready.
    ready: HashMap<String, String>,
    rooms: HashMap<String, Room>,
    grants: HashMap<String, Media>,
    /// Grants of the previous generation kept for people who stayed.
    held: HashMap<String, Held>,
}

/// Base64url without padding of `range` decoded bytes, as the apps send it.
fn b64(value: &Value, range: std::ops::RangeInclusive<usize>) -> Result<String, Refusal> {
    let invalid = Refusal("invalid", "Invalid group data.");
    let text = value
        .as_str()
        .ok_or(Refusal("invalid", "Invalid group data."))?;
    if text.len() > range.end().div_ceil(3) * 4 {
        return Err(invalid);
    }
    let bytes = B64
        .decode(text)
        .map_err(|_| Refusal("invalid", "Invalid group data."))?;
    if !range.contains(&bytes.len()) {
        return Err(invalid);
    }
    Ok(text.to_owned())
}

impl Rooms {
    /// The group of one channel's text readers.
    pub fn text() -> Self {
        Self {
            text: true,
            ..Self::default()
        }
    }

    fn name(&self, step: &str) -> String {
        format!("{}.{step}", if self.text { "text" } else { "voice" })
    }

    /// The generation of a channel's group and whether it is confirmed, for
    /// one of its members.
    pub fn current(&self, channel: &str, session: &str) -> Option<(String, bool)> {
        let room = self.rooms.get(channel)?;
        (room.members.iter().any(|m| m.session == session))
            .then(|| (room.generation.clone(), room.ready()))
    }

    /// A failed text negotiation retires the group. The next prepare must
    /// include every authorised reader again, even those who timed out.
    pub fn fail_text(&mut self, now: Instant, out: &mut Vec<Out>) {
        for (channel, room) in &self.rooms {
            for member in &room.members {
                out.push(Out::Tell(
                    member.session.clone(),
                    json!({"event":"text.failed","channelId":channel,"generation":room.generation}),
                ));
            }
        }
        self.sync(Vec::new(), now, out);
    }

    fn closed(member: &Participant) -> Media {
        Media {
            session: member.session.clone(),
            device: member.device.clone(),
            user: member.user,
            sender: member.sender,
            room: String::new(),
            microphone: false,
            screenshare: false,
            bitrate: member.bitrate,
            frame_ms: member.frame_ms,
            audio_mode: member.audio_mode.clone(),
        }
    }

    /// Tickets start closed. A permission refresh during negotiation must
    /// not reset a client that is already preparing the new generation.
    fn grant(
        &mut self,
        member: &Participant,
        room: Option<&str>,
        expired: Option<&str>,
        out: &mut Vec<Out>,
    ) {
        if self.text {
            if let Some(room) = room {
                if self.ready.get(&member.session).map(String::as_str) != Some(room) {
                    self.ready.insert(member.session.clone(), room.to_owned());
                    out.push(Out::Tell(
                        member.session.clone(),
                        json!({"event":"text.ready","channelId":member.channel,"generation":room}),
                    ));
                }
            } else if let Some(expired) = expired {
                self.ready.remove(&member.session);
                out.push(Out::Tell(
                    member.session.clone(),
                    json!({"event":"text.expired","generation":expired,"channelId":member.channel}),
                ));
            }
            return;
        }
        if room.is_none() && expired.is_none() {
            return;
        }
        let mut media = Self::closed(member);
        if let Some(room) = room {
            media.room = room.to_owned();
            media.microphone = member.microphone;
            media.screenshare = member.screenshare;
            self.held.remove(&member.session);
        }
        if self.grants.get(&member.session) == Some(&media) {
            return;
        }
        self.grants.insert(member.session.clone(), media.clone());
        let told = media.event(expired);
        out.push(Out::Publish(media));
        out.push(Out::Tell(member.session.clone(), told));
    }

    /// Deadlines apply to the whole stage. Returns the sessions that stalled
    /// a retried negotiation, and of those the ones that cannot be blamed: a
    /// confirmation mismatch does not say who was at fault.
    pub fn maintain(&mut self, now: Instant, out: &mut Vec<Out>) -> (Vec<String>, HashSet<String>) {
        let due: Vec<String> = self
            .held
            .iter()
            .filter(|(_, held)| held.deadline <= now)
            .map(|(session, _)| session.clone())
            .collect();
        for session in due {
            self.release(&session, None, out);
        }
        let mut stalled = Vec::new();
        let mut unattributed = HashSet::new();
        let mut renew = HashMap::new();
        for (id, room) in &self.rooms {
            if room.deadline > now {
                continue;
            }
            if room.ready() {
                renew.insert(id.clone(), false);
            } else if !room.retry {
                renew.insert(id.clone(), true);
            } else {
                let missing: Vec<&Participant> = if room.failed {
                    room.members.iter().collect()
                } else if room.packages.len() != room.members.len() {
                    room.members
                        .iter()
                        .filter(|m| !room.packages.contains_key(&m.session))
                        .collect()
                } else if !room.welcome {
                    room.members.iter().take(1).collect()
                } else {
                    room.members
                        .iter()
                        .filter(|m| !room.confirmed.contains(&m.session))
                        .collect()
                };
                for member in missing {
                    if !stalled.contains(&member.session) {
                        stalled.push(member.session.clone());
                    }
                    if room.failed {
                        unattributed.insert(member.session.clone());
                    }
                }
            }
        }
        if !renew.is_empty() {
            let mut members: Vec<Participant> = self
                .rooms
                .values()
                .flat_map(|room| room.members.clone())
                .collect();
            members.sort_by(|a, b| a.channel.cmp(&b.channel));
            self.sync_renewing(members, &renew, now, out);
        }
        (stalled, unattributed)
    }

    /// Brings the rooms in line with who is in each channel, in the order
    /// given: the first member of a channel leads its group.
    pub fn sync(&mut self, members: Vec<Participant>, now: Instant, out: &mut Vec<Out>) {
        self.sync_renewing(members, &HashMap::new(), now, out);
    }

    fn sync_renewing(
        &mut self,
        members: Vec<Participant>,
        renew: &HashMap<String, bool>,
        now: Instant,
        out: &mut Vec<Out>,
    ) {
        let mut order = Vec::new();
        let mut channels: HashMap<String, Vec<Participant>> = HashMap::new();
        for member in &members {
            if !channels.contains_key(&member.channel) {
                order.push(member.channel.clone());
            }
            channels
                .entry(member.channel.clone())
                .or_default()
                .push(member.clone());
        }
        // Revoke the old roster in full before assigning any new room.
        let ids: Vec<String> = self.rooms.keys().cloned().collect();
        for id in ids {
            let next = channels.get(&id);
            let room = &self.rooms[&id];
            if !renew.contains_key(&id)
                && next.is_some_and(|next| {
                    next.len() == room.members.len()
                        && next.iter().zip(&room.members).all(|(a, b)| a.same(b))
                })
            {
                let next = channels.remove(&id).expect("checked");
                let (generation, ready) = (room.generation.clone(), room.ready());
                self.rooms.get_mut(&id).expect("current").members = next.clone();
                for member in &next {
                    // A held grant takes permission changes during negotiation too.
                    if self.held.contains_key(&member.session) {
                        self.hold(member, now, out);
                    }
                    self.grant(member, ready.then_some(generation.as_str()), None, out);
                }
                continue;
            }
            let room = self.rooms.remove(&id).expect("current");
            for member in &room.members {
                let stays = next.and_then(|next| next.iter().find(|m| m.same(member)));
                if let Some(stays) = stays
                    && !self.text
                    && self.hold(stays, now, out)
                {
                    continue;
                }
                // Leaving with a held grant: name the generation whose media
                // stops, then the one being negotiated.
                if self.held.contains_key(&member.session) {
                    self.release(&member.session, Some(&room.generation), out);
                }
                self.grant(member, None, Some(&room.generation), out);
                self.grants.remove(&member.session);
            }
        }
        // Anyone held who is no longer in that channel loses the old media now.
        let gone: Vec<String> = self
            .held
            .keys()
            .filter(|session| !members.iter().any(|m| m.session == **session))
            .cloned()
            .collect();
        for session in gone {
            self.release(&session, None, out);
        }
        for channel in order {
            let Some(list) = channels.remove(&channel) else {
                continue;
            };
            let mut random = [0u8; 32];
            if SystemRandom::new().fill(&mut random).is_err() {
                // Without a generation nobody is told anything: the next sync tries again.
                continue;
            }
            let generation = B64.encode(random);
            let roster: Vec<Value> = list
                .iter()
                .map(|m| json!({"device":m.device,"user":m.user,"signingKey":m.signing_key,"sender":m.sender}))
                .collect();
            let event = self.name("roster");
            for member in &list {
                out.push(Out::Tell(
                    member.session.clone(),
                    json!({"event":event,"channelId":channel,"generation":generation,"roster":roster}),
                ));
            }
            self.rooms.insert(
                channel.clone(),
                Room {
                    generation,
                    members: list,
                    retry: renew.get(&channel).copied().unwrap_or(false),
                    deadline: now + STAGE,
                    packages: HashMap::new(),
                    confirmed: HashSet::new(),
                    confirmation: None,
                    welcome: false,
                    failed: false,
                },
            );
        }
    }

    /// Make-before-break: someone staying in a channel keeps forwarding the
    /// previous generation with the others who stayed until the next one is
    /// confirmed or the hold ends. Anyone who left is revoked at once, and
    /// joiners get nothing before confirmation. Permissions apply now.
    /// Returns false when there is no current grant to keep.
    fn hold(&mut self, member: &Participant, now: Instant, out: &mut Vec<Out>) -> bool {
        let Some(current) = self.grants.get(&member.session).cloned() else {
            return false;
        };
        if current.room.is_empty() {
            return false;
        }
        self.held.entry(member.session.clone()).or_insert(Held {
            deadline: now + HOLD,
            generation: current.room.clone(),
        });
        let next = Media {
            microphone: member.microphone,
            screenshare: member.screenshare,
            bitrate: member.bitrate,
            frame_ms: member.frame_ms,
            audio_mode: member.audio_mode.clone(),
            ..current.clone()
        };
        if next != current {
            self.grants.insert(member.session.clone(), next.clone());
            out.push(Out::Publish(next));
        }
        true
    }

    /// Ends a held grant of the previous generation; `also` names a newer one to expire too.
    fn release(&mut self, session: &str, also: Option<&str>, out: &mut Vec<Out>) {
        let Some(held) = self.held.remove(session) else {
            return;
        };
        let Some(current) = self.grants.get(session).cloned() else {
            return;
        };
        if current.room != held.generation {
            return;
        }
        let closed = Media {
            room: String::new(),
            microphone: false,
            screenshare: false,
            ..current
        };
        self.grants.insert(session.to_owned(), closed.clone());
        out.push(Out::Publish(closed.clone()));
        out.push(Out::Tell(
            session.to_owned(),
            closed.event(Some(&held.generation)),
        ));
        if let Some(also) = also.filter(|also| *also != held.generation) {
            out.push(Out::Tell(session.to_owned(), closed.event(Some(also))));
        }
    }

    /// One step of a group's negotiation from one of its members.
    pub fn handle(
        &mut self,
        session: &str,
        request: &Value,
        now: Instant,
        out: &mut Vec<Out>,
    ) -> Result<(), Refusal> {
        let stale = Refusal("stale", "Group membership has changed.");
        let (text, packages, told) = (self.text, self.name("packages"), self.name("welcome"));
        let scope = if text { "text." } else { "voice." };
        let step = request["op"].as_str().and_then(|op| op.strip_prefix(scope));
        let Some(channel) = request["channelId"].as_str() else {
            return Err(stale);
        };
        let Some(room) = self.rooms.get_mut(channel) else {
            return Err(stale);
        };
        if request["generation"].as_str() != Some(room.generation.as_str())
            || !room.members.iter().any(|m| m.session == session)
        {
            return Err(stale);
        }
        if room.failed {
            return Err(Refusal("stale", "The group is being replaced."));
        }
        let leader = room.members[0].session.clone();
        let generation = room.generation.clone();
        let full = room.packages.len() == room.members.len();
        match step {
            Some("package") if !room.welcome && !room.packages.contains_key(session) => {
                let package = if session == leader {
                    String::new()
                } else {
                    b64(&request["package"], 1..=8192)?
                };
                room.packages.insert(session.to_owned(), package);
                if room.members.len() == 1 {
                    room.welcome = true;
                } else if room.packages.len() == room.members.len() {
                    room.deadline = now + STAGE;
                    let list: Vec<&String> = room.members[1..]
                        .iter()
                        .map(|m| &room.packages[&m.session])
                        .collect();
                    out.push(Out::Tell(
                        leader,
                        json!({"event":packages,"channelId":channel,"generation":generation,"packages":list}),
                    ));
                }
                Ok(())
            }
            Some("welcome") if session == leader && !room.welcome && full => {
                let welcome = b64(&request["welcome"], 1..=700_000)?;
                room.welcome = true;
                room.deadline = now + STAGE;
                for member in &room.members[1..] {
                    out.push(Out::Tell(
                        member.session.clone(),
                        json!({"event":told,"channelId":channel,"generation":generation,"welcome":welcome}),
                    ));
                }
                Ok(())
            }
            Some("confirm") if room.welcome && !room.confirmed.contains(session) => {
                let confirmation = b64(&request["confirmation"], 32..=32)?;
                if room
                    .confirmation
                    .as_ref()
                    .is_some_and(|c| *c != confirmation)
                {
                    // A mismatch cannot identify the dishonest party. Never use
                    // first arrival as authority to expel the other participants.
                    room.deadline = now;
                    room.failed = true;
                    return Err(Refusal("stale", "Group encryption could not be confirmed."));
                }
                room.confirmation = Some(confirmation);
                room.confirmed.insert(session.to_owned());
                if room.ready() {
                    room.deadline = now + if text { 2 * ROTATE } else { ROTATE };
                    room.packages.clear();
                    room.confirmation = None;
                    let members = room.members.clone();
                    for member in &members {
                        self.grant(member, Some(&generation), None, out);
                    }
                }
                Ok(())
            }
            // Only the leader validates key packages. It names the device whose
            // package failed, so that member is released rather than the leader.
            Some("reject") if session == leader && !room.welcome && full => {
                let offender = room.members[1..]
                    .iter()
                    .find(|m| request["device"].as_str() == Some(m.device.as_str()))
                    .ok_or(Refusal("invalid", "That device isn't in this group."))?
                    .session
                    .clone();
                room.failed = true;
                out.push(Out::Reject { offender, leader });
                Ok(())
            }
            _ => Err(Refusal("invalid", "Unexpected group request.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(n: u64, channel: &str) -> Participant {
        Participant {
            session: format!("s{n}"),
            device: format!("d{n}"),
            sender: n,
            user: n,
            channel: channel.into(),
            microphone: true,
            screenshare: false,
            bitrate: 64000,
            frame_ms: 10,
            audio_mode: "voice".into(),
            signing_key: format!("k{n}"),
        }
    }
    fn generation(out: &[Out], session: &str) -> String {
        out.iter()
            .rev()
            .find_map(|o| match o {
                Out::Tell(to, record) if to == session && record["event"] == "voice.roster" => {
                    record["generation"].as_str().map(str::to_owned)
                }
                _ => None,
            })
            .expect("roster")
    }
    fn ask(
        rooms: &mut Rooms,
        session: &str,
        op: &str,
        generation: &str,
        extra: Value,
        now: Instant,
    ) -> (Result<(), Refusal>, Vec<Out>) {
        let mut request = json!({"op":op,"channelId":"c","generation":generation});
        for (key, value) in extra.as_object().expect("object") {
            request[key] = value.clone();
        }
        let mut out = Vec::new();
        let result = rooms.handle(session, &request, now, &mut out);
        (result, out)
    }
    const CONFIRM: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    fn grants(out: &[Out]) -> Vec<(&str, &str, bool)> {
        out.iter()
            .filter_map(|o| match o {
                Out::Publish(m) => Some((m.session.as_str(), m.room.as_str(), m.microphone)),
                _ => None,
            })
            .collect()
    }
    /// Takes a two-person room in channel "c" to its confirmed generation.
    fn confirmed(rooms: &mut Rooms, now: Instant) -> String {
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), member(2, "c")], now, &mut out);
        let g = generation(&out, "s1");
        assert!(grants(&out).is_empty());
        assert!(
            ask(
                rooms,
                "s1",
                "voice.package",
                &g,
                json!({"package":null}),
                now
            )
            .0
            .is_ok()
        );
        let (_, out) = ask(
            rooms,
            "s2",
            "voice.package",
            &g,
            json!({"package":"YQ"}),
            now,
        );
        assert!(
            matches!(&out[0], Out::Tell(to, r) if to == "s1" && r["packages"] == json!(["YQ"]))
        );
        let (_, out) = ask(
            rooms,
            "s1",
            "voice.welcome",
            &g,
            json!({"welcome":"Yg"}),
            now,
        );
        assert!(matches!(&out[0], Out::Tell(to, r) if to == "s2" && r["welcome"] == "Yg"));
        let (_, out) = ask(
            rooms,
            "s1",
            "voice.confirm",
            &g,
            json!({"confirmation":CONFIRM}),
            now,
        );
        assert!(out.is_empty(), "no grant for a partial group");
        let (_, out) = ask(
            rooms,
            "s2",
            "voice.confirm",
            &g,
            json!({"confirmation":CONFIRM}),
            now,
        );
        assert_eq!(
            grants(&out),
            [("s1", g.as_str(), true), ("s2", g.as_str(), true)]
        );
        // The relay learns of each grant before its client does.
        assert!(
            matches!((&out[0], &out[1]), (Out::Publish(_), Out::Tell(to, r)) if to == "s1" && r["epoch"] == 1)
        );
        g
    }

    #[test]
    fn a_solo_member_confirms_alone() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c")], now, &mut out);
        let g = generation(&out, "s1");
        assert!(
            ask(
                &mut rooms,
                "s1",
                "voice.package",
                &g,
                json!({"package":null}),
                now
            )
            .0
            .is_ok()
        );
        let (result, out) = ask(
            &mut rooms,
            "s1",
            "voice.confirm",
            &g,
            json!({"confirmation":CONFIRM}),
            now,
        );
        assert!(result.is_ok());
        assert_eq!(grants(&out), [("s1", g.as_str(), true)]);
    }

    #[test]
    fn the_order_of_the_steps_and_who_may_take_them_is_fixed() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), member(2, "c")], now, &mut out);
        let g = generation(&out, "s1");
        let invalid = |r: Result<(), Refusal>| r.unwrap_err().0;
        // Not a member, an old generation, a step out of turn.
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s9",
                    "voice.package",
                    &g,
                    json!({"package":"YQ"}),
                    now
                )
                .0
            ),
            "stale"
        );
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s2",
                    "voice.package",
                    "old",
                    json!({"package":"YQ"}),
                    now
                )
                .0
            ),
            "stale"
        );
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s1",
                    "voice.welcome",
                    &g,
                    json!({"welcome":"Yg"}),
                    now
                )
                .0
            ),
            "invalid"
        );
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s2",
                    "voice.confirm",
                    &g,
                    json!({"confirmation":CONFIRM}),
                    now
                )
                .0
            ),
            "invalid"
        );
        // A key package has bounds and is sent once.
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s2",
                    "voice.package",
                    &g,
                    json!({"package":""}),
                    now
                )
                .0
            ),
            "invalid"
        );
        assert!(
            ask(
                &mut rooms,
                "s2",
                "voice.package",
                &g,
                json!({"package":"YQ"}),
                now
            )
            .0
            .is_ok()
        );
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s2",
                    "voice.package",
                    &g,
                    json!({"package":"YQ"}),
                    now
                )
                .0
            ),
            "invalid"
        );
        assert!(
            ask(&mut rooms, "s1", "voice.package", &g, json!({}), now)
                .0
                .is_ok()
        );
        // Only the leader welcomes.
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s2",
                    "voice.welcome",
                    &g,
                    json!({"welcome":"Yg"}),
                    now
                )
                .0
            ),
            "invalid"
        );
        assert!(
            ask(
                &mut rooms,
                "s1",
                "voice.welcome",
                &g,
                json!({"welcome":"Yg"}),
                now
            )
            .0
            .is_ok()
        );
        assert_eq!(
            invalid(
                ask(
                    &mut rooms,
                    "s1",
                    "voice.confirm",
                    &g,
                    json!({"confirmation":"AA"}),
                    now
                )
                .0
            ),
            "invalid"
        );
    }

    #[test]
    fn a_confirmation_mismatch_grants_nobody_and_blames_nobody() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), member(2, "c")], now, &mut out);
        let g = generation(&out, "s1");
        for (s, p) in [("s1", Value::Null), ("s2", json!("YQ"))] {
            assert!(
                ask(
                    &mut rooms,
                    s,
                    "voice.package",
                    &g,
                    json!({"package":p}),
                    now
                )
                .0
                .is_ok()
            );
        }
        assert!(
            ask(
                &mut rooms,
                "s1",
                "voice.welcome",
                &g,
                json!({"welcome":"Yg"}),
                now
            )
            .0
            .is_ok()
        );
        assert!(
            ask(
                &mut rooms,
                "s1",
                "voice.confirm",
                &g,
                json!({"confirmation":CONFIRM}),
                now
            )
            .0
            .is_ok()
        );
        let other = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let (result, out) = ask(
            &mut rooms,
            "s2",
            "voice.confirm",
            &g,
            json!({"confirmation":other}),
            now,
        );
        assert_eq!(result.unwrap_err().0, "stale");
        assert!(grants(&out).is_empty());
        // The first deadline renews once with a new generation and still no grant.
        let mut out = Vec::new();
        let (stalled, _) = rooms.maintain(now, &mut out);
        assert!(stalled.is_empty());
        let retry = generation(&out, "s1");
        assert_ne!(retry, g);
        // Everyone is told the failed generation is over; nobody's relay opens.
        assert!(grants(&out).iter().all(|grant| grant.1.is_empty()));
        // A second failure releases everyone without a strike.
        let mut out = Vec::new();
        let (stalled, unattributed) = rooms.maintain(now + STAGE, &mut out);
        assert_eq!(stalled, ["s1", "s2"]);
        assert!(unattributed.is_empty(), "a plain timeout is attributable");
    }

    #[test]
    fn stalls_are_attributed_to_the_stage_that_is_missing() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), member(2, "c")], now, &mut out);
        let mut out = Vec::new();
        assert!(rooms.maintain(now + STAGE, &mut out).0.is_empty());
        let g = generation(&out, "s1");
        assert!(
            ask(
                &mut rooms,
                "s1",
                "voice.package",
                &g,
                json!({}),
                now + STAGE
            )
            .0
            .is_ok()
        );
        let mut out = Vec::new();
        assert_eq!(rooms.maintain(now + STAGE * 2, &mut out).0, ["s2"]);
    }

    #[test]
    fn stayers_keep_media_while_a_joiner_is_added_and_leavers_lose_it_at_once() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let first = confirmed(&mut rooms, now);
        // A third person joins: the two who stay keep the old generation.
        let mut out = Vec::new();
        rooms.sync(
            vec![member(1, "c"), member(2, "c"), member(3, "c")],
            now,
            &mut out,
        );
        assert!(
            grants(&out).is_empty(),
            "nothing is revoked and the joiner gets nothing"
        );
        let second = generation(&out, "s3");
        // The second person leaves mid-negotiation: revoked now, told both generations.
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), member(3, "c")], now, &mut out);
        // The joiner had nothing to lose; the person who stayed is not touched.
        assert_eq!(grants(&out), [("s2", "", false), ("s3", "", false)]);
        let expired: Vec<_> = out
            .iter()
            .filter_map(|o| match o {
                Out::Tell(to, r) if to == "s2" && r["event"] == "voice.grant" => {
                    r["expired"].as_str()
                }
                _ => None,
            })
            .collect();
        assert_eq!(expired, [first.as_str(), second.as_str()]);
        // The hold ends on its own if the new group never confirms.
        let mut out = Vec::new();
        rooms.maintain(now + HOLD, &mut out);
        assert!(grants(&out).contains(&("s1", "", false)));
    }

    #[test]
    fn permissions_apply_without_a_new_group_and_an_empty_channel_closes() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let g = confirmed(&mut rooms, now);
        let mut muted = member(2, "c");
        muted.microphone = false;
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), muted], now, &mut out);
        assert_eq!(grants(&out), [("s2", g.as_str(), false)]);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Out::Tell(_, r) if r["event"] == "voice.roster"))
        );
        let mut out = Vec::new();
        rooms.sync(vec![], now, &mut out);
        assert_eq!(grants(&out), [("s1", "", false), ("s2", "", false)]);
        // Confirmed groups rotate after half an hour.
        let g = confirmed(&mut rooms, now);
        let mut out = Vec::new();
        rooms.maintain(now + ROTATE, &mut out);
        assert_ne!(generation(&out, "s1"), g);
        assert!(
            grants(&out).is_empty(),
            "the old generation is held through rotation"
        );
    }

    #[test]
    fn only_the_leader_rejects_and_names_a_member() {
        let mut rooms = Rooms::default();
        let now = Instant::now();
        let mut out = Vec::new();
        rooms.sync(vec![member(1, "c"), member(2, "c")], now, &mut out);
        let g = generation(&out, "s1");
        for (s, p) in [("s1", Value::Null), ("s2", json!("YQ"))] {
            assert!(
                ask(
                    &mut rooms,
                    s,
                    "voice.package",
                    &g,
                    json!({"package":p}),
                    now
                )
                .0
                .is_ok()
            );
        }
        assert_eq!(
            ask(
                &mut rooms,
                "s2",
                "voice.reject",
                &g,
                json!({"device":"d1"}),
                now
            )
            .0
            .unwrap_err()
            .0,
            "invalid"
        );
        assert_eq!(
            ask(
                &mut rooms,
                "s1",
                "voice.reject",
                &g,
                json!({"device":"d9"}),
                now
            )
            .0
            .unwrap_err()
            .0,
            "invalid"
        );
        let (result, out) = ask(
            &mut rooms,
            "s1",
            "voice.reject",
            &g,
            json!({"device":"d2"}),
            now,
        );
        assert!(result.is_ok());
        assert_eq!(
            out,
            [Out::Reject {
                offender: "s2".into(),
                leader: "s1".into()
            }]
        );
        assert_eq!(
            ask(
                &mut rooms,
                "s1",
                "voice.welcome",
                &g,
                json!({"welcome":"Yg"}),
                now
            )
            .0
            .unwrap_err()
            .0,
            "stale"
        );
    }
}
