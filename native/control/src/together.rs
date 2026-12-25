//! Watch together: the people in a voice channel play a YouTube, SoundCloud
//! or Twitch link in step, each in the provider's own player. The server
//! holds only the shared state of each channel's session (the queue, who
//! controls it and where playback is) in memory, and relays it. Nothing here
//! is stored; a restart forgets every session.
//!
//! This module is the state alone, free of connections, so it can be
//! checked on its own. sessions.rs routes requests here, says who is still
//! in each channel, and tells the channel what changed.
use serde_json::{Value, json};
use std::collections::HashMap;

/// Items waiting after the current one, at most.
pub const QUEUE_MAX: usize = 50;
/// The longest `positionMs` taken: 24 hours.
pub const POSITION_MAX: u64 = 24 * 60 * 60 * 1000;
/// Characters of a title kept.
pub const TITLE_MAX: usize = 200;
/// Links one person may add in `ADD_WINDOW` ms, as many as the default
/// message window lets them post (8 every 10 seconds; see messages.rs `pace`).
pub const ADD_BURST: usize = 8;
pub const ADD_WINDOW: u64 = 10_000;
/// Longer links than this are refused without being read.
const URL_MAX: usize = 2048;

/// A link the server accepts, in its canonical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub provider: &'static str,
    pub media_id: String,
    pub url: String,
}

impl Link {
    /// A live stream: it has no position, only playing or paused.
    pub fn is_live(&self) -> bool {
        self.provider == "twitch" && self.media_id.starts_with("channel/")
    }
}

/// The `client.caps` capability an app needs before it is given items from
/// `provider`. The first providers need none, as every app with watch
/// together plays them; an older app sends anything else to the wrong player.
fn needed_cap(provider: &str) -> Option<&'static str> {
    match provider {
        "twitch" => Some("watch.twitch"),
        _ => None,
    }
}

/// First path segments on twitch.tv that are pages of the site and could
/// otherwise pass for a channel's name.
const TWITCH_PAGES: &[&str] = &[
    "about",
    "activate",
    "bits",
    "broadcast",
    "checkout",
    "clips",
    "collections",
    "communities",
    "dashboard",
    "directory",
    "downloads",
    "drops",
    "embed",
    "event",
    "events",
    "following",
    "friends",
    "inventory",
    "jobs",
    "login",
    "logout",
    "messages",
    "moderator",
    "payments",
    "popout",
    "prime",
    "products",
    "redeem",
    "search",
    "settings",
    "signup",
    "store",
    "subs",
    "subscriptions",
    "team",
    "turbo",
    "user",
    "videos",
    "wallet",
];

/// A Twitch channel's name in lower case, if `segment` is one. New names
/// have at least 4 characters, but older ones have 3.
fn twitch_channel(segment: &str) -> Option<String> {
    let name = segment.to_ascii_lowercase();
    ((3..=25).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !TWITCH_PAGES.contains(&name.as_str()))
    .then_some(name)
}

fn twitch_video(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

fn youtube_id(id: &str) -> bool {
    id.len() == 11
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn soundcloud_segment(segment: &str) -> bool {
    (1..=100).contains(&segment.len())
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A YouTube, SoundCloud or Twitch link, checked without fetching anything.
/// Anything else is `None`.
pub fn parse_link(input: &str) -> Option<Link> {
    let input = input.trim();
    if input.len() > URL_MAX {
        return None;
    }
    // Only https and http; the scheme's case does not matter.
    let rest = [("https://", 8), ("http://", 7)]
        .into_iter()
        .find(|(scheme, n)| {
            input
                .get(..*n)
                .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        })
        .map(|(_, n)| &input[n..])?;
    // Fragments are ignored.
    let rest = rest.split('#').next().unwrap_or("");
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    // A bare host: no user name, password or port.
    if authority.is_empty() || authority.contains(['@', ':', '\\']) {
        return None;
    }
    let host = authority.to_ascii_lowercase();
    let (path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, query),
        None => (rest, ""),
    };
    // One trailing slash is allowed, as browsers and share menus add it.
    let path = path.strip_suffix('/').unwrap_or(path);
    let segments: Vec<&str> = match path.strip_prefix('/') {
        Some(path) => path.split('/').collect(),
        None if path.is_empty() => Vec::new(),
        None => return None,
    };
    let youtube = |id: &str| {
        youtube_id(id).then(|| Link {
            provider: "youtube",
            media_id: id.to_owned(),
            url: format!("https://www.youtube.com/watch?v={id}"),
        })
    };
    match host.as_str() {
        "youtube.com" | "www.youtube.com" | "m.youtube.com" | "music.youtube.com" => {
            match segments.as_slice() {
                ["watch"] => {
                    // The first `v`; other parameters are ignored.
                    let id = query.split('&').find_map(|pair| pair.strip_prefix("v="))?;
                    youtube(id)
                }
                ["shorts" | "live" | "embed", id] => youtube(id),
                _ => None,
            }
        }
        "youtu.be" => match segments.as_slice() {
            [id] => youtube(id),
            _ => None,
        },
        "soundcloud.com" | "www.soundcloud.com" | "m.soundcloud.com" => {
            let valid = match segments.as_slice() {
                [user, track] => soundcloud_segment(user) && soundcloud_segment(track),
                [user, "sets", set] => soundcloud_segment(user) && soundcloud_segment(set),
                _ => false,
            };
            valid.then(|| {
                let media_id = segments.join("/");
                Link {
                    provider: "soundcloud",
                    url: format!("https://soundcloud.com/{media_id}"),
                    media_id,
                }
            })
        }
        "twitch.tv" | "www.twitch.tv" | "m.twitch.tv" => match segments.as_slice() {
            ["videos", id] => twitch_video(id).then(|| Link {
                provider: "twitch",
                media_id: format!("video/{id}"),
                url: format!("https://www.twitch.tv/videos/{id}"),
            }),
            [channel] => twitch_channel(channel).map(|name| Link {
                provider: "twitch",
                media_id: format!("channel/{name}"),
                url: format!("https://www.twitch.tv/{name}"),
            }),
            _ => None,
        },
        _ => None,
    }
}

/// The title an app gave, made safe to show: trimmed, without control
/// characters, at most 200 characters; the link when nothing is left.
pub fn clean_title(title: Option<&str>, url: &str) -> String {
    let text: String = (title.unwrap_or(""))
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let text: String = text.trim().chars().take(TITLE_MAX).collect();
    let text = text.trim_end();
    if text.is_empty() {
        url.to_owned()
    } else {
        text.to_owned()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub link: Link,
    pub title: String,
    pub added_by: u64,
}

impl Item {
    pub fn to_json(&self) -> Value {
        json!({"id":self.id,"provider":self.link.provider,"mediaId":self.link.media_id,
            "url":self.link.url,"title":self.title,"addedBy":self.added_by})
    }
}

/// One voice channel's session.
#[derive(Clone, Debug)]
pub struct Session {
    pub controller: u64,
    /// In the order they joined: the hand-over order.
    pub viewers: Vec<u64>,
    pub current: Option<Item>,
    pub playing: bool,
    pub position_ms: u64,
    /// The server clock when `position_ms` was true.
    pub at_ms: u64,
    pub queue: Vec<Item>,
}

impl Session {
    pub fn to_json(&self) -> Value {
        json!({"controllerId":self.controller,"viewers":self.viewers,
            "current":self.current.as_ref().map(Item::to_json),"playing":self.playing,
            "positionMs":self.position_ms,"atMs":self.at_ms,
            "queue":self.queue.iter().map(Item::to_json).collect::<Vec<_>>()})
    }

    /// The capabilities an app needs to play the current item and the queue,
    /// each once.
    fn needed_caps(&self) -> Vec<&'static str> {
        let mut caps = Vec::new();
        for item in self.current.iter().chain(&self.queue) {
            if let Some(cap) = needed_cap(item.link.provider)
                && !caps.contains(&cap)
            {
                caps.push(cap);
            }
        }
        caps
    }

    /// The next queued item plays from the start, or nothing does.
    fn advance(&mut self, now_ms: u64) {
        self.current = (!self.queue.is_empty()).then(|| self.queue.remove(0));
        self.playing = self.current.is_some();
        self.position_ms = 0;
        self.at_ms = now_ms;
    }
}

/// Who is asking, and what they may do in their voice channel.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub user: u64,
    /// Holds `watch.start` there.
    pub watch: bool,
    /// Holds the moderator permission needed to take control (`member.mute`).
    pub moderate: bool,
    /// Whether every device a person (the caller or a viewer) has in that
    /// channel declared a `client.caps` capability.
    pub able: &'a dyn Fn(u64, &str) -> bool,
}

impl Caller<'_> {
    /// Refused unless the caller's app plays everything in `session`.
    fn plays(&self, session: &Session) -> Result<(), Refusal> {
        if (session.needed_caps().iter()).all(|cap| (self.able)(self.user, cap)) {
            return Ok(());
        }
        Err(unsupported(OLD_APP, vec![self.user]))
    }
}

/// A request refused: the error code, a message for people, and any
/// fields that go with it (`controllerId`, `retryAfter`, `userIds`).
#[derive(Debug, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: &'static str,
    pub extra: Value,
}

impl Refusal {
    fn new(code: &'static str, message: &'static str) -> Self {
        Self {
            code,
            message,
            extra: json!({}),
        }
    }
    /// The reply to request `re`.
    pub fn reply(&self, re: &Value) -> Value {
        let mut reply = json!({"re":re,"ok":false,"error":self.code,"message":self.message});
        if let (Some(reply), Some(extra)) = (reply.as_object_mut(), self.extra.as_object()) {
            reply.extend(extra.clone());
        }
        reply
    }
}

/// What a request did.
#[derive(Debug, Default, PartialEq)]
pub struct Done {
    /// The channel's state changed, and everyone in it is to be told.
    pub changed: bool,
    /// A `watch.notice` for everyone who can view the channel.
    pub notice: Option<Value>,
}

const NO_SESSION: &str = "Nothing is being watched together in this channel.";
const NOT_CONTROLLER: &str = "Someone else is in control of watch together.";
const NO_PERMISSION: &str = "You don't have permission to watch together here.";
const OLD_APP: &str =
    "Your version of Invid can't play everything in this session. Update Invid to watch.";
const OLD_APP_ADDING: &str = "Your version of Invid can't play that link. Update Invid to add it.";
const OLD_VIEWER: &str =
    "Someone watching has a version of Invid that can't play that link. They need to update Invid.";

/// Every voice channel's session, by channel id.
#[derive(Default)]
pub struct Together {
    sessions: HashMap<String, Session>,
    /// Item ids are unique for the server's lifetime.
    issued: u64,
    /// When each person added links lately, in ms.
    adds: HashMap<u64, Vec<u64>>,
}

impl Together {
    pub fn session(&self, channel: &str) -> Option<&Session> {
        self.sessions.get(channel)
    }

    /// The `watch.sync` events owed now: one for each channel where
    /// something is playing, by channel. Paused sessions and sessions
    /// with nothing current have none.
    pub fn syncs(&self, now_ms: u64) -> Vec<(String, Value)> {
        let mut out: Vec<(String, Value)> = (self.sessions.iter())
            .filter(|(_, s)| s.playing)
            .filter_map(|(channel, s)| {
                let item = s.current.as_ref()?;
                Some((
                    channel.clone(),
                    json!({"event":"watch.sync","channelId":channel,
                    "itemId":item.id,"playing":true,"positionMs":s.position_ms,
                    "atMs":s.at_ms,"nowMs":now_ms}),
                ))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The `watch.state` event for a channel.
    pub fn state(&self, channel: &str, now_ms: u64) -> Value {
        json!({"event":"watch.state","channelId":channel,
            "session":self.sessions.get(channel).map(Session::to_json),"nowMs":now_ms})
    }

    /// A `watch.*` request from `caller`, who is in voice channel `channel`.
    pub fn request(
        &mut self,
        channel: &str,
        caller: Caller,
        record: &Value,
        now_ms: u64,
    ) -> Result<Done, Refusal> {
        let op = record["op"].as_str().unwrap_or("");
        let changed = Ok(Done {
            changed: true,
            notice: None,
        });
        let same = Ok(Done::default());
        match op {
            "watch.add" => self.add(channel, caller, record, now_ms),
            "watch.join" => {
                let session = self.sessions.get_mut(channel).ok_or(no_session())?;
                if session.viewers.contains(&caller.user) {
                    return same;
                }
                caller.plays(session)?;
                session.viewers.push(caller.user);
                changed
            }
            "watch.leave" => {
                // Leaving what one is not watching changes nothing.
                let Some(session) = self.sessions.get_mut(channel) else {
                    return same;
                };
                if !session.viewers.contains(&caller.user) {
                    return same;
                }
                session.viewers.retain(|user| *user != caller.user);
                self.settle(channel);
                changed
            }
            "watch.ended" => {
                let session = self.sessions.get_mut(channel).ok_or(no_session())?;
                if !session.viewers.contains(&caller.user) {
                    return Err(Refusal::new(
                        "forbidden",
                        "Only viewers can say what they finished.",
                    ));
                }
                let item = record["itemId"]
                    .as_str()
                    .ok_or(Refusal::new("invalid", "Say which item ended."))?;
                if session.current.as_ref().is_some_and(|c| c.id == item) {
                    session.advance(now_ms);
                    return changed;
                }
                same
            }
            "watch.take" => {
                let session = self.sessions.get_mut(channel).ok_or(no_session())?;
                if !(caller.watch && caller.moderate) {
                    return Err(Refusal::new(
                        "forbidden",
                        "You don't have permission to take control of watch together here.",
                    ));
                }
                if session.controller == caller.user {
                    return same;
                }
                if !session.viewers.contains(&caller.user) {
                    caller.plays(session)?;
                    session.viewers.push(caller.user);
                }
                session.controller = caller.user;
                changed
            }
            // The controller may always end it, or pass it on, so a
            // controller who lost watch.start doesn't leave it stuck.
            "watch.stop" => {
                let session = self.sessions.get(channel).ok_or(no_session())?;
                controller(session, caller)?;
                self.sessions.remove(channel);
                changed
            }
            "watch.handover" => {
                let session = self.sessions.get_mut(channel).ok_or(no_session())?;
                controller(session, caller)?;
                Self::command(session, op, record, now_ms)
            }
            "watch.play" | "watch.pause" | "watch.seek" | "watch.skip" | "watch.remove"
            | "watch.move" => {
                let session = self.sessions.get_mut(channel).ok_or(no_session())?;
                control(session, caller)?;
                Self::command(session, op, record, now_ms)
            }
            _ => Err(Refusal::new("invalid", "Unknown watch together request.")),
        }
    }

    /// What only the controller may do, once they are known to be it.
    fn command(
        session: &mut Session,
        op: &str,
        record: &Value,
        now_ms: u64,
    ) -> Result<Done, Refusal> {
        let changed = Ok(Done {
            changed: true,
            notice: None,
        });
        let position = || {
            record["positionMs"]
                .as_u64()
                .filter(|ms| *ms <= POSITION_MAX)
                .ok_or(Refusal::new(
                    "invalid",
                    "positionMs must be a whole number of milliseconds from 0 to 24 hours.",
                ))
        };
        let item = || {
            record["itemId"]
                .as_str()
                .ok_or(Refusal::new("invalid", "Say which item."))
        };
        match op {
            "watch.play" | "watch.pause" | "watch.seek" => {
                let at = position()?;
                let Some(current) = &session.current else {
                    return Err(Refusal::new("invalid", "Nothing is playing."));
                };
                // A live stream only plays or pauses: its position stays 0.
                let live = current.link.is_live();
                if live && op == "watch.seek" {
                    return Ok(Done::default());
                }
                if op != "watch.seek" {
                    session.playing = op == "watch.play";
                }
                session.position_ms = if live { 0 } else { at };
                session.at_ms = now_ms;
                changed
            }
            "watch.skip" => {
                session.advance(now_ms);
                changed
            }
            "watch.remove" => {
                let item = item()?;
                if session.current.as_ref().is_some_and(|c| c.id == item) {
                    session.advance(now_ms);
                    return changed;
                }
                let at = (session.queue.iter())
                    .position(|queued| queued.id == item)
                    .ok_or(Refusal::new("not_found", "That item isn't in the queue."))?;
                session.queue.remove(at);
                changed
            }
            "watch.move" => {
                let item = item()?;
                let index = record["index"]
                    .as_i64()
                    .or_else(|| record["index"].as_u64().map(|_| i64::MAX))
                    .ok_or(Refusal::new("invalid", "index must be a whole number."))?;
                let from = (session.queue.iter())
                    .position(|queued| queued.id == item)
                    .ok_or(Refusal::new("not_found", "That item isn't in the queue."))?;
                let moved = session.queue.remove(from);
                let to = usize::try_from(index.max(0))
                    .unwrap_or(usize::MAX)
                    .min(session.queue.len());
                session.queue.insert(to, moved);
                Ok(Done {
                    changed: to != from,
                    notice: None,
                })
            }
            "watch.handover" => {
                let user = record["userId"]
                    .as_u64()
                    .ok_or(Refusal::new("invalid", "Say who to hand control to."))?;
                if !session.viewers.contains(&user) {
                    return Err(Refusal::new(
                        "invalid",
                        "Control can only be handed to someone watching.",
                    ));
                }
                if user == session.controller {
                    return Ok(Done::default());
                }
                session.controller = user;
                changed
            }
            _ => unreachable!("routed by request"),
        }
    }

    fn add(
        &mut self,
        channel: &str,
        caller: Caller,
        record: &Value,
        now_ms: u64,
    ) -> Result<Done, Refusal> {
        if !caller.watch {
            return Err(Refusal::new("forbidden", NO_PERMISSION));
        }
        let session = self.sessions.get(channel);
        if let Some(session) = session {
            control(session, caller)?;
        }
        let link = (record["url"].as_str())
            .and_then(parse_link)
            .ok_or(Refusal::new(
                "invalid",
                "Only YouTube, SoundCloud and Twitch links can be watched together.",
            ))?;
        if session.is_some_and(|s| s.queue.len() >= QUEUE_MAX) {
            return Err(Refusal::new(
                "invalid",
                "The queue is full: at most 50 items can wait.",
            ));
        }
        if let Some(cap) = needed_cap(link.provider) {
            if !(caller.able)(caller.user, cap) {
                return Err(unsupported(OLD_APP_ADDING, vec![caller.user]));
            }
            let old: Vec<u64> = (session.iter())
                .flat_map(|s| &s.viewers)
                .copied()
                .filter(|user| !(caller.able)(*user, cap))
                .collect();
            if !old.is_empty() {
                return Err(unsupported(OLD_VIEWER, old));
            }
        }
        // Paced like posting: so many links in a window.
        let times = self.adds.entry(caller.user).or_default();
        times.retain(|at| now_ms.saturating_sub(*at) < ADD_WINDOW);
        if times.len() >= ADD_BURST {
            let wait = (times[0] + ADD_WINDOW).saturating_sub(now_ms).max(1);
            return Err(Refusal {
                code: "slow_down",
                message: "You're adding links too quickly.",
                extra: json!({"retryAfter":wait}),
            });
        }
        times.push(now_ms);
        if self.adds.len() > 10_000 {
            (self.adds).retain(|_, times| {
                times
                    .iter()
                    .any(|at| now_ms.saturating_sub(*at) < ADD_WINDOW)
            });
        }
        self.issued += 1;
        let title = clean_title(record["title"].as_str(), &link.url);
        let item = Item {
            id: format!("w{}", self.issued),
            link,
            title,
            added_by: caller.user,
        };
        let notice = |kind: &str| {
            json!({"event":"watch.notice","channelId":channel,"kind":kind,
                "userId":caller.user,"title":item.title,"itemId":item.id})
        };
        let kind = match self.sessions.get_mut(channel) {
            None => {
                let notice = notice("started");
                self.sessions.insert(
                    channel.to_owned(),
                    Session {
                        controller: caller.user,
                        viewers: vec![caller.user],
                        current: Some(item),
                        playing: true,
                        position_ms: 0,
                        at_ms: now_ms,
                        queue: Vec::new(),
                    },
                );
                notice
            }
            Some(session) => {
                let notice = notice("added");
                if session.current.is_none() {
                    session.current = Some(item);
                    session.playing = true;
                    session.position_ms = 0;
                    session.at_ms = now_ms;
                } else {
                    session.queue.push(item);
                }
                notice
            }
        };
        Ok(Done {
            changed: true,
            notice: Some(kind),
        })
    }

    /// After viewers went: control passes to the earliest remaining viewer,
    /// and a session nobody watches ends.
    fn settle(&mut self, channel: &str) {
        let Some(session) = self.sessions.get_mut(channel) else {
            return;
        };
        match session.viewers.first() {
            None => {
                self.sessions.remove(channel);
            }
            Some(first) if !session.viewers.contains(&session.controller) => {
                session.controller = *first;
            }
            Some(_) => {}
        }
    }

    /// Keep only viewers still in their session's channel (`present(channel,
    /// user)`: any of their sessions is there). Leaving or changing channel,
    /// or disconnecting, is the same as `watch.leave`. Returns the channels
    /// whose state changed.
    pub fn retain(&mut self, mut present: impl FnMut(&str, u64) -> bool) -> Vec<String> {
        self.keep(|channel, user, _| present(channel, user))
    }

    /// Keep only viewers whose apps play everything in their session
    /// (`able(channel, user, cap)`: every device they have in the channel
    /// declared it). Someone who moves to an older app, or whose app takes a
    /// capability back, stops watching as if by `watch.leave`. Returns the
    /// channels whose state changed.
    pub fn retain_able(&mut self, able: impl Fn(&str, u64, &str) -> bool) -> Vec<String> {
        self.keep(|channel, user, caps| caps.iter().all(|cap| able(channel, user, cap)))
    }

    /// Keep the viewers `stays(channel, user, needed caps)` holds for.
    fn keep(&mut self, mut stays: impl FnMut(&str, u64, &[&str]) -> bool) -> Vec<String> {
        let mut changed = Vec::new();
        for (channel, session) in &mut self.sessions {
            let caps = session.needed_caps();
            let before = session.viewers.len();
            (session.viewers).retain(|user| stays(channel, *user, &caps));
            if session.viewers.len() != before {
                changed.push(channel.clone());
            }
        }
        for channel in &changed {
            self.settle(channel);
        }
        changed
    }
}

fn no_session() -> Refusal {
    Refusal::new("not_found", NO_SESSION)
}

/// Refused for want of a capability; `userIds` says whose app lacks it.
fn unsupported(message: &'static str, mut users: Vec<u64>) -> Refusal {
    users.sort_unstable();
    Refusal {
        code: "unsupported",
        message,
        extra: json!({"userIds":users}),
    }
}

/// Only the controller, whatever they may do now.
fn controller(session: &Session, caller: Caller) -> Result<(), Refusal> {
    if session.controller != caller.user {
        return Err(Refusal {
            code: "forbidden",
            message: NOT_CONTROLLER,
            extra: json!({"controllerId":session.controller}),
        });
    }
    Ok(())
}

/// Only the controller, while they still hold `watch.start`.
fn control(session: &Session, caller: Caller) -> Result<(), Refusal> {
    controller(session, caller)?;
    if !caller.watch {
        return Err(Refusal::new("forbidden", NO_PERMISSION));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANA: u64 = 1;
    const BEN: u64 = 2;
    const CY: u64 = 3;
    const ROOM: &str = "lobby";
    const ID: &str = "M7lc1UVf-VE";

    fn who(user: u64) -> Caller<'static> {
        Caller {
            user,
            watch: true,
            moderate: false,
            able: &|_, _| true,
        }
    }

    fn ask(t: &mut Together, user: Caller, record: Value) -> Result<Done, Refusal> {
        t.request(ROOM, user, &record, 1_000)
    }

    fn video(n: usize) -> String {
        format!("https://youtu.be/{:0>11}", n)
    }

    /// A session Ana started, with Ben watching too.
    fn started() -> Together {
        let mut t = Together::default();
        let done = ask(
            &mut t,
            who(ANA),
            json!({"op":"watch.add","url":video(0),"title":"Zero"}),
        );
        assert!(done.unwrap().changed);
        ask(&mut t, who(BEN), json!({"op":"watch.join"})).unwrap();
        t
    }

    fn session(t: &Together) -> &Session {
        t.session(ROOM).unwrap()
    }

    fn ids(items: &[Item]) -> Vec<&str> {
        items.iter().map(|item| item.id.as_str()).collect()
    }

    #[test]
    fn only_playing_sessions_are_synced() {
        let mut t = started();
        let item = session(&t).current.clone().unwrap().id;
        let syncs = t.syncs(5_000);
        assert_eq!(
            syncs,
            vec![(
                ROOM.to_string(),
                json!({"event":"watch.sync","channelId":ROOM,"itemId":item,"playing":true,
                    "positionMs":0,"atMs":1_000,"nowMs":5_000})
            )]
        );
        ask(
            &mut t,
            who(ANA),
            json!({"op":"watch.pause","positionMs":42}),
        )
        .unwrap();
        assert!(t.syncs(6_000).is_empty());
        ask(&mut t, who(ANA), json!({"op":"watch.play","positionMs":42})).unwrap();
        assert_eq!(t.syncs(6_000)[0].1["positionMs"], 42);
        // Nothing current: the session stays, but nothing plays.
        ask(&mut t, who(ANA), json!({"op":"watch.skip"})).unwrap();
        assert!(t.session(ROOM).is_some());
        assert!(t.syncs(7_000).is_empty());
    }

    #[test]
    fn every_accepted_youtube_form_is_made_canonical() {
        let canonical = format!("https://www.youtube.com/watch?v={ID}");
        for url in [
            format!("https://www.youtube.com/watch?v={ID}"),
            format!("https://youtube.com/watch?v={ID}"),
            format!("https://m.youtube.com/watch?v={ID}"),
            format!("https://music.youtube.com/watch?v={ID}"),
            format!("http://www.youtube.com/watch?v={ID}"),
            format!("HTTPS://WWW.YouTube.com/watch?v={ID}"),
            format!("https://www.youtube.com/watch?feature=share&v={ID}&t=42s"),
            format!("https://www.youtube.com/watch/?v={ID}"),
            format!("https://www.youtube.com/watch?v={ID}#t=10"),
            format!("https://www.youtube.com/shorts/{ID}"),
            format!("https://www.youtube.com/shorts/{ID}?feature=share"),
            format!("https://www.youtube.com/live/{ID}"),
            format!("https://www.youtube.com/embed/{ID}?autoplay=1"),
            format!("https://youtu.be/{ID}"),
            format!("https://youtu.be/{ID}/"),
            format!("https://youtu.be/{ID}?si=abc&t=3"),
            format!("  https://youtu.be/{ID}  "),
        ] {
            assert_eq!(
                parse_link(&url),
                Some(Link {
                    provider: "youtube",
                    media_id: ID.into(),
                    url: canonical.clone()
                }),
                "{url}"
            );
        }
        let odd = "a_b-C_d-E_f";
        assert_eq!(
            parse_link(&format!("https://youtu.be/{odd}"))
                .unwrap()
                .media_id,
            odd
        );
    }

    #[test]
    fn every_accepted_soundcloud_form_is_made_canonical() {
        for (url, media) in [
            (
                "https://soundcloud.com/artist/track-name",
                "artist/track-name",
            ),
            (
                "https://www.soundcloud.com/artist/track_2",
                "artist/track_2",
            ),
            ("https://m.soundcloud.com/artist/track", "artist/track"),
            ("http://soundcloud.com/artist/track/", "artist/track"),
            (
                "https://soundcloud.com/artist/track?si=x&utm_source=y",
                "artist/track",
            ),
            (
                "https://soundcloud.com/artist/track#comments",
                "artist/track",
            ),
            (
                "https://soundcloud.com/artist/sets/my-list",
                "artist/sets/my-list",
            ),
        ] {
            let link = parse_link(url).unwrap_or_else(|| panic!("{url}"));
            assert_eq!(link.provider, "soundcloud");
            assert_eq!(link.media_id, media);
            assert_eq!(link.url, format!("https://soundcloud.com/{media}"));
        }
        let long = "a".repeat(100);
        assert!(parse_link(&format!("https://soundcloud.com/{long}/{long}")).is_some());
    }

    #[test]
    fn every_accepted_twitch_form_is_made_canonical() {
        let longest = "a".repeat(25);
        let digits = "9".repeat(20);
        for (url, media, canonical) in [
            ("https://twitch.tv/name", "channel/name", "name"),
            // Older names have 3 characters.
            ("https://www.twitch.tv/xQc", "channel/xqc", "xqc"),
            (
                "https://www.twitch.tv/Some_Channel1",
                "channel/some_channel1",
                "some_channel1",
            ),
            ("https://m.twitch.tv/name/", "channel/name", "name"),
            ("http://twitch.tv/name", "channel/name", "name"),
            ("HTTPS://WWW.Twitch.TV/NAME", "channel/name", "name"),
            (
                "https://www.twitch.tv/name?referrer=raid#chat",
                "channel/name",
                "name",
            ),
            (
                &format!("https://twitch.tv/{longest}"),
                &format!("channel/{longest}"),
                &longest,
            ),
            ("https://twitch.tv/videos/1", "video/1", "videos/1"),
            (
                "https://www.twitch.tv/videos/2345678901?t=1h2m3s",
                "video/2345678901",
                "videos/2345678901",
            ),
            ("https://m.twitch.tv/videos/12/", "video/12", "videos/12"),
            (
                &format!("https://twitch.tv/videos/{digits}"),
                &format!("video/{digits}"),
                &format!("videos/{digits}"),
            ),
        ] {
            assert_eq!(
                parse_link(url),
                Some(Link {
                    provider: "twitch",
                    media_id: media.into(),
                    url: format!("https://www.twitch.tv/{canonical}"),
                }),
                "{url}"
            );
        }
        assert!(parse_link("https://twitch.tv/name").unwrap().is_live());
        assert!(!parse_link("https://twitch.tv/videos/1").unwrap().is_live());
        assert!(
            !parse_link("https://soundcloud.com/channel/x")
                .unwrap()
                .is_live()
        );
    }

    #[test]
    fn other_twitch_links_are_refused() {
        for url in [
            "https://twitch.tv".to_owned(),
            "https://www.twitch.tv/".into(),
            "https://twitch.tv/ab".into(),
            format!("https://twitch.tv/{}", "a".repeat(26)),
            "https://twitch.tv/some-name".into(),
            "https://twitch.tv/some.name".into(),
            "https://twitch.tv/n%61me".into(),
            "https://twitch.tv/naïve".into(),
            "https://twitch.tv//name".into(),
            "https://twitch.tv/name//".into(),
            "https://twitch.tv/name/videos".into(),
            "https://twitch.tv/name/about".into(),
            "https://twitch.tv/videos".into(),
            "https://twitch.tv/videos/".into(),
            "https://twitch.tv/videos/12a".into(),
            "https://twitch.tv/videos/-1".into(),
            "https://twitch.tv/videos/1/2".into(),
            "https://twitch.tv/Videos/1".into(),
            format!("https://twitch.tv/videos/{}", "1".repeat(21)),
            "https://twitch.tv/name/v/123".into(),
            "https://clips.twitch.tv/SomeClipSlug".into(),
            "https://www.twitch.tv/name/clip/SomeClipSlug".into(),
            "https://player.twitch.tv/?channel=name".into(),
            "https://www.twitch.tv/popout/name/chat".into(),
            "https://www.twitch.tv.evil.example/name".into(),
            "https://user@www.twitch.tv/name".into(),
            "https://www.twitch.tv:443/name".into(),
            "ftp://www.twitch.tv/name".into(),
            "www.twitch.tv/name".into(),
            // Pages of the site too short to be a channel anyway.
            "https://www.twitch.tv/p".into(),
            "https://www.twitch.tv/u".into(),
        ] {
            assert_eq!(parse_link(&url), None, "{url}");
        }
        for page in TWITCH_PAGES {
            // Each entry could pass for a channel, so is needed in the list.
            assert!((3..=25).contains(&page.len()), "{page}");
            assert_eq!(parse_link(&format!("https://twitch.tv/{page}")), None);
            let upper = page.to_uppercase();
            assert_eq!(parse_link(&format!("https://twitch.tv/{upper}/")), None);
        }
    }

    #[test]
    fn other_links_are_refused() {
        let long = "a".repeat(101);
        for url in [
            "https://on.soundcloud.com/AbCdE".to_owned(),
            format!("https://youtu.be/{}", &ID[..10]),
            format!("https://youtu.be/{ID}x"),
            "https://www.youtube.com/watch?v=M7lc1UVf-V%45".into(),
            "https://www.youtube.com/watch?v=M7lc1UVf.VE".into(),
            "https://www.youtube.com/watch".into(),
            format!("https://www.youtube.com/watch?vv={ID}"),
            format!("https://www.youtube.com/watch?list=x#v={ID}"),
            format!("https://www.youtube.com/playlist?v={ID}"),
            format!("https://www.youtube.com/shorts/{ID}/extra"),
            format!("https://www.youtube.com/{ID}"),
            format!("https://youtu.be/watch?v={ID}"),
            format!("https://youtu.be/embed/{ID}"),
            format!("https://www.youtube-nocookie.com/embed/{ID}"),
            format!("https://youtube.com.evil.example/watch?v={ID}"),
            format!("https://evil.example/watch?v={ID}"),
            format!("https://www.youtube.com@evil.example/watch?v={ID}"),
            format!("https://user@www.youtube.com/watch?v={ID}"),
            format!("https://www.youtube.com:8443/watch?v={ID}"),
            format!("https://www.youtube.com./watch?v={ID}"),
            format!("ftp://www.youtube.com/watch?v={ID}"),
            format!("//www.youtube.com/watch?v={ID}"),
            format!("www.youtube.com/watch?v={ID}"),
            format!("javascript:alert(1)//https://youtu.be/{ID}"),
            "javascript:alert('https://youtu.be/M7lc1UVf-VE')".into(),
            format!("data:text/html,https://youtu.be/{ID}"),
            "https://soundcloud.com/artist".into(),
            "https://soundcloud.com/artist/".into(),
            "https://soundcloud.com/artist/track/extra".into(),
            "https://soundcloud.com/artist/albums/x".into(),
            "https://soundcloud.com//track".into(),
            "https://soundcloud.com/art.ist/track".into(),
            "https://soundcloud.com/artist/tr%41ck".into(),
            format!("https://soundcloud.com/{long}/track"),
            "https://api.soundcloud.com/tracks/123".into(),
            "https://soundcloud.app.goo.gl/x".into(),
            "".into(),
            format!("https://youtu.be/{ID}?{}", "a".repeat(3000)),
        ] {
            assert_eq!(parse_link(&url), None, "{url}");
        }
    }

    #[test]
    fn titles_are_cleaned_and_fall_back_to_the_link() {
        assert_eq!(
            clean_title(Some("  Song\u{0}\n title\u{7f} "), "u"),
            "Song title"
        );
        assert_eq!(clean_title(Some(" \t\n "), "u"), "u");
        assert_eq!(clean_title(None, "u"), "u");
        let long = "é".repeat(250);
        assert_eq!(clean_title(Some(&long), "u").chars().count(), TITLE_MAX);
        let mut t = Together::default();
        ask(
            &mut t,
            who(ANA),
            json!({"op":"watch.add","url":video(1),"title":5}),
        )
        .unwrap();
        assert_eq!(
            session(&t).current.as_ref().unwrap().title,
            "https://www.youtube.com/watch?v=00000000001"
        );
    }

    #[test]
    fn adding_with_no_session_starts_one() {
        let mut t = Together::default();
        assert_eq!(t.state(ROOM, 5)["session"], Value::Null);
        let done = t
            .request(
                ROOM,
                who(ANA),
                &json!({"op":"watch.add","url":format!("https://youtube.com/shorts/{ID}"),"title":" Some video "}),
                1_000,
            )
            .unwrap();
        assert!(done.changed);
        assert_eq!(
            done.notice.unwrap(),
            json!({"event":"watch.notice","channelId":ROOM,"kind":"started","userId":ANA,
                "title":"Some video","itemId":"w1"})
        );
        assert_eq!(
            t.state(ROOM, 1_005),
            json!({"event":"watch.state","channelId":ROOM,"session":{
                "controllerId":ANA,"viewers":[ANA],
                "current":{"id":"w1","provider":"youtube","mediaId":ID,
                    "url":format!("https://www.youtube.com/watch?v={ID}"),"title":"Some video","addedBy":ANA},
                "playing":true,"positionMs":0,"atMs":1_000,"queue":[]},"nowMs":1_005})
        );
        // Another channel is untouched.
        assert_eq!(t.state("other", 0)["session"], Value::Null);
    }

    #[test]
    fn starting_needs_the_permission_and_a_link() {
        let mut t = Together::default();
        let barred = Caller {
            watch: false,
            ..who(ANA)
        };
        let refused = ask(&mut t, barred, json!({"op":"watch.add","url":video(0)})).unwrap_err();
        assert_eq!(refused.code, "forbidden");
        assert_eq!(refused.extra, json!({}));
        let refused = ask(
            &mut t,
            who(ANA),
            json!({"op":"watch.add","url":"https://example.com/"}),
        );
        assert_eq!(refused.unwrap_err().code, "invalid");
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.add"}))
                .unwrap_err()
                .code,
            "invalid"
        );
        assert!(t.session(ROOM).is_none());
    }

    #[test]
    fn only_the_controller_may_steer_and_others_learn_who_is() {
        let mut t = started();
        for record in [
            json!({"op":"watch.add","url":video(1)}),
            json!({"op":"watch.play","positionMs":0}),
            json!({"op":"watch.pause","positionMs":0}),
            json!({"op":"watch.seek","positionMs":0}),
            json!({"op":"watch.skip"}),
            json!({"op":"watch.remove","itemId":"w1"}),
            json!({"op":"watch.move","itemId":"w1","index":0}),
            json!({"op":"watch.handover","userId":BEN}),
        ] {
            let refused = ask(&mut t, who(BEN), record.clone()).unwrap_err();
            assert_eq!(refused.code, "forbidden", "{record}");
            assert_eq!(
                refused.reply(&json!(7)),
                json!({"re":7,"ok":false,"error":"forbidden",
                    "message":"Someone else is in control of watch together.","controllerId":ANA})
            );
        }
        // Someone in the channel who isn't watching is refused the same way.
        assert_eq!(
            ask(&mut t, who(CY), json!({"op":"watch.skip"}))
                .unwrap_err()
                .extra,
            json!({"controllerId":ANA})
        );
        assert_eq!(session(&t).current.as_ref().unwrap().id, "w1");
        // A controller who lost watch.start can't steer either...
        let barred = Caller {
            watch: false,
            ..who(ANA)
        };
        assert_eq!(
            ask(&mut t, barred, json!({"op":"watch.skip"}))
                .unwrap_err()
                .code,
            "forbidden"
        );
        // ...but can still hand control on, or end the session.
        let mut handed = started();
        ask(
            &mut handed,
            barred,
            json!({"op":"watch.handover","userId":BEN}),
        )
        .unwrap();
        assert_eq!(session(&handed).controller, BEN);
        let mut ended = started();
        assert!(
            ask(&mut ended, barred, json!({"op":"watch.stop"}))
                .unwrap()
                .changed
        );
        assert!(ended.session(ROOM).is_none());
        // Nobody else may, permission or not.
        let mut kept = started();
        for record in [
            json!({"op":"watch.stop"}),
            json!({"op":"watch.handover","userId":BEN}),
        ] {
            assert_eq!(
                ask(&mut kept, who(BEN), record).unwrap_err().code,
                "forbidden"
            );
        }
    }

    #[test]
    fn the_controller_queues_up_to_fifty() {
        let mut t = started();
        for n in 1..=QUEUE_MAX {
            let done = t
                .request(
                    ROOM,
                    who(ANA),
                    &json!({"op":"watch.add","url":video(n)}),
                    n as u64 * ADD_WINDOW,
                )
                .unwrap();
            assert_eq!(done.notice.unwrap()["kind"], "added");
        }
        assert_eq!(session(&t).queue.len(), QUEUE_MAX);
        let refused = t
            .request(
                ROOM,
                who(ANA),
                &json!({"op":"watch.add","url":video(99)}),
                10_000_000,
            )
            .unwrap_err();
        assert_eq!(refused.code, "invalid");
        assert_eq!(session(&t).queue.len(), QUEUE_MAX);
        // Once one plays, there is room again.
        ask(&mut t, who(ANA), json!({"op":"watch.skip"})).unwrap();
        t.request(
            ROOM,
            who(ANA),
            &json!({"op":"watch.add","url":video(99)}),
            10_000_000,
        )
        .unwrap();
    }

    #[test]
    fn adding_is_paced() {
        let mut t = Together::default();
        for n in 0..ADD_BURST {
            t.request(
                ROOM,
                who(ANA),
                &json!({"op":"watch.add","url":video(n)}),
                1_000 + n as u64,
            )
            .unwrap();
        }
        let refused = t
            .request(
                ROOM,
                who(ANA),
                &json!({"op":"watch.add","url":video(50)}),
                2_000,
            )
            .unwrap_err();
        assert_eq!(refused.code, "slow_down");
        assert_eq!(refused.extra, json!({"retryAfter":ADD_WINDOW - 1_000}));
        assert_eq!(session(&t).queue.len(), ADD_BURST - 1);
        t.request(
            ROOM,
            who(ANA),
            &json!({"op":"watch.add","url":video(50)}),
            1_000 + ADD_WINDOW,
        )
        .unwrap();
    }

    #[test]
    fn play_pause_and_seek_set_the_position_and_clock() {
        let mut t = started();
        let at = |t: &mut Together, record: Value, now| t.request(ROOM, who(ANA), &record, now);
        at(
            &mut t,
            json!({"op":"watch.pause","positionMs":63_000}),
            5_000,
        )
        .unwrap();
        let s = session(&t);
        assert_eq!((s.playing, s.position_ms, s.at_ms), (false, 63_000, 5_000));
        at(&mut t, json!({"op":"watch.seek","positionMs":10}), 6_000).unwrap();
        let s = session(&t);
        assert_eq!((s.playing, s.position_ms, s.at_ms), (false, 10, 6_000));
        at(
            &mut t,
            json!({"op":"watch.play","positionMs":POSITION_MAX}),
            7_000,
        )
        .unwrap();
        let s = session(&t);
        assert_eq!(
            (s.playing, s.position_ms, s.at_ms),
            (true, POSITION_MAX, 7_000)
        );
        at(&mut t, json!({"op":"watch.seek","positionMs":0}), 8_000).unwrap();
        assert!(session(&t).playing);
    }

    #[test]
    fn positions_out_of_bounds_are_invalid() {
        let mut t = started();
        for position in [
            json!(-1),
            json!(POSITION_MAX + 1),
            json!(1.5),
            json!("10"),
            Value::Null,
            json!(u64::MAX),
        ] {
            for op in ["watch.play", "watch.pause", "watch.seek"] {
                let refused = ask(&mut t, who(ANA), json!({"op":op,"positionMs":position}));
                assert_eq!(refused.unwrap_err().code, "invalid", "{op} {position}");
            }
        }
        let s = session(&t);
        assert_eq!((s.playing, s.position_ms), (true, 0));
    }

    #[test]
    fn skip_plays_the_next_and_then_nothing() {
        let mut t = started();
        ask(&mut t, who(ANA), json!({"op":"watch.add","url":video(1)})).unwrap();
        ask(
            &mut t,
            who(ANA),
            json!({"op":"watch.pause","positionMs":500}),
        )
        .unwrap();
        t.request(ROOM, who(ANA), &json!({"op":"watch.skip"}), 9_000)
            .unwrap();
        let s = session(&t);
        assert_eq!(s.current.as_ref().unwrap().id, "w2");
        assert_eq!((s.playing, s.position_ms, s.at_ms), (true, 0, 9_000));
        assert!(s.queue.is_empty());
        ask(&mut t, who(ANA), json!({"op":"watch.skip"})).unwrap();
        let s = session(&t);
        assert_eq!(
            (s.current.is_none(), s.playing, s.position_ms),
            (true, false, 0)
        );
        // The session stays, and playing needs something to play.
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.play","positionMs":0}))
                .unwrap_err()
                .code,
            "invalid"
        );
        // Adding now plays at once.
        let done = ask(&mut t, who(ANA), json!({"op":"watch.add","url":video(2)})).unwrap();
        assert_eq!(done.notice.unwrap()["kind"], "added");
        let s = session(&t);
        assert_eq!(s.current.as_ref().unwrap().id, "w3");
        assert!(s.playing && s.queue.is_empty());
    }

    #[test]
    fn ended_from_any_viewer_skips_only_the_current_item() {
        let mut t = started();
        ask(&mut t, who(ANA), json!({"op":"watch.add","url":video(1)})).unwrap();
        // A stale report changes nothing.
        let done = ask(&mut t, who(BEN), json!({"op":"watch.ended","itemId":"w2"})).unwrap();
        assert_eq!(done, Done::default());
        assert_eq!(session(&t).current.as_ref().unwrap().id, "w1");
        let done = ask(&mut t, who(BEN), json!({"op":"watch.ended","itemId":"w1"})).unwrap();
        assert!(done.changed);
        assert_eq!(session(&t).current.as_ref().unwrap().id, "w2");
        // The controller's late report of the same item changes nothing.
        assert!(
            !ask(&mut t, who(ANA), json!({"op":"watch.ended","itemId":"w1"}))
                .unwrap()
                .changed
        );
        // Someone not watching can't end it.
        assert_eq!(
            ask(&mut t, who(CY), json!({"op":"watch.ended","itemId":"w2"}))
                .unwrap_err()
                .code,
            "forbidden"
        );
        assert_eq!(
            ask(&mut t, who(BEN), json!({"op":"watch.ended"}))
                .unwrap_err()
                .code,
            "invalid"
        );
    }

    #[test]
    fn remove_takes_queued_items_and_skips_the_current_one() {
        let mut t = started();
        for n in 1..=3 {
            ask(&mut t, who(ANA), json!({"op":"watch.add","url":video(n)})).unwrap();
        }
        ask(&mut t, who(ANA), json!({"op":"watch.remove","itemId":"w3"})).unwrap();
        assert_eq!(ids(&session(&t).queue), ["w2", "w4"]);
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.remove","itemId":"w3"}))
                .unwrap_err()
                .code,
            "not_found"
        );
        ask(&mut t, who(ANA), json!({"op":"watch.pause","positionMs":9})).unwrap();
        t.request(
            ROOM,
            who(ANA),
            &json!({"op":"watch.remove","itemId":"w1"}),
            4_000,
        )
        .unwrap();
        let s = session(&t);
        assert_eq!(s.current.as_ref().unwrap().id, "w2");
        assert_eq!((s.playing, s.position_ms, s.at_ms), (true, 0, 4_000));
        assert_eq!(ids(&s.queue), ["w4"]);
        ask(&mut t, who(ANA), json!({"op":"watch.remove","itemId":"w2"})).unwrap();
        ask(&mut t, who(ANA), json!({"op":"watch.remove","itemId":"w4"})).unwrap();
        let s = session(&t);
        assert!(s.current.is_none() && !s.playing);
        assert!(t.session(ROOM).is_some());
    }

    #[test]
    fn move_puts_a_queued_item_at_a_clamped_index() {
        let mut t = started();
        for n in 1..=4 {
            ask(&mut t, who(ANA), json!({"op":"watch.add","url":video(n)})).unwrap();
        }
        assert_eq!(ids(&session(&t).queue), ["w2", "w3", "w4", "w5"]);
        let step = |t: &mut Together, item: &str, index: Value| {
            ask(
                t,
                who(ANA),
                json!({"op":"watch.move","itemId":item,"index":index}),
            )
        };
        step(&mut t, "w5", json!(0)).unwrap();
        assert_eq!(ids(&session(&t).queue), ["w5", "w2", "w3", "w4"]);
        step(&mut t, "w5", json!(2)).unwrap();
        assert_eq!(ids(&session(&t).queue), ["w2", "w3", "w5", "w4"]);
        step(&mut t, "w2", json!(99)).unwrap();
        assert_eq!(ids(&session(&t).queue), ["w3", "w5", "w4", "w2"]);
        step(&mut t, "w2", json!(u64::MAX)).unwrap();
        assert_eq!(ids(&session(&t).queue), ["w3", "w5", "w4", "w2"]);
        step(&mut t, "w4", json!(-5)).unwrap();
        assert_eq!(ids(&session(&t).queue), ["w4", "w3", "w5", "w2"]);
        assert!(!step(&mut t, "w4", json!(0)).unwrap().changed);
        // The current item isn't in the queue to move.
        assert_eq!(step(&mut t, "w1", json!(0)).unwrap_err().code, "not_found");
        assert_eq!(step(&mut t, "w4", json!(1.5)).unwrap_err().code, "invalid");
        assert_eq!(step(&mut t, "w4", json!("1")).unwrap_err().code, "invalid");
    }

    #[test]
    fn handover_goes_only_to_a_viewer() {
        let mut t = started();
        let refused = ask(&mut t, who(ANA), json!({"op":"watch.handover","userId":CY}));
        assert_eq!(refused.unwrap_err().code, "invalid");
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.handover"}))
                .unwrap_err()
                .code,
            "invalid"
        );
        assert_eq!(session(&t).controller, ANA);
        assert!(
            !ask(
                &mut t,
                who(ANA),
                json!({"op":"watch.handover","userId":ANA})
            )
            .unwrap()
            .changed
        );
        ask(
            &mut t,
            who(ANA),
            json!({"op":"watch.handover","userId":BEN}),
        )
        .unwrap();
        assert_eq!(session(&t).controller, BEN);
        // Now Ana is the one refused, and told it is Ben.
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.skip"}))
                .unwrap_err()
                .extra,
            json!({"controllerId":BEN})
        );
        ask(&mut t, who(BEN), json!({"op":"watch.skip"})).unwrap();
    }

    #[test]
    fn joining_twice_changes_nothing_and_needs_a_session() {
        let mut t = Together::default();
        assert_eq!(
            ask(&mut t, who(BEN), json!({"op":"watch.join"}))
                .unwrap_err()
                .code,
            "not_found"
        );
        let mut t = started();
        // No permission is needed to watch.
        let guest = Caller {
            watch: false,
            ..who(CY)
        };
        assert!(
            ask(&mut t, guest, json!({"op":"watch.join"}))
                .unwrap()
                .changed
        );
        assert!(
            !ask(&mut t, guest, json!({"op":"watch.join"}))
                .unwrap()
                .changed
        );
        assert_eq!(session(&t).viewers, [ANA, BEN, CY]);
    }

    #[test]
    fn the_controller_leaving_passes_control_to_the_earliest_viewer() {
        let mut t = started();
        ask(&mut t, who(CY), json!({"op":"watch.join"})).unwrap();
        assert!(
            ask(&mut t, who(ANA), json!({"op":"watch.leave"}))
                .unwrap()
                .changed
        );
        assert_eq!(
            (session(&t).controller, session(&t).viewers.clone()),
            (BEN, vec![BEN, CY])
        );
        // Leaving again, or a non-viewer leaving, changes nothing.
        assert!(
            !ask(&mut t, who(ANA), json!({"op":"watch.leave"}))
                .unwrap()
                .changed
        );
        // A viewer who isn't in control leaves without moving control.
        ask(&mut t, who(ANA), json!({"op":"watch.join"})).unwrap();
        ask(&mut t, who(CY), json!({"op":"watch.leave"})).unwrap();
        assert_eq!(
            (session(&t).controller, session(&t).viewers.clone()),
            (BEN, vec![BEN, ANA])
        );
    }

    #[test]
    fn the_controller_disconnecting_passes_control_to_the_earliest_viewer() {
        let mut t = started();
        ask(&mut t, who(CY), json!({"op":"watch.join"})).unwrap();
        assert!(t.retain(|_, _| true).is_empty());
        let changed = t.retain(|channel, user| channel == ROOM && user != ANA);
        assert_eq!(changed, [ROOM]);
        assert_eq!(session(&t).controller, BEN);
        assert_eq!(session(&t).viewers, [BEN, CY]);
    }

    #[test]
    fn the_last_viewer_going_ends_the_session() {
        let mut t = started();
        ask(&mut t, who(BEN), json!({"op":"watch.leave"})).unwrap();
        assert!(
            ask(&mut t, who(ANA), json!({"op":"watch.leave"}))
                .unwrap()
                .changed
        );
        assert!(t.session(ROOM).is_none());
        assert_eq!(t.state(ROOM, 1)["session"], Value::Null);
        // Leaving when nothing is on changes nothing.
        assert!(
            !ask(&mut t, who(ANA), json!({"op":"watch.leave"}))
                .unwrap()
                .changed
        );
        // And by going away.
        let mut t = started();
        assert_eq!(t.retain(|_, _| false), [ROOM]);
        assert!(t.session(ROOM).is_none());
        // A new session starts afresh, with new item ids.
        let done = ask(&mut t, who(BEN), json!({"op":"watch.add","url":video(5)})).unwrap();
        assert_eq!(done.notice.unwrap()["kind"], "started");
        assert_eq!(session(&t).controller, BEN);
        assert_eq!(session(&t).current.as_ref().unwrap().id, "w2");
    }

    #[test]
    fn the_controller_stopping_ends_the_session_for_everyone() {
        let mut t = started();
        ask(&mut t, who(ANA), json!({"op":"watch.add","url":video(2)})).unwrap();
        // Only the controller, and the others learn who that is.
        let refused = ask(&mut t, who(BEN), json!({"op":"watch.stop"})).unwrap_err();
        assert_eq!(refused.code, "forbidden");
        assert_eq!(refused.extra, json!({"controllerId":ANA}));
        assert!(t.session(ROOM).is_some());
        assert!(
            ask(&mut t, who(ANA), json!({"op":"watch.stop"}))
                .unwrap()
                .changed
        );
        assert!(t.session(ROOM).is_none());
        assert_eq!(t.state(ROOM, 1)["session"], Value::Null);
        // With nothing on there is nothing to stop.
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.stop"}))
                .unwrap_err()
                .code,
            "not_found"
        );
        // Anyone allowed may start afresh.
        let done = ask(&mut t, who(BEN), json!({"op":"watch.add","url":video(5)})).unwrap();
        assert_eq!(done.notice.unwrap()["kind"], "started");
        assert_eq!(session(&t).controller, BEN);
    }

    #[test]
    fn someone_with_two_sessions_stays_while_either_is_there() {
        let mut t = started();
        // Ana's sessions: one in the channel, one not.
        let mut sessions: Vec<(u64, Option<&'static str>)> =
            vec![(ANA, Some(ROOM)), (ANA, None), (BEN, Some(ROOM))];
        fn present(sessions: &[(u64, Option<&'static str>)]) -> impl FnMut(&str, u64) -> bool {
            let sessions = sessions.to_vec();
            move |channel, user| {
                sessions
                    .iter()
                    .any(|(u, c)| *u == user && *c == Some(channel))
            }
        }
        assert!(t.retain(present(&sessions)).is_empty());
        // The one in the channel goes and the other arrives: still there.
        sessions[0].1 = None;
        sessions[1].1 = Some(ROOM);
        assert!(t.retain(present(&sessions)).is_empty());
        assert_eq!(session(&t).controller, ANA);
        sessions[1].1 = None;
        assert_eq!(t.retain(present(&sessions)), [ROOM]);
        assert_eq!(session(&t).controller, BEN);
    }

    #[test]
    fn taking_control_needs_the_moderator_permission_too() {
        let mut t = started();
        let mute = Caller {
            moderate: true,
            ..who(CY)
        };
        assert_eq!(
            ask(&mut t, who(CY), json!({"op":"watch.take"}))
                .unwrap_err()
                .code,
            "forbidden"
        );
        let without_watch = Caller {
            watch: false,
            ..mute
        };
        assert_eq!(
            ask(&mut t, without_watch, json!({"op":"watch.take"}))
                .unwrap_err()
                .code,
            "forbidden"
        );
        assert_eq!(session(&t).controller, ANA);
        // Cy wasn't watching, and joins as they take control.
        assert!(
            ask(&mut t, mute, json!({"op":"watch.take"}))
                .unwrap()
                .changed
        );
        assert_eq!(session(&t).controller, CY);
        assert_eq!(session(&t).viewers, [ANA, BEN, CY]);
        assert!(
            !ask(&mut t, mute, json!({"op":"watch.take"}))
                .unwrap()
                .changed
        );
        let mut empty = Together::default();
        assert_eq!(
            ask(&mut empty, mute, json!({"op":"watch.take"}))
                .unwrap_err()
                .code,
            "not_found"
        );
    }

    #[test]
    fn steering_with_no_session_is_not_found() {
        let mut t = Together::default();
        for record in [
            json!({"op":"watch.play","positionMs":0}),
            json!({"op":"watch.skip"}),
            json!({"op":"watch.ended","itemId":"w1"}),
            json!({"op":"watch.handover","userId":BEN}),
        ] {
            assert_eq!(ask(&mut t, who(ANA), record).unwrap_err().code, "not_found");
        }
        assert_eq!(
            ask(&mut t, who(ANA), json!({"op":"watch.nope"}))
                .unwrap_err()
                .code,
            "invalid"
        );
    }

    const LIVE: &str = "https://www.twitch.tv/some_channel";
    const VOD: &str = "https://www.twitch.tv/videos/123";

    /// Only Cy's app lacks what Twitch needs.
    fn not_cy(user: u64, cap: &str) -> bool {
        user != CY && cap == "watch.twitch"
    }

    fn mixed(user: u64) -> Caller<'static> {
        Caller {
            able: &not_cy,
            ..who(user)
        }
    }

    #[test]
    fn a_live_stream_plays_and_pauses_without_a_position() {
        let mut t = Together::default();
        ask(&mut t, who(ANA), json!({"op":"watch.add","url":LIVE})).unwrap();
        ask(&mut t, who(ANA), json!({"op":"watch.add","url":VOD})).unwrap();
        let at = |t: &mut Together, op: &str, position: Value, now| {
            let record = json!({"op":op,"positionMs":position});
            t.request(ROOM, who(ANA), &record, now)
        };
        let now = |t: &Together| {
            let s = session(t);
            (s.playing, s.position_ms, s.at_ms)
        };
        assert!(
            at(&mut t, "watch.pause", json!(63_000), 5_000)
                .unwrap()
                .changed
        );
        assert_eq!(now(&t), (false, 0, 5_000));
        assert!(
            at(&mut t, "watch.play", json!(63_000), 6_000)
                .unwrap()
                .changed
        );
        assert_eq!(now(&t), (true, 0, 6_000));
        // Seeking is taken and changes nothing.
        let done = at(&mut t, "watch.seek", json!(63_000), 7_000).unwrap();
        assert_eq!(done, Done::default());
        assert_eq!(now(&t), (true, 0, 6_000));
        assert_eq!(t.syncs(8_000)[0].1["positionMs"], 0);
        // A position that makes no sense is still refused.
        let refused = at(&mut t, "watch.seek", json!(-1), 7_000).unwrap_err();
        assert_eq!(refused.code, "invalid");
        // The stream going offline plays the next, a recording that seeks.
        let ended = json!({"op":"watch.ended","itemId":"w1"});
        assert!(ask(&mut t, who(ANA), ended).unwrap().changed);
        assert_eq!(session(&t).current.as_ref().unwrap().id, "w2");
        at(&mut t, "watch.seek", json!(63_000), 9_000).unwrap();
        assert_eq!(now(&t), (true, 63_000, 9_000));
    }

    #[test]
    fn adding_needs_an_app_that_plays_it_from_the_caller_and_every_viewer() {
        let mut t = Together::default();
        for url in [LIVE, VOD] {
            let refused = ask(&mut t, mixed(CY), json!({"op":"watch.add","url":url})).unwrap_err();
            assert_eq!(
                refused.reply(&json!(4)),
                json!({"re":4,"ok":false,"error":"unsupported","userIds":[CY],
                    "message":"Your version of Invid can't play that link. Update Invid to add it."})
            );
        }
        assert!(t.session(ROOM).is_none());
        // YouTube and SoundCloud need nothing: Cy's old app may start those.
        ask(&mut t, mixed(CY), json!({"op":"watch.add","url":video(0)})).unwrap();
        ask(&mut t, mixed(ANA), json!({"op":"watch.join"})).unwrap();
        ask(
            &mut t,
            mixed(CY),
            json!({"op":"watch.handover","userId":ANA}),
        )
        .unwrap();
        // Ana's app plays Twitch, but Cy is watching. Refusals aren't paced.
        for _ in 0..=ADD_BURST {
            let refused =
                ask(&mut t, mixed(ANA), json!({"op":"watch.add","url":LIVE})).unwrap_err();
            assert_eq!(
                refused.reply(&json!(5)),
                json!({"re":5,"ok":false,"error":"unsupported","userIds":[CY],
                    "message":"Someone watching has a version of Invid that can't play that link. They need to update Invid."})
            );
        }
        assert!(session(&t).queue.is_empty());
        ask(
            &mut t,
            mixed(ANA),
            json!({"op":"watch.add","url":"https://soundcloud.com/a/b"}),
        )
        .unwrap();
        // Once Cy stops watching, it is taken.
        ask(&mut t, mixed(CY), json!({"op":"watch.leave"})).unwrap();
        ask(&mut t, mixed(ANA), json!({"op":"watch.add","url":LIVE})).unwrap();
        ask(&mut t, mixed(ANA), json!({"op":"watch.add","url":VOD})).unwrap();
        assert_eq!(session(&t).queue.len(), 3);
        // However many items need it, a capability is asked about once.
        assert_eq!(session(&t).needed_caps(), ["watch.twitch"]);
    }

    #[test]
    fn joining_and_taking_need_an_app_that_plays_the_whole_session() {
        let mut t = started();
        let mute = Caller {
            moderate: true,
            ..mixed(CY)
        };
        // Queued only, then current.
        ask(&mut t, mixed(ANA), json!({"op":"watch.add","url":VOD})).unwrap();
        for _ in 0..2 {
            for op in ["watch.join", "watch.take"] {
                let refused = ask(&mut t, mute, json!({"op":op})).unwrap_err();
                assert_eq!(
                    refused.reply(&json!(6)),
                    json!({"re":6,"ok":false,"error":"unsupported","userIds":[CY],
                        "message":"Your version of Invid can't play everything in this session. Update Invid to watch."})
                );
            }
            assert_eq!(session(&t).viewers, [ANA, BEN]);
            assert_eq!(session(&t).controller, ANA);
            ask(&mut t, mixed(ANA), json!({"op":"watch.skip"})).unwrap();
        }
        // The Twitch item is over, so nothing keeps Cy out.
        ask(&mut t, mute, json!({"op":"watch.take"})).unwrap();
        assert_eq!(session(&t).viewers, [ANA, BEN, CY]);
    }

    #[test]
    fn a_viewer_whose_app_no_longer_plays_the_session_stops_watching() {
        let mut t = started();
        ask(&mut t, who(CY), json!({"op":"watch.join"})).unwrap();
        // With YouTube alone, nobody's app matters.
        assert!(t.retain_able(|_, _, _| false).is_empty());
        ask(&mut t, who(ANA), json!({"op":"watch.add","url":LIVE})).unwrap();
        assert!(t.retain_able(|_, _, cap| cap == "watch.twitch").is_empty());
        // Ana, in control, comes back on an older app.
        let changed = t.retain_able(|channel, user, _| channel == ROOM && user != ANA);
        assert_eq!(changed, [ROOM]);
        assert_eq!(session(&t).viewers, [BEN, CY]);
        assert_eq!(session(&t).controller, BEN);
        // Nobody left who can play it: the session ends.
        assert_eq!(t.retain_able(|_, _, _| false), [ROOM]);
        assert!(t.session(ROOM).is_none());
    }
}
