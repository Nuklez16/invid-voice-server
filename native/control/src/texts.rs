//! The MLS groups that protect text: one for each channel someone is
//! reading, made of every connected device that may see it. The server only
//! orders the negotiation; messages carry the generation they were sealed in.
use crate::rooms::{Out, Participant, Refusal, Rooms};
use serde_json::Value;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// Groups kept at once. Only one idle for a while makes way for another.
const GROUPS: usize = 128;
const IDLE: Duration = Duration::from_secs(10 * 60);
const STRIKE: Duration = Duration::from_secs(30);
const STRIKE_MAX: Duration = Duration::from_secs(10 * 60);

struct Strike {
    count: u32,
    until: Instant,
    /// Left out of the channel's rosters until it asks again after its wait.
    benched: bool,
}

/// Why a device cannot prepare a channel now, with seconds to wait if any.
pub(super) struct Busy(pub &'static str, pub &'static str, pub Option<u64>);

#[derive(Default)]
pub(super) struct Texts {
    groups: HashMap<String, (Rooms, Instant)>,
    /// Readers that stalled a channel's group, by channel and session.
    strikes: HashMap<String, Strike>,
}

fn key(channel: &str, session: &str) -> String {
    format!("{channel}\n{session}")
}

impl Texts {
    /// The readers of a channel less those who stalled it; `preparing` is
    /// let back in once its wait is over.
    fn readers(
        &self,
        channel: &str,
        all: Vec<Participant>,
        preparing: Option<&str>,
        now: Instant,
    ) -> Vec<Participant> {
        (all.into_iter())
            .filter(|reader| {
                let Some(strike) = self.strikes.get(&key(channel, &reader.session)) else {
                    return true;
                };
                !strike.benched
                    || (preparing == Some(reader.session.as_str()) && now >= strike.until)
            })
            .collect()
    }

    /// Keeps a reader that stalled or spoiled a channel's group out of it
    /// for a while, longer each time.
    pub fn strike(&mut self, channel: &str, session: &str, now: Instant) {
        let slot = key(channel, session);
        let count = self.strikes.get(&slot).map_or(0, |strike| strike.count) + 1;
        let wait = STRIKE
            .saturating_mul(1u32 << (count - 1).min(8))
            .min(STRIKE_MAX);
        self.strikes.insert(
            slot,
            Strike {
                count,
                until: now + wait,
                benched: true,
            },
        );
    }

    /// A device asks to read or write a channel: its group is made or
    /// brought up to date, and the device learns the generation and whether
    /// it is confirmed.
    pub fn prepare(
        &mut self,
        channel: &str,
        session: &str,
        all: Vec<Participant>,
        now: Instant,
        out: &mut Vec<Out>,
    ) -> Result<(String, bool), Busy> {
        let slot = key(channel, session);
        if let Some(strike) = self.strikes.get(&slot)
            && strike.benched
            && now < strike.until
        {
            let wait = strike
                .until
                .saturating_duration_since(now)
                .as_secs_f64()
                .ceil() as u64;
            return Err(Busy(
                "busy",
                "Encrypted text is waiting for this device to recover. Try again shortly.",
                Some(wait),
            ));
        }
        let readers = self.readers(channel, all, Some(session), now);
        if !readers.iter().any(|reader| reader.session == session) {
            return Err(Busy("forbidden", "This channel isn't available.", None));
        }
        if let Some(strike) = self.strikes.get_mut(&slot) {
            strike.benched = false;
        }
        if !self.groups.contains_key(channel) {
            // Never break a group in use for another.
            if self.groups.len() >= GROUPS {
                let idle = (self.groups.iter())
                    .min_by_key(|(_, (_, used))| *used)
                    .filter(|(_, (_, used))| now.saturating_duration_since(*used) >= IDLE)
                    .map(|(id, _)| id.clone());
                let Some(idle) = idle else {
                    return Err(Busy(
                        "busy",
                        "Too many encrypted conversations are active. Try again shortly.",
                        None,
                    ));
                };
                if let Some((mut group, _)) = self.groups.remove(&idle) {
                    group.sync(Vec::new(), now, out);
                }
            }
            self.groups.insert(channel.to_owned(), (Rooms::text(), now));
        }
        let (group, used) = self.groups.get_mut(channel).expect("present");
        *used = now;
        group.sync(readers, now, out);
        group.current(channel, session).ok_or(Busy(
            "forbidden",
            "This channel isn't available.",
            None,
        ))
    }

    /// One step of a channel's negotiation from one of its readers.
    pub fn handle(
        &mut self,
        session: &str,
        request: &Value,
        now: Instant,
        out: &mut Vec<Out>,
    ) -> Result<(), Refusal> {
        let channel = request["channelId"].as_str().unwrap_or("");
        let Some((group, _)) = self.groups.get_mut(channel) else {
            return Err(Refusal("stale", "The group has expired."));
        };
        group.handle(session, request, now, out)
    }

    /// The generation of each confirmed group a session is in, by channel:
    /// what a message it seals must name.
    pub fn generations(&self, session: &str) -> HashMap<String, String> {
        (self.groups.iter())
            .filter_map(
                |(channel, (group, _))| match group.current(channel, session)? {
                    (generation, true) => Some((channel.clone(), generation)),
                    _ => None,
                },
            )
            .collect()
    }

    /// A message was sealed for a channel's group: it is in use.
    pub fn touch(&mut self, channel: &str, now: Instant) {
        if let Some((_, used)) = self.groups.get_mut(channel) {
            *used = now;
        }
    }

    /// Brings every group in line with who can read its channel now. A group
    /// nobody reads is forgotten.
    pub fn sync(
        &mut self,
        all: impl Fn(&str) -> Vec<Participant>,
        now: Instant,
        out: &mut Vec<Out>,
    ) {
        let channels: Vec<String> = self.groups.keys().cloned().collect();
        for channel in channels {
            let readers = self.readers(&channel, all(&channel), None, now);
            let gone = readers.is_empty();
            if let Some((group, _)) = self.groups.get_mut(&channel) {
                group.sync(readers, now, out);
            }
            if gone {
                self.groups.remove(&channel);
            }
        }
    }

    /// Moves stalled negotiations on. A group whose retry stalled too is
    /// retired, and those who can be blamed sit out the channel for a while.
    pub fn maintain(&mut self, now: Instant, out: &mut Vec<Out>) {
        let channels: Vec<String> = self.groups.keys().cloned().collect();
        for channel in channels {
            let Some((group, _)) = self.groups.get_mut(&channel) else {
                continue;
            };
            let (missing, unclear) = group.maintain(now, out);
            if missing.is_empty() {
                continue;
            }
            if let Some((mut group, _)) = self.groups.remove(&channel) {
                group.fail_text(now, out);
            }
            for session in missing.iter().filter(|session| !unclear.contains(*session)) {
                self.strike(&channel, session, now);
            }
        }
        self.strikes
            .retain(|_, strike| strike.until + STRIKE_MAX > now);
    }

    /// A session ended: what it was held to goes with it.
    pub fn forget(&mut self, session: &str) {
        let suffix = format!("\n{session}");
        self.strikes.retain(|slot, _| !slot.ends_with(&suffix));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reader(n: u64, channel: &str) -> Participant {
        Participant {
            session: format!("s{n}"),
            device: format!("d{n}"),
            sender: n,
            user: n,
            channel: channel.into(),
            microphone: false,
            screenshare: false,
            bitrate: 0,
            frame_ms: 10,
            audio_mode: "voice".into(),
            signing_key: format!("k{n}"),
        }
    }

    fn told<'a>(out: &'a [Out], session: &str, event: &str) -> Option<&'a Value> {
        out.iter().find_map(|item| match item {
            Out::Tell(to, record) if to == session && record["event"] == event => Some(record),
            _ => None,
        })
    }

    #[test]
    fn readers_agree_a_group_and_are_told_when_it_is_ready() {
        let mut texts = Texts::default();
        let now = Instant::now();
        let all = || vec![reader(1, "c"), reader(2, "c")];
        let mut out = Vec::new();
        let (generation, ready) = texts.prepare("c", "s1", all(), now, &mut out).ok().unwrap();
        assert!(!ready && told(&out, "s2", "text.roster").is_some());
        assert!(texts.generations("s1").is_empty());
        // Someone who cannot read the channel is refused.
        assert_eq!(
            texts
                .prepare("c", "s3", all(), now, &mut out)
                .err()
                .map(|b| b.0),
            Some("forbidden")
        );
        let ask = |texts: &mut Texts, session: &str, op: &str, extra: Value, out: &mut Vec<Out>| {
            let mut request = json!({"op":op,"channelId":"c","generation":generation});
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            texts.handle(session, &request, now, out)
        };
        let mut out = Vec::new();
        ask(
            &mut texts,
            "s1",
            "text.package",
            json!({"package":null}),
            &mut out,
        )
        .unwrap();
        ask(
            &mut texts,
            "s2",
            "text.package",
            json!({"package":"AAAA"}),
            &mut out,
        )
        .unwrap();
        assert!(told(&out, "s1", "text.packages").is_some());
        ask(
            &mut texts,
            "s1",
            "text.welcome",
            json!({"welcome":"AAAA"}),
            &mut out,
        )
        .unwrap();
        assert!(told(&out, "s2", "text.welcome").is_some());
        let confirmation = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        ask(
            &mut texts,
            "s1",
            "text.confirm",
            json!({"confirmation":confirmation}),
            &mut out,
        )
        .unwrap();
        ask(
            &mut texts,
            "s2",
            "text.confirm",
            json!({"confirmation":confirmation}),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            told(&out, "s2", "text.ready").unwrap()["generation"],
            generation.as_str()
        );
        assert_eq!(texts.generations("s2").get("c"), Some(&generation));
        // A voice request is not part of a text group.
        assert!(ask(&mut texts, "s1", "voice.confirm", json!({}), &mut out).is_err());
        // A reader who leaves ends the generation for those who stay.
        let mut out = Vec::new();
        texts.sync(|_| vec![reader(1, "c")], now, &mut out);
        assert_eq!(
            told(&out, "s1", "text.expired").unwrap()["generation"],
            generation.as_str()
        );
        assert!(texts.generations("s1").is_empty());
    }

    #[test]
    fn a_reader_that_stalls_a_group_twice_sits_out_and_the_rest_start_again() {
        let mut texts = Texts::default();
        let now = Instant::now();
        let all = || vec![reader(1, "c"), reader(2, "c")];
        let mut out = Vec::new();
        let (generation, _) = texts.prepare("c", "s1", all(), now, &mut out).ok().unwrap();
        let package =
            json!({"op":"text.package","channelId":"c","generation":generation,"package":null});
        texts.handle("s1", &package, now, &mut out).unwrap();
        // The first deadline starts the negotiation again; the second retires the group.
        let mut out = Vec::new();
        texts.maintain(now + Duration::from_secs(9), &mut out);
        assert!(
            told(&out, "s2", "text.roster").is_some() && told(&out, "s2", "text.failed").is_none()
        );
        let mut out = Vec::new();
        texts.maintain(now + Duration::from_secs(18), &mut out);
        assert!(told(&out, "s1", "text.failed").is_some());
        // Neither sent a package in the retry, so both wait before asking again.
        let later = now + Duration::from_secs(19);
        let refused = texts
            .prepare("c", "s2", all(), later, &mut out)
            .err()
            .unwrap();
        assert_eq!((refused.0, refused.2.is_some()), ("busy", true));
        // After the wait the device is let back in, with the other still out.
        let mut out = Vec::new();
        let after = now + Duration::from_secs(60);
        assert!(texts.prepare("c", "s2", all(), after, &mut out).is_ok());
        assert!(
            told(&out, "s1", "text.roster").is_none() && told(&out, "s2", "text.roster").is_some()
        );
    }
}
