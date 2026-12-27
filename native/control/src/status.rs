//! Per-device Protocol 2 presence state. It cannot grant media or
//! change a moderation flag, role, membership or identity.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashSet, time::Instant};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    #[serde(default)]
    muted: bool,
    #[serde(default)]
    deafened: bool,
    away: Option<bool>,
    #[serde(default)]
    away_message: String,
    /// Kept by the session, which knows the channel (see recording.rs).
    recording: Option<bool>,
}

/// The most characters of an away message or a custom status, and of its
/// emoji, in UTF-16 units.
const TEXT: usize = 80;
const EMOJI: usize = 64;
/// How far ahead a custom status may end, in milliseconds.
const AHEAD: i64 = 7 * 24 * 3_600_000;

/// Without control characters other than tabs and line breaks, trimmed.
fn clean(text: &str) -> String {
    let kept: String = (text.chars())
        .filter(|c| *c >= ' ' || matches!(c, '\t' | '\n' | '\r'))
        .collect();
    kept.trim().to_owned()
}

/// A custom status (feature `member.status`).
#[derive(Clone, Debug, PartialEq)]
struct Custom {
    text: String,
    emoji: Option<String>,
    /// When it ends, in ms since the epoch.
    until: Option<i64>,
}

impl Custom {
    /// The status asked for, or None for none: null, one with neither text
    /// nor emoji, and one already over (its time may pass on the way here,
    /// which is no reason to refuse the mute sent with it). Whether `:name:`
    /// is an emoji this server has is asked when it is shown: apps send one
    /// status to every server, and emoji come and go.
    fn read(value: &Value, now: i64) -> Result<Option<Self>, &'static str> {
        if value.is_null() {
            return Ok(None);
        }
        let text = value["text"].as_str().map(clean);
        let text = text.ok_or("A status has text, or is null for none.")?;
        if text.encode_utf16().count() > TEXT {
            return Err("A status can be up to 80 characters.");
        }
        let emoji = match &value["emoji"] {
            Value::Null => None,
            Value::String(emoji) => Some(emoji.trim()).filter(|emoji| !emoji.is_empty()),
            _ => return Err("That is not an emoji."),
        };
        if emoji.is_some_and(|emoji| {
            emoji.encode_utf16().count() > EMOJI
                || !(crate::messages::custom_emoji(emoji).is_some()
                    || crate::messages::standard_emoji(emoji))
        }) {
            return Err("That is not an emoji.");
        }
        let until = match &value["until"] {
            Value::Null => None,
            until => Some(
                crate::structure::whole(until, 0, now + AHEAD, "It")
                    .map_err(|_| "A status can last up to 7 days.")?,
            ),
        };
        let status = Self {
            text,
            emoji: emoji.map(str::to_owned),
            until,
        };
        let shown = !(status.text.is_empty() && status.emoji.is_none()) && !status.over(now);
        Ok(shown.then_some(status))
    }

    fn over(&self, now: i64) -> bool {
        self.until.is_some_and(|until| until <= now)
    }
}

#[derive(Default)]
pub(super) struct State {
    pub muted: bool,
    pub deafened: bool,
    pub away: bool,
    pub message: String,
    status: Option<Custom>,
    pub active: Option<Instant>,
    /// Whether this device has sent `activity` since it registered: only
    /// then is it moved to the AFK channel when idle.
    pub reports: bool,
    credit: f64,
    tick: Option<Instant>,
}

impl State {
    fn admit(&mut self, now: Instant) -> bool {
        self.credit = self.tick.replace(now).map_or(60., |t| {
            (self.credit + now.saturating_duration_since(t).as_secs_f64() * 20.).min(60.)
        });
        if self.credit < 1. {
            return false;
        }
        self.credit -= 1.;
        true
    }

    /// Whether a request may be handled now. None for one without a usable
    /// id, which ends the session; a refusal when it is over its allowance.
    pub fn admitted(&mut self, record: &Value) -> Option<Result<(), Value>> {
        let re = &record["id"];
        if !re.is_u64() && !re.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128) {
            return None;
        }
        if !self.admit(Instant::now()) {
            return Some(Err(
                json!({"re":re,"ok":false,"error":"busy","message":"Too many requests. Slow down.","retryAfter":1}),
            ));
        }
        Some(Ok(()))
    }

    /// The custom status to show at `now` (ms), as `presence` gives it.
    /// `emojis` names the server's own: one that is not there is left out,
    /// and the status with it when it has no text.
    pub fn shown(&self, now: i64, emojis: &HashSet<String>) -> Option<Value> {
        let status = self.status.as_ref().filter(|status| !status.over(now))?;
        let emoji = status.emoji.as_ref().filter(|emoji| {
            crate::messages::custom_emoji(emoji).is_none_or(|name| emojis.contains(name))
        });
        if status.text.is_empty() && emoji.is_none() {
            return None;
        }
        let mut shown = json!({"text":status.text});
        if let Some(emoji) = emoji {
            shown["emoji"] = emoji.as_str().into();
        }
        if let Some(until) = status.until {
            shown["until"] = until.into();
        }
        Some(shown)
    }

    /// Drops a custom status whose time has passed. True when there was one.
    pub fn expire(&mut self, now: i64) -> bool {
        self.status.take_if(|status| status.over(now)).is_some()
    }

    /// Answers `activity` and `voice.state`. `veto` is why the session refuses
    /// what a `voice.state` asks of it (to record); nothing is kept then.
    /// `timeout` is when this person's time-out ends (ms), if they have one:
    /// until then they may clear their status or leave it, but not set one.
    pub fn handle(
        &mut self,
        record: &Value,
        veto: Option<Value>,
        timeout: Option<i64>,
    ) -> Option<Value> {
        let re = &record["id"];
        if !matches!(record["op"].as_str(), Some("activity" | "voice.state")) {
            return None;
        }
        if let Err(refusal) = self.admitted(record)? {
            return Some(refusal);
        }
        let now = Instant::now();
        match record["op"].as_str()? {
            "activity" => {
                self.active = Some(now);
                self.reports = true;
            }
            "voice.state" => {
                let invalid = || json!({"re":re,"ok":false,"error":"invalid","message":"Invalid voice state."});
                let Ok(state) = Request::deserialize(record) else {
                    return Some(invalid());
                };
                // Every part is read before any is kept. Left out (as by
                // older apps), `status` stays as it was.
                let at = crate::admin::now();
                let status = match record.get("status") {
                    None => None,
                    Some(value) => match Custom::read(value, at) {
                        Ok(status) => Some(status),
                        Err(message) => {
                            return Some(
                                json!({"re":re,"ok":false,"error":"invalid","message":message}),
                            );
                        }
                    },
                };
                if let Some(Some(_)) = &status
                    && let Some(until) = timeout.filter(|until| *until > at)
                {
                    return Some(
                        json!({"re":re,"ok":false,"error":"timed_out","message":"You are timed out and can't set a status for now.",
                        "timeoutUntil":until,"retryAfter":until - at}),
                    );
                }
                if state.recording == Some(true) && veto.is_some() {
                    return veto;
                }
                if let Some(away) = state.away {
                    let message = match away {
                        true => clean(&state.away_message),
                        false => String::new(),
                    };
                    if message.encode_utf16().count() > TEXT {
                        return Some(invalid());
                    }
                    self.message = message;
                    self.away = away;
                }
                if let Some(status) = status {
                    self.status = status;
                }
                self.muted = state.muted;
                self.deafened = state.deafened;
            }
            _ => return None,
        }
        Some(json!({"re":re,"ok":true}))
    }
}

#[test]
fn bounded_and_atomic() {
    let mut state = State::default();
    let now = Instant::now();
    for _ in 0..60 {
        assert!(state.admit(now));
    }
    assert!(!state.admit(now));
    assert!(state.admit(now + std::time::Duration::from_millis(50)));
    let mut state = State::default();
    let mut request =
        json!({"id":1,"op":"voice.state","away":true,"awayMessage":" 🦀 ","muted":true});
    assert_eq!(state.handle(&request, None, None).unwrap()["ok"], true);
    request["awayMessage"] = Value::String("🦀".repeat(41));
    request["muted"] = Value::Bool(false);
    assert_eq!(
        state.handle(&request, None, None).unwrap()["error"],
        "invalid"
    );
    assert!(state.muted);
    assert_eq!(state.message, "🦀");
    assert!(
        state
            .handle(&json!({"id":2,"op":"channel.join"}), None, None)
            .is_none()
    );
}

#[test]
fn a_status_is_checked_kept_and_dropped_when_it_ends() {
    let now = crate::admin::now();
    let emojis = HashSet::from(["pog_champ".to_owned()]);
    let mut state = State::default();
    let mut set = |status: Value| {
        // Each request asks for a mute as well, refused or kept with it.
        state.credit = 0.;
        state.tick = None;
        state.muted = false;
        let reply = state
            .handle(
                &json!({"id":1,"op":"voice.state","muted":true,"status":status}),
                None,
                None,
            )
            .unwrap();
        assert_eq!(reply["ok"], state.muted);
        match reply["ok"] == true {
            true => Ok(state.shown(now, &emojis)),
            false => Err(reply["error"].clone()),
        }
    };
    let ends = now + 60_000;
    assert_eq!(
        set(json!({"text":" In a\u{7} game ","emoji":"\u{1f3ae}","until":ends})),
        Ok(Some(
            json!({"text":"In a game","emoji":"\u{1f3ae}","until":ends})
        ))
    );
    // Only what was given is there; an emoji alone is enough.
    assert_eq!(
        set(json!({"text":"Hi","emoji":null})),
        Ok(Some(json!({"text":"Hi"})))
    );
    assert_eq!(
        set(json!({"text":"","emoji":":pog_champ:"})),
        Ok(Some(json!({"text":"","emoji":":pog_champ:"})))
    );
    assert!(set(json!({"text":"\u{1f980}".repeat(40),"until":now + AHEAD})).is_ok());
    for bad in [
        json!({"text":"\u{1f980}".repeat(41)}),
        json!({"emoji":"\u{1f3ae}"}),
        json!({"text":5}),
        json!("Hi"),
        json!([]),
        json!({"text":"Hi","emoji":"ok"}),
        json!({"text":"Hi","emoji":":No Such:"}),
        json!({"text":"Hi","emoji":"\u{1f3ae}".repeat(33)}),
        json!({"text":"Hi","emoji":1}),
        json!({"text":"Hi","until":now + AHEAD + 60_000}),
        json!({"text":"Hi","until":"soon"}),
        json!({"text":"Hi","until":-1}),
    ] {
        assert_eq!(set(bad.clone()), Err(json!("invalid")), "{bad}");
    }
    // Nothing to show, or already over, is no status.
    for none in [
        Value::Null,
        json!({"text":" "}),
        json!({"text":"Hi","until":now - 1}),
    ] {
        set(json!({"text":"Hi"})).unwrap();
        assert_eq!(set(none.clone()), Ok(None), "{none}");
    }
    // Kept by a voice.state that does not mention it, whatever `away` does.
    set(json!({"text":"Hi","until":ends})).unwrap();
    for record in [
        json!({"id":2,"op":"voice.state"}),
        json!({"id":3,"op":"voice.state","away":true,"awayMessage":"Out"}),
        json!({"id":4,"op":"voice.state","away":false}),
    ] {
        assert_eq!(state.handle(&record, None, None).unwrap()["ok"], true);
        assert!(state.shown(now, &emojis).is_some());
    }
    // Hidden from the moment it ends, and dropped once.
    assert!(state.shown(ends - 1, &emojis).is_some() && !state.expire(ends - 1));
    assert!(state.shown(ends, &emojis).is_none());
    assert!(state.expire(ends) && !state.expire(ends));
}

#[test]
fn a_refused_recording_changes_nothing_beside_it() {
    let mut state = State::default();
    let veto = || Some(json!({"ok":false,"error":"forbidden"}));
    let ask = json!({"id":1,"op":"voice.state","muted":true,"away":true,"recording":true});
    assert_eq!(
        state.handle(&ask, veto(), None).unwrap()["error"],
        "forbidden"
    );
    assert!(!state.muted && !state.away);
    // Only true or false; left out or false, the veto does not matter.
    let odd = json!({"id":2,"op":"voice.state","muted":true,"recording":"yes"});
    assert_eq!(state.handle(&odd, None, None).unwrap()["error"], "invalid");
    assert!(!state.muted);
    let stop = json!({"id":3,"op":"voice.state","muted":true,"recording":false});
    assert_eq!(state.handle(&stop, veto(), None).unwrap()["ok"], true);
    assert!(state.muted);
    assert_eq!(state.handle(&ask, None, None).unwrap()["ok"], true);
    assert!(state.away);
}

#[test]
fn someone_timed_out_can_clear_a_status_but_not_set_one() {
    let emojis = HashSet::new();
    let mut state = State::default();
    let until = crate::admin::now() + 60_000;
    let hi = json!({"id":1,"op":"voice.state","muted":true,"status":{"text":"Hi"}});
    let refused = state.handle(&hi, None, Some(until)).unwrap();
    assert_eq!(refused["error"], "timed_out");
    assert_eq!(refused["timeoutUntil"], until);
    let wait = refused["retryAfter"].as_i64().unwrap();
    assert!((1..=60_000).contains(&wait));
    // Refused whole, as for any other part of it.
    assert!(!state.muted && state.shown(until, &emojis).is_none());
    // One that is over refuses nothing.
    let past = Some(crate::admin::now() - 1);
    assert_eq!(state.handle(&hi, None, past).unwrap()["ok"], true);
    // One set before stays, beside a mute and an away message.
    let mute = json!({"id":2,"op":"voice.state","muted":false,"away":true});
    assert_eq!(state.handle(&mute, None, Some(until)).unwrap()["ok"], true);
    assert!(!state.muted && state.away && state.shown(until, &emojis).is_some());
    let clear = json!({"id":3,"op":"voice.state","status":null});
    assert_eq!(state.handle(&clear, None, Some(until)).unwrap()["ok"], true);
    assert!(state.shown(until, &emojis).is_none());
}

#[test]
fn an_emoji_the_server_does_not_have_is_left_out() {
    let now = crate::admin::now();
    let (none, some) = (HashSet::new(), HashSet::from(["gg".to_owned()]));
    let mut state = State::default();
    let mut set = |status: Value| {
        let record = json!({"id":1,"op":"voice.state","status":status});
        assert_eq!(state.handle(&record, None, None).unwrap()["ok"], true);
        (state.shown(now, &none), state.shown(now, &some))
    };
    // It is there again once the server has one of that name.
    assert_eq!(
        set(json!({"text":"Hi","emoji":":gg:"})),
        (
            Some(json!({"text":"Hi"})),
            Some(json!({"text":"Hi","emoji":":gg:"}))
        )
    );
    // Nothing is left of an emoji alone.
    assert_eq!(
        set(json!({"text":"","emoji":":gg:"})),
        (None, Some(json!({"text":"","emoji":":gg:"})))
    );
    let game = Some(json!({"text":"","emoji":"\u{1f3ae}"}));
    assert_eq!(
        set(json!({"text":"","emoji":"\u{1f3ae}"})),
        (game.clone(), game)
    );
}
