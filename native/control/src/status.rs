//! Per-device Protocol 2 presence state. It cannot grant media or
//! change a moderation flag, role, membership or identity.
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Instant;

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
}

#[derive(Default)]
pub(super) struct State {
    pub muted: bool,
    pub deafened: bool,
    pub away: bool,
    pub message: String,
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

    pub fn handle(&mut self, record: &Value) -> Option<Value> {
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
                if let Some(away) = state.away {
                    let clean: String = state
                        .away_message
                        .chars()
                        .filter(|c| *c >= ' ' || matches!(c, '\t' | '\n' | '\r'))
                        .collect();
                    let message = if away { clean.trim() } else { "" };
                    if message.encode_utf16().count() > 80 {
                        return Some(invalid());
                    }
                    self.message = message.to_owned();
                    self.away = away;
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
    assert_eq!(state.handle(&request).unwrap()["ok"], true);
    request["awayMessage"] = Value::String("🦀".repeat(41));
    request["muted"] = Value::Bool(false);
    assert_eq!(state.handle(&request).unwrap()["error"], "invalid");
    assert!(state.muted);
    assert_eq!(state.message, "🦀");
    assert!(state.handle(&json!({"id":2,"op":"channel.join"})).is_none());
}
