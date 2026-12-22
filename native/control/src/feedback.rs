//! Screen share feedback (feature `share.feedback`): viewers ask a sharer
//! for a keyframe after a loss (`share.keyframe`) and say how the share
//! arrives (`share.report`); the sharer hears both, paced, so it can
//! recover the picture and adapt. Kept in memory only.
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// A sharer is asked for a keyframe at most this often; requests in
/// between are merged into one sent when the gap ends.
pub const KEYFRAME_GAP: Duration = Duration::from_millis(200);
/// Keyframe requests one viewing session may make a second (and at once).
pub const KEYFRAMES_PER_SECOND: f64 = 4.;
/// Reports one viewing session may make a second (and at once).
pub const REPORTS_PER_SECOND: f64 = 2.;
/// The most viewers listed in one `share.reports`, worst first.
pub const VIEWERS_LISTED: usize = 64;

/// A token bucket holding at most a second of its rate.
struct Bucket {
    credit: f64,
    at: Instant,
}

impl Bucket {
    fn new(rate: f64, now: Instant) -> Self {
        Self {
            credit: rate,
            at: now,
        }
    }
    fn take(&mut self, rate: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.credit = (self.credit + elapsed * rate).min(rate);
        self.at = now;
        if self.credit < 1. {
            return false;
        }
        self.credit -= 1.;
        true
    }
}

/// One viewer's figures for a share since the last `share.reports`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub received: u32,
    pub lost: u32,
    pub late_ms: u32,
    pub fps: u32,
}

impl Report {
    /// The figures in a `share.report`, each a whole number clamped to a
    /// sensible range; anything not a non-negative number counts as 0.
    pub fn parse(record: &Value) -> Self {
        let field = |name: &str, max: u32| {
            record[name]
                .as_f64()
                .filter(|n| n.is_finite() && *n > 0.)
                .map_or(0, |n| n.round().min(f64::from(max)) as u32)
        };
        Self {
            received: field("received", 1_000_000),
            lost: field("lost", 1_000_000),
            late_ms: field("lateMs", 60_000),
            fps: field("fps", 240),
        }
    }

    /// Counts add up; delay and frame rate are the latest said.
    fn merge(&mut self, next: Self) {
        self.received = self.received.saturating_add(next.received).min(1_000_000);
        self.lost = self.lost.saturating_add(next.lost).min(1_000_000);
        self.late_ms = next.late_ms;
        self.fps = next.fps;
    }

    fn loss(&self) -> f64 {
        match u64::from(self.received) + u64::from(self.lost) {
            0 => 0.,
            all => f64::from(self.lost) / all as f64,
        }
    }
}

#[derive(Default)]
struct Keyframes {
    last: Option<Instant>,
    /// A request held back by the gap: who asked, and the sessions to tell.
    pending: Option<(u64, Vec<String>)>,
}

struct Reports {
    /// The channel the sharer is in, where the reports came from.
    channel: String,
    viewers: HashMap<u64, Report>,
}

/// A record for some sessions.
#[derive(Debug, PartialEq)]
pub struct Delivery {
    pub sessions: Vec<String>,
    pub record: Value,
}

#[derive(Default)]
pub struct Feedback {
    /// Each viewing session's keyframe and report allowances.
    budgets: HashMap<String, (Bucket, Bucket)>,
    /// By the sharer's user id.
    keyframes: HashMap<u64, Keyframes>,
    /// By the sharer's user id.
    reports: HashMap<u64, Reports>,
}

impl Feedback {
    fn budget(&mut self, session: &str, now: Instant) -> &mut (Bucket, Bucket) {
        self.budgets.entry(session.to_owned()).or_insert_with(|| {
            (
                Bucket::new(KEYFRAMES_PER_SECOND, now),
                Bucket::new(REPORTS_PER_SECOND, now),
            )
        })
    }

    /// `viewer` (on `session`) asks `sharer` for a keyframe, to be told on
    /// `to`. The delivery to send now, if any: none when over the viewer's
    /// allowance (dropped) or within the gap (held, see `due`).
    pub fn keyframe(
        &mut self,
        session: &str,
        viewer: u64,
        sharer: u64,
        to: Vec<String>,
        now: Instant,
    ) -> Option<Delivery> {
        if !self.budget(session, now).0.take(KEYFRAMES_PER_SECOND, now) {
            return None;
        }
        let state = self.keyframes.entry(sharer).or_default();
        if state
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= KEYFRAME_GAP)
        {
            state.last = Some(now);
            state.pending = None;
            return Some(Delivery {
                sessions: to,
                record: json!({"event":"share.keyframe","from":viewer}),
            });
        }
        state.pending.get_or_insert((viewer, to));
        None
    }

    /// Held keyframe requests whose gap has ended.
    pub fn due(&mut self, now: Instant) -> Vec<Delivery> {
        let mut out = Vec::new();
        for state in self.keyframes.values_mut() {
            let ready = state
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= KEYFRAME_GAP);
            if ready && let Some((viewer, sessions)) = state.pending.take() {
                state.last = Some(now);
                out.push(Delivery {
                    sessions,
                    record: json!({"event":"share.keyframe","from":viewer}),
                });
            }
        }
        // Sharers not asked lately are forgotten.
        self.keyframes.retain(|_, s| {
            s.pending.is_some()
                || s.last
                    .is_some_and(|last| now.saturating_duration_since(last) < KEYFRAME_GAP)
        });
        out
    }

    /// `viewer` (on `session`, in `channel`) reports on `sharer`'s share.
    /// False when over the viewer's allowance: the report is dropped.
    pub fn report(
        &mut self,
        session: &str,
        viewer: u64,
        sharer: u64,
        channel: &str,
        report: Report,
        now: Instant,
    ) -> bool {
        if !self.budget(session, now).1.take(REPORTS_PER_SECOND, now) {
            return false;
        }
        let reports = self.reports.entry(sharer).or_insert_with(|| Reports {
            channel: channel.to_owned(),
            viewers: HashMap::new(),
        });
        if reports.channel != channel {
            // The sharer moved: what came from the old channel is stale.
            reports.channel = channel.to_owned();
            reports.viewers.clear();
        }
        reports.viewers.entry(viewer).or_default().merge(report);
        true
    }

    /// Every `share.reports` owed, by sharer and the channel the reports
    /// came from, and the figures start again. `dropped` is what the relay
    /// did not queue, by viewer and sharer.
    pub fn reports(&mut self, dropped: &HashMap<(u64, u64), u32>) -> Vec<(u64, String, Value)> {
        let mut out: Vec<(u64, String, Value)> = (self.reports.drain())
            .filter(|(_, r)| !r.viewers.is_empty())
            .map(|(sharer, r)| {
                let mut viewers: Vec<(u64, Report, u32)> = (r.viewers.into_iter())
                    .map(|(viewer, report)| {
                        let lost = dropped.get(&(viewer, sharer)).copied().unwrap_or(0);
                        (viewer, report, lost)
                    })
                    .collect();
                viewers.sort_by(|a, b| {
                    (b.1.loss().total_cmp(&a.1.loss()))
                        .then(b.1.lost.cmp(&a.1.lost))
                        .then(b.2.cmp(&a.2))
                        .then(a.0.cmp(&b.0))
                });
                viewers.truncate(VIEWERS_LISTED);
                let list: Vec<Value> = (viewers.into_iter())
                    .map(|(viewer, r, dropped)| {
                        json!({"userId":viewer,"received":r.received,"lost":r.lost,
                            "lateMs":r.late_ms,"fps":r.fps,"dropped":dropped})
                    })
                    .collect();
                (
                    sharer,
                    r.channel,
                    json!({"event":"share.reports","viewers":list}),
                )
            })
            .collect();
        out.sort_by_key(|(sharer, ..)| *sharer);
        out
    }

    /// Forgets the allowances of sessions that ended.
    pub fn forget(&mut self, live: impl Fn(&str) -> bool) {
        self.budgets.retain(|session, _| live(session));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANA: u64 = 1;
    const BEN: u64 = 2;
    const CY: u64 = 3;

    fn to() -> Vec<String> {
        vec!["ana-session".into()]
    }

    #[test]
    fn keyframe_requests_are_merged_within_the_gap() {
        let mut f = Feedback::default();
        let t0 = Instant::now();
        let first = f.keyframe("ben", BEN, ANA, to(), t0).unwrap();
        assert_eq!(first.record, json!({"event":"share.keyframe","from":BEN}));
        assert_eq!(first.sessions, to());
        // Within 200 ms: held, and only one is sent when the gap ends.
        let ms = |n| t0 + Duration::from_millis(n);
        assert!(f.keyframe("cy", CY, ANA, to(), ms(50)).is_none());
        assert!(f.keyframe("ben", BEN, ANA, to(), ms(100)).is_none());
        assert!(f.due(ms(150)).is_empty());
        let held = f.due(ms(200));
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].record["from"], CY);
        assert!(f.due(ms(400)).is_empty());
        // Another sharer is paced on its own.
        assert!(f.keyframe("cy", CY, BEN, to(), ms(210)).is_some());
        // After the gap a request goes at once.
        assert!(f.keyframe("ben", BEN, ANA, to(), ms(450)).is_some());
        // Forgotten once quiet.
        f.due(ms(2_000));
        assert!(f.keyframes.is_empty());
    }

    #[test]
    fn a_viewer_may_ask_four_times_a_second() {
        let mut f = Feedback::default();
        let t0 = Instant::now();
        // Spread over sharers so the gap does not hide the allowance.
        let accepted = (0..10)
            .filter(|i| f.keyframe("ben", BEN, 100 + i, to(), t0).is_some())
            .count();
        assert_eq!(accepted, 4);
        // A quarter second later there is room for one more.
        let later = t0 + Duration::from_millis(250);
        assert!(f.keyframe("ben", BEN, 200, to(), later).is_some());
        assert!(f.keyframe("ben", BEN, 201, to(), later).is_none());
        // Another viewer has an allowance of its own.
        assert!(f.keyframe("cy", CY, 202, to(), later).is_some());
    }

    #[test]
    fn reports_are_clamped_and_limited_to_two_a_second() {
        let parsed = Report::parse(&json!({"received":12.6,"lost":-3,"lateMs":1e12,"fps":"60"}));
        assert_eq!(
            parsed,
            Report {
                received: 13,
                lost: 0,
                late_ms: 60_000,
                fps: 0
            }
        );
        assert_eq!(Report::parse(&json!({"fps":1000})).fps, 240);
        let mut f = Feedback::default();
        let t0 = Instant::now();
        let r = Report::default();
        assert!(f.report("ben", BEN, ANA, "lobby", r, t0));
        assert!(f.report("ben", BEN, ANA, "lobby", r, t0));
        assert!(!f.report("ben", BEN, ANA, "lobby", r, t0));
        assert!(f.report("ben", BEN, ANA, "lobby", r, t0 + Duration::from_millis(500)));
        f.forget(|s| s != "ben");
        assert!(f.budgets.is_empty());
    }

    #[test]
    fn reports_are_aggregated_worst_first_with_the_relays_drops() {
        let mut f = Feedback::default();
        let t0 = Instant::now();
        let report = |received, lost, late_ms, fps| Report {
            received,
            lost,
            late_ms,
            fps,
        };
        f.report("ben", BEN, ANA, "lobby", report(90, 10, 40, 30), t0);
        f.report("ben", BEN, ANA, "lobby", report(95, 5, 20, 28), t0);
        f.report("cy", CY, ANA, "lobby", report(50, 50, 300, 10), t0);
        f.report("ana", ANA, CY, "lobby", report(10, 0, 0, 60), t0);
        let dropped = HashMap::from([((BEN, ANA), 7), ((CY, BEN), 99)]);
        let out = f.reports(&dropped);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, ANA);
        assert_eq!(out[0].1, "lobby");
        assert_eq!(
            out[0].2,
            json!({"event":"share.reports","viewers":[
                {"userId":CY,"received":50,"lost":50,"lateMs":300,"fps":10,"dropped":0},
                {"userId":BEN,"received":185,"lost":15,"lateMs":20,"fps":28,"dropped":7}]})
        );
        assert_eq!(out[1].2["viewers"][0]["userId"], ANA);
        // Nothing reported since: nothing is sent.
        assert!(f.reports(&dropped).is_empty());
    }

    #[test]
    fn reports_list_at_most_64_viewers() {
        let mut f = Feedback::default();
        let t0 = Instant::now();
        for viewer in 10..110u64 {
            let r = Report {
                received: 100,
                lost: viewer as u32,
                ..Default::default()
            };
            f.report(&format!("s{viewer}"), viewer, ANA, "lobby", r, t0);
        }
        let out = f.reports(&HashMap::new());
        let list = out[0].2["viewers"].as_array().unwrap();
        assert_eq!(list.len(), VIEWERS_LISTED);
        assert_eq!(list[0]["userId"], 109);
        assert_eq!(list[63]["userId"], 46);
    }

    #[test]
    fn a_sharer_who_moves_starts_afresh() {
        let mut f = Feedback::default();
        let t0 = Instant::now();
        let r = Report {
            received: 1,
            ..Default::default()
        };
        f.report("ben", BEN, ANA, "lobby", r, t0);
        f.report("cy", CY, ANA, "studio", r, t0);
        let out = f.reports(&HashMap::new());
        assert_eq!(out[0].1, "studio");
        assert_eq!(out[0].2["viewers"].as_array().unwrap().len(), 1);
    }
}
