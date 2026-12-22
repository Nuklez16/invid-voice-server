//! The AFK channel (feature `channel.afk`): one voice channel where nobody
//! talks or shares, and where members whose every device has sat idle past
//! the limit are moved. Kept as two settings, `afkChannel` (a channel id, or
//! empty for none) and `afkMinutes`, beside the shared legacy schema.
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use std::time::Duration;

/// The timeout when none is set, and the range a timeout may take.
pub(crate) const DEFAULT_MINUTES: u32 = 15;
pub(crate) const MIN_MINUTES: i64 = 1;
pub(crate) const MAX_MINUTES: i64 = 240;

/// Who moves people there, as the audit log and the events name it.
pub(crate) const ACTOR: &str = "AFK timeout";

/// The AFK channel and its timeout in minutes, if there is one.
pub(crate) fn current(db: &Connection) -> rusqlite::Result<Option<(String, u32)>> {
    let read = |key: &str| -> rusqlite::Result<Option<String>> {
        db.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()
    };
    let Some(channel) = read("afkChannel")?.filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    Ok(Some((channel, minutes(read("afkMinutes")?.as_deref()))))
}

pub(crate) const NOT_VOICE: &str = "Only a voice channel can be the AFK channel.";
pub(crate) const NOT_DEFAULT: &str =
    "The default channel can't be the AFK channel; everyone lands there when they connect.";
pub(crate) const NO_PASSWORD: &str =
    "A channel with a password can't be the AFK channel. Remove its password first.";

/// Why channel `id` can't be the AFK channel as it stands, if it can't:
/// a code and the sentence shown.
pub(crate) fn refusal(
    db: &Connection,
    id: &str,
) -> rusqlite::Result<Option<(&'static str, String)>> {
    let found: Option<(String, bool, bool)> = db
        .query_row(
            "SELECT kind,is_default,EXISTS(SELECT 1 FROM settings WHERE key='channelPassword.' || channels.id AND value<>'') FROM channels WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(match found {
        None => Some(("not_found", "That channel no longer exists.".into())),
        Some((kind, ..)) if kind != "voice" => Some(("invalid", NOT_VOICE.into())),
        Some((_, true, _)) => Some(("invalid", NOT_DEFAULT.into())),
        Some((_, _, true)) => Some(("invalid", NO_PASSWORD.into())),
        Some(_) => None,
    })
}

/// A stored timeout, or the default when it is missing or unreadable.
pub(crate) fn minutes(stored: Option<&str>) -> u32 {
    stored
        .and_then(|text| text.parse::<i64>().ok())
        .filter(|n| (MIN_MINUTES..=MAX_MINUTES).contains(n))
        .map_or(DEFAULT_MINUTES, |n| n as u32)
}

/// Marks a channel as apps are told of it: `isAfk` and `afkMinutes` on the
/// AFK channel only.
pub(crate) fn mark(channel: &mut Value, afk: Option<&(String, u32)>) {
    if let Some((id, minutes)) = afk
        && channel["id"].as_str() == Some(id.as_str())
    {
        channel["isAfk"] = json!(true);
        channel["afkMinutes"] = json!(minutes);
    }
}

/// How long a "minute" of the timeout is. Debug builds take
/// `INVID_TEST_AFK_UNIT_MS` for tests.
pub(crate) fn minute() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = test_unit() {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(60)
}

/// How often idle members are looked for.
pub(crate) fn every() -> Duration {
    #[cfg(debug_assertions)]
    if test_unit().is_some() {
        return Duration::ZERO;
    }
    Duration::from_secs(15)
}

#[cfg(debug_assertions)]
fn test_unit() -> Option<u64> {
    std::env::var("INVID_TEST_AFK_UNIT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|ms| *ms > 0)
}

/// One registered device of a member, as the sweep sees it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Device {
    /// Since its last activity (or since it registered).
    pub idle: Duration,
    /// Whether it has sent `activity` since it registered. Apps that never
    /// report activity would otherwise look idle the whole time.
    pub reports: bool,
}

/// One member, as the sweep sees them.
#[derive(Debug)]
pub(crate) struct Member<'a> {
    /// The voice channel they are in, if any.
    pub channel: Option<&'a str>,
    pub devices: &'a [Device],
    /// Whether they may join the AFK channel.
    pub can_join: bool,
    /// Sharing a screen others watch, or in a channel where watch together plays.
    pub busy: bool,
}

/// Whether a member is moved to the AFK channel `afk` after `limit` idle.
pub(crate) fn due(member: &Member<'_>, afk: &str, limit: Duration) -> bool {
    member.channel.is_some_and(|channel| channel != afk)
        && member.can_join
        && !member.busy
        && member.devices.iter().any(|d| d.reports)
        && member.devices.iter().all(|d| d.idle >= limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AFK: &str = "ch_afk";
    const LIMIT: Duration = Duration::from_secs(600);

    fn idle(secs: u64, reports: bool) -> Device {
        Device {
            idle: Duration::from_secs(secs),
            reports,
        }
    }

    fn member<'a>(channel: Option<&'a str>, devices: &'a [Device]) -> Member<'a> {
        Member {
            channel,
            devices,
            can_join: true,
            busy: false,
        }
    }

    #[test]
    fn an_idle_member_who_reports_activity_is_moved() {
        let devices = [idle(600, true)];
        assert!(due(&member(Some("ch_lobby"), &devices), AFK, LIMIT));
        let devices = [idle(599, true)];
        assert!(!due(&member(Some("ch_lobby"), &devices), AFK, LIMIT));
    }

    #[test]
    fn apps_that_never_report_activity_are_never_moved() {
        let devices = [idle(100_000, false)];
        assert!(!due(&member(Some("ch_lobby"), &devices), AFK, LIMIT));
        // One device that reports is enough, once every device is idle.
        let devices = [idle(100_000, false), idle(700, true)];
        assert!(due(&member(Some("ch_lobby"), &devices), AFK, LIMIT));
    }

    #[test]
    fn every_device_must_be_idle() {
        let devices = [idle(700, true), idle(10, false)];
        assert!(!due(&member(Some("ch_lobby"), &devices), AFK, LIMIT));
        let devices = [idle(700, true), idle(10, true)];
        assert!(!due(&member(Some("ch_lobby"), &devices), AFK, LIMIT));
        assert!(!due(&member(Some("ch_lobby"), &[]), AFK, LIMIT));
    }

    #[test]
    fn only_members_elsewhere_in_voice_who_may_go_there_and_are_not_busy() {
        let devices = [idle(700, true)];
        assert!(!due(&member(None, &devices), AFK, LIMIT));
        assert!(!due(&member(Some(AFK), &devices), AFK, LIMIT));
        let mut m = member(Some("ch_lobby"), &devices);
        m.can_join = false;
        assert!(!due(&m, AFK, LIMIT));
        let mut m = member(Some("ch_lobby"), &devices);
        m.busy = true;
        assert!(!due(&m, AFK, LIMIT));
    }

    #[test]
    fn stored_minutes_fall_back_to_the_default() {
        assert_eq!(minutes(Some("30")), 30);
        assert_eq!(minutes(Some("0")), DEFAULT_MINUTES);
        assert_eq!(minutes(Some("241")), DEFAULT_MINUTES);
        assert_eq!(minutes(Some("x")), DEFAULT_MINUTES);
        assert_eq!(minutes(None), DEFAULT_MINUTES);
    }

    #[test]
    fn only_the_afk_channel_is_marked() {
        let afk = (AFK.to_owned(), 20);
        let mut channel = json!({"id":AFK});
        mark(&mut channel, Some(&afk));
        assert_eq!(channel, json!({"id":AFK,"isAfk":true,"afkMinutes":20}));
        let mut other = json!({"id":"ch_lobby"});
        mark(&mut other, Some(&afk));
        mark(&mut other, None);
        assert_eq!(other, json!({"id":"ch_lobby"}));
    }
}
