//! Recording with a notice (feature `voice.record`) and the priority speaker
//! (feature `voice.priority`): flags a device in voice holds, that everyone
//! sees in `presence`. The recording itself is made by the recorder's app;
//! the server decides who may, and that everyone in the channel is told.
use serde_json::{Value, json};

/// What an app declares in `client.caps` when it shows that someone records.
pub(super) const NOTICE: &str = "record.notice";

/// What a device is doing in the channel it was in when it began.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Active {
    pub channel: String,
    /// The channel's name then, for the audit log.
    pub name: String,
}

/// One device in a voice channel, as these rules see it.
pub(super) struct Inside<'a> {
    pub user: u64,
    pub channel: &'a str,
    /// Declared `record.notice`.
    pub notice: bool,
}

/// The others in `channel` whose app can't show that `me` records, sorted.
pub(super) fn unaware(inside: &[Inside], channel: &str, me: u64) -> Vec<u64> {
    let mut users: Vec<u64> = (inside.iter())
        .filter(|other| other.channel == channel && other.user != me && !other.notice)
        .map(|other| other.user)
        .collect();
    users.sort_unstable();
    users.dedup();
    users
}

/// Why a device may not start recording: `channel` is the one it is in, and
/// `allowed` whether it holds `voice.record` there.
pub(super) fn refusal(
    re: &Value,
    channel: Option<&str>,
    allowed: bool,
    inside: &[Inside],
    me: u64,
) -> Option<Value> {
    let refuse =
        |code: &str, message: &str| json!({"re":re,"ok":false,"error":code,"message":message});
    let Some(channel) = channel else {
        return Some(refuse("not_found", "You aren't in a voice channel."));
    };
    if !allowed {
        return Some(refuse("forbidden", "You can't record in this channel."));
    }
    let users = unaware(inside, channel, me);
    (!users.is_empty()).then(|| {
        let mut refused = refuse(
            "unsupported",
            "Someone here has an app that can't show that you are recording.",
        );
        refused["userIds"] = users.into();
        refused
    })
}

/// Why a recording begun in `active` has to stop now, if it does: the
/// `reason` of `recording.stopped`. `channel` and `allowed` as above.
pub(super) fn ended(
    active: &Active,
    channel: Option<&str>,
    allowed: bool,
    inside: &[Inside],
    me: u64,
) -> Option<&'static str> {
    if channel != Some(active.channel.as_str()) {
        Some("left")
    } else if !allowed {
        Some("permission")
    } else if !unaware(inside, &active.channel, me).is_empty() {
        Some("notice")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(user: u64, channel: &str, notice: bool) -> Inside<'_> {
        Inside {
            user,
            channel,
            notice,
        }
    }

    #[test]
    fn recording_needs_a_channel_the_right_and_everyone_there_to_be_told() {
        let re = json!(4);
        let why = |channel, allowed, inside: &[Inside]| {
            refusal(&re, channel, allowed, inside, 1)
                .map(|r| (r["error"].clone(), r["userIds"].clone()))
        };
        // The recorder's own app need not say anything, nor people elsewhere.
        let told = [at(1, "a", false), at(2, "a", true), at(3, "b", false)];
        assert_eq!(why(Some("a"), true, &told), None);
        assert_eq!(why(None, true, &told).unwrap().0, "not_found");
        assert_eq!(why(Some("a"), false, &told).unwrap().0, "forbidden");
        let mixed = [at(5, "a", false), at(2, "a", true), at(4, "a", false)];
        let refused = why(Some("a"), true, &mixed).unwrap();
        assert_eq!(refused, (json!("unsupported"), json!([4, 5])));
    }

    #[test]
    fn a_recording_stops_when_any_of_that_stops_being_so() {
        let active = Active {
            channel: "a".into(),
            name: "Lobby".into(),
        };
        let told = [at(1, "a", false), at(2, "a", true)];
        assert_eq!(ended(&active, Some("a"), true, &told, 1), None);
        assert_eq!(ended(&active, None, true, &told, 1), Some("left"));
        assert_eq!(ended(&active, Some("b"), true, &told, 1), Some("left"));
        assert_eq!(
            ended(&active, Some("a"), false, &told, 1),
            Some("permission")
        );
        let joined = [at(1, "a", false), at(2, "a", true), at(3, "a", false)];
        assert_eq!(ended(&active, Some("a"), true, &joined, 1), Some("notice"));
    }
}
