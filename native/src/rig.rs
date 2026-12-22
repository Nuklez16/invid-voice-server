//! Test conditions for the relay, in debug builds only: lost, late and
//! reordered media, read from the environment when the relay starts.
//! Release builds contain none of this.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// `INVID_TEST_LOSS` (percent of forwarded media datagrams dropped, 0 to 90,
/// drawn for each receiver's copy), `INVID_TEST_LOSS_KINDS` (which kinds
/// lose: `voice`, `share_audio`, `video`; all when unset),
/// `INVID_TEST_DELAY_MS` (a fixed wait before forwarding) and
/// `INVID_TEST_JITTER_MS` (a further uniform wait of 0 to N ms, so copies
/// may overtake each other). `INVID_TEST_SEED` makes the draws repeatable.
/// `INVID_TEST_RATE_KBPS` gives each receiver a link of that many kbit/s:
/// datagrams queue for it in order, and video finding a queue longer than
/// the relay lets video fill of a receiver's (`video_queue` bytes) is
/// dropped, as a slow downlink fills the real queue.
pub(crate) struct Rig {
    pub loss: u32,
    /// Whether kinds 1, 2 and 3 lose datagrams.
    pub kinds: [bool; 3],
    pub delay_ms: u64,
    pub jitter_ms: u64,
    pub rate_kbps: u64,
    /// When each receiver's link is next free.
    links: HashMap<String, Instant>,
    state: u64,
}

impl Rig {
    pub fn from_env() -> Option<Self> {
        Self::parse(|name| std::env::var(name).ok())
    }

    /// None when no condition is set.
    pub fn parse(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let number = |name: &str| {
            get(name)
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        let loss = number("INVID_TEST_LOSS").min(90) as u32;
        let delay_ms = number("INVID_TEST_DELAY_MS").min(10_000);
        let jitter_ms = number("INVID_TEST_JITTER_MS").min(10_000);
        let rate_kbps = number("INVID_TEST_RATE_KBPS").min(10_000_000);
        if loss == 0 && delay_ms == 0 && jitter_ms == 0 && rate_kbps == 0 {
            return None;
        }
        let kinds = match get("INVID_TEST_LOSS_KINDS").filter(|v| !v.trim().is_empty()) {
            None => [true; 3],
            Some(list) => {
                let named = |kind: &str| list.split(',').any(|k| k.trim() == kind);
                [named("voice"), named("share_audio"), named("video")]
            }
        };
        let seed = get("INVID_TEST_SEED")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(1, |d| d.as_nanos() as u64)
            });
        Some(Self {
            loss,
            kinds,
            delay_ms,
            jitter_ms,
            rate_kbps,
            links: HashMap::new(),
            state: seed,
        })
    }

    /// SplitMix64: enough for test conditions, and repeatable from a seed.
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Whether this copy of a datagram of `kind` (1 to 3) is lost.
    pub fn drops(&mut self, kind: u8) -> bool {
        if self.loss == 0 || !self.kinds[usize::from(kind.clamp(1, 3)) - 1] {
            return false;
        }
        self.next() % 100 < u64::from(self.loss)
    }

    /// How long this copy waits before it is sent.
    pub fn delay(&mut self) -> Duration {
        let jitter = match self.jitter_ms {
            0 => 0,
            n => self.next() % (n + 1),
        };
        Duration::from_millis(self.delay_ms + jitter)
    }

    /// How long this copy of `len` bytes of `kind` for `receiver` waits
    /// before it is sent: the delay and jitter, behind what its link still
    /// carries. `None` drops it: video when the link's queue is past
    /// `video_queue` bytes.
    pub fn wait(
        &mut self,
        receiver: &str,
        len: usize,
        kind: u8,
        video_queue: usize,
        now: Instant,
    ) -> Option<Duration> {
        let mut wait = self.delay();
        if self.rate_kbps > 0 {
            // A byte takes 8_000_000 / kbps nanoseconds.
            let nanos = |bytes: u64| bytes * 8_000_000 / self.rate_kbps;
            let free = self.links.entry(receiver.to_owned()).or_insert(now);
            let start = (*free).max(now);
            let queued = start.duration_since(now).as_nanos() as u64 * self.rate_kbps / 8_000_000;
            if kind == 3 && queued + len as u64 > video_queue as u64 {
                return None;
            }
            *free = start + Duration::from_nanos(nanos(len as u64));
            wait += free.duration_since(now);
        }
        Some(wait)
    }

    pub fn describe(&self) -> String {
        let names = ["voice", "share_audio", "video"];
        let kinds: Vec<&str> = (0..3)
            .filter(|&i| self.kinds[i])
            .map(|i| names[i])
            .collect();
        format!(
            "Relay test conditions: loss {}% ({}), delay {} ms, jitter {} ms, link {}",
            self.loss,
            kinds.join(","),
            self.delay_ms,
            self.jitter_ms,
            match self.rate_kbps {
                0 => "unlimited".to_owned(),
                n => format!("{n} kbps"),
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rig(pairs: &[(&str, &str)]) -> Option<Rig> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Rig::parse(move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        })
    }

    #[test]
    fn nothing_set_is_no_rig() {
        assert!(rig(&[]).is_none());
        assert!(rig(&[("INVID_TEST_LOSS", "0"), ("INVID_TEST_LOSS_KINDS", "video")]).is_none());
        assert!(rig(&[("INVID_TEST_LOSS", "junk")]).is_none());
    }

    #[test]
    fn loss_is_about_the_share_asked_and_capped() {
        let mut r = rig(&[("INVID_TEST_LOSS", "15"), ("INVID_TEST_SEED", "7")]).unwrap();
        let lost = (0..100_000).filter(|_| r.drops(1)).count();
        assert!((14_000..16_000).contains(&lost), "{lost}");
        assert_eq!(rig(&[("INVID_TEST_LOSS", "100")]).unwrap().loss, 90);
        // The same seed draws the same losses.
        let draw = || {
            let mut r = rig(&[("INVID_TEST_LOSS", "30"), ("INVID_TEST_SEED", "42")]).unwrap();
            (0..64).map(|_| r.drops(3)).collect::<Vec<_>>()
        };
        assert_eq!(draw(), draw());
    }

    #[test]
    fn loss_kinds_filter_which_media_lose() {
        let mut r = rig(&[
            ("INVID_TEST_LOSS", "90"),
            ("INVID_TEST_LOSS_KINDS", "video, share_audio"),
        ])
        .unwrap();
        assert_eq!(r.kinds, [false, true, true]);
        assert!((0..1000).all(|_| !r.drops(1)));
        assert!((0..1000).filter(|_| r.drops(3)).count() > 800);
        assert!(r.describe().contains("loss 90% (share_audio,video)"));
    }

    #[test]
    fn delay_is_fixed_plus_uniform_jitter() {
        let mut r = rig(&[
            ("INVID_TEST_DELAY_MS", "40"),
            ("INVID_TEST_JITTER_MS", "20"),
        ])
        .unwrap();
        assert_eq!(r.loss, 0);
        assert!(!r.drops(1));
        let waits: Vec<u64> = (0..2000).map(|_| r.delay().as_millis() as u64).collect();
        assert!(waits.iter().all(|w| (40..=60).contains(w)));
        assert!(waits.contains(&40) && waits.contains(&60));
        let mut fixed = rig(&[("INVID_TEST_DELAY_MS", "5")]).unwrap();
        assert_eq!(fixed.delay(), Duration::from_millis(5));
    }

    #[test]
    fn a_link_rate_queues_each_receiver_and_drops_video_past_its_queue() {
        let mut r = rig(&[("INVID_TEST_RATE_KBPS", "8000")]).unwrap();
        assert!(r.describe().contains("link 8000 kbps"));
        let now = Instant::now();
        // 1000 bytes a millisecond: a 100 kB burst takes 100 ms to leave.
        let waits: Vec<u128> = (0..100)
            .map(|_| r.wait("ben", 1000, 3, 256_000, now).unwrap().as_millis())
            .collect();
        assert_eq!((waits[0], waits[49], waits[99]), (1, 50, 100));
        // Another receiver's link is its own.
        assert_eq!(r.wait("cat", 1000, 3, 256_000, now).unwrap().as_millis(), 1);
        // Video beyond the queue is dropped; voice still queues behind it.
        for _ in 0..156 {
            r.wait("ben", 1000, 3, 256_000, now).unwrap();
        }
        assert!(r.wait("ben", 1000, 3, 256_000, now).is_none());
        assert!(r.wait("ben", 100, 1, 256_000, now).is_some());
        // Once it drains, video goes again.
        let later = now + Duration::from_secs(1);
        assert_eq!(
            r.wait("ben", 1000, 3, 256_000, later).unwrap().as_millis(),
            1
        );
    }
}
