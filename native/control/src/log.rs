//! Console logging with a short memory, so the web panel can show recent lines.
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const KEEP: usize = 500;

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct Line {
    pub at: u64,
    pub level: &'static str,
    pub source: &'static str,
    pub text: String,
}

static LINES: Mutex<VecDeque<Line>> = Mutex::new(VecDeque::new());

/// Days since 1970 for a date in the proleptic Gregorian calendar.
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// A time as ISO 8601 in UTC with milliseconds, as the 1.0.0 server writes it.
pub fn stamp(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let rest = ms % 86_400_000;
    // The civil date of a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

fn write(level: &'static str, source: &'static str, text: String) {
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let shown = format!(
        "{} {:<5} [{source}] {text}",
        stamp(at),
        level.to_uppercase()
    );
    if level == "error" {
        eprintln!("{shown}");
    } else {
        println!("{shown}");
    }
    let mut lines = LINES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if lines.len() >= KEEP {
        lines.pop_front();
    }
    lines.push_back(Line {
        at,
        level,
        source,
        text,
    });
}

pub fn info(source: &'static str, text: impl Into<String>) {
    write("info", source, text.into());
}

pub fn warn(source: &'static str, text: impl Into<String>) {
    write("warn", source, text.into());
}

pub fn error(source: &'static str, text: impl Into<String>) {
    write("error", source, text.into());
}

/// The most recent lines, oldest first.
pub fn recent(limit: usize) -> Vec<Line> {
    let lines = LINES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    lines
        .iter()
        .skip(lines.len().saturating_sub(limit))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_as_iso_8601_and_dates_count_from_1970() {
        assert_eq!(stamp(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(stamp(1_797_298_245_678), "2026-12-15T01:30:45.678Z");
        assert_eq!(stamp(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(
            days_from_civil(2026, 12, 15) * 86_400_000,
            1_797_292_800_000
        );
    }

    #[test]
    fn the_last_lines_are_kept_for_the_panel() {
        for n in 0..KEEP + 5 {
            info("test", format!("line {n}"));
        }
        let kept = recent(3);
        assert_eq!(kept.len(), 3);
        assert_eq!(kept[2].text, format!("line {}", KEEP + 4));
        assert!(recent(usize::MAX).len() <= KEEP);
    }
}
