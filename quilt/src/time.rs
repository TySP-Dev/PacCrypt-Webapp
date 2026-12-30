//! The time of day, which the visitor is asked for once.

use quilt_site::{clock, system};

#[derive(Default)]
pub struct Time {
    /// Seconds since 1970 when this page's own clock was at 0.
    start: Option<f64>,
    is_asked: bool,
    /// The visitor said no, so this doesn't ask again by itself.
    is_refused: bool,
}

impl Time {
    /// In seconds since 1970. Without an answer yet, this asks, and there is a `time` event later.
    pub fn now(&mut self) -> Option<u64> {
        if self.start.is_none() && !self.is_asked && !self.is_refused {
            self.is_asked = true;
            clock::read();
        }
        self.start.map(|start| (start + system::now()) as u64)
    }

    /// Lets this ask once more, because the visitor wants something that needs the time.
    pub fn may_ask(&mut self) {
        self.is_refused = false;
    }

    /// Takes the answer.
    pub fn tell(&mut self, seconds: Option<u64>) {
        self.is_asked = false;
        self.is_refused = seconds.is_none();
        self.start = seconds.map(|seconds| seconds as f64 - system::now());
    }
}

/// A day such as 2026-12-30, from seconds since 1970.
pub fn day(seconds: u64) -> String {
    let days = seconds / 86_400 + 719_468;
    let era = days / 146_097;
    let of_era = days % 146_097;
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    format!("{year}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_right() {
        for (seconds, wanted) in [
            (0, "1970-01-01"),
            (951_782_400, "2000-02-29"),
            (1_798_588_800, "2026-12-30"),
            (1_798_761_600, "2027-01-01"),
        ] {
            assert_eq!(day(seconds), wanted);
        }
    }
}
