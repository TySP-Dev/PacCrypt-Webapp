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
