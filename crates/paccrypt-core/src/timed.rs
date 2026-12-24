//! Authenticator codes for a limited time. Only the codes for that time are worked out and sent,
//! never the secret, so nothing can be read from them once the time is over.

use crate::error::{Error, Result};
use crate::totp::Account;
use crate::util::{b64url, unb64url};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The most codes one share can hold: 8 hours of 30-second codes, plus one before the start and a part one at the end.
pub const MAX_CODES: usize = 962;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Timed {
    pub digits: u32,
    pub period: u64,
    /// When the first code starts, in seconds since 1970 (a multiple of `period`).
    pub start: u64,
    /// When the share ends. No code after this one is included.
    pub end: u64,
    /// The codes, packed end to end, base64url.
    pub codes: String,
}

impl Drop for Timed {
    fn drop(&mut self) {
        self.codes.zeroize();
    }
}

/// Bits that hold any code of this many digits.
fn bits(digits: u32) -> Result<usize> {
    match digits {
        6 => Ok(20),
        7 => Ok(24),
        8 => Ok(27),
        _ => Err(Error::invalid("codes must have 6, 7 or 8 digits")),
    }
}

impl Timed {
    /// The codes from `now` until `minutes` later. One code from before `now` is included, for a
    /// recipient whose clock is a little behind.
    pub fn new(a: &Account, now: u64, minutes: u64) -> Result<Self> {
        if minutes == 0 {
            return Err(Error::invalid("choose at least one minute"));
        }
        if !(1..=300).contains(&a.period) {
            return Err(Error::invalid("the period must be 1–300 seconds"));
        }
        let width = bits(a.digits)?;
        let start = (now / a.period).saturating_sub(1) * a.period;
        let end = minutes
            .checked_mul(60)
            .and_then(|s| s.checked_add(now))
            .ok_or_else(|| Error::invalid("that is too long"))?;
        let n = (end - start).div_ceil(a.period);
        if n > MAX_CODES as u64 {
            return Err(Error::invalid(
                "that is too long for these codes; choose less time",
            ));
        }
        let mut packed = Zeroizing::new(vec![0u8; (n as usize * width).div_ceil(8)]);
        for i in 0..n {
            let code = Zeroizing::new(a.code(start + i * a.period)?);
            let v: u32 = code.parse().map_err(|_| Error::invalid("bad code"))?;
            for b in 0..width {
                if v >> (width - 1 - b) & 1 == 1 {
                    let at = i as usize * width + b;
                    packed[at / 8] |= 0x80 >> (at % 8);
                }
            }
        }
        Ok(Self {
            digits: a.digits,
            period: a.period,
            start,
            end,
            codes: b64url(&packed),
        })
    }

    /// Refuses anything `new` could not have made. Received shares go through this.
    pub fn check(&self) -> Result<()> {
        let bad = || Error::invalid("these codes are damaged");
        let width = bits(self.digits)?;
        if !(1..=300).contains(&self.period)
            || self.start % self.period != 0
            || self.end <= self.start
            || self.end > 1 << 40
        {
            return Err(bad());
        }
        let n = (self.end - self.start).div_ceil(self.period);
        if n > MAX_CODES as u64 || self.codes.len() > MAX_CODES * 5 {
            return Err(bad());
        }
        let packed = Zeroizing::new(unb64url(&self.codes)?);
        if packed.len() != (n as usize * width).div_ceil(8) {
            return Err(bad());
        }
        Ok(())
    }

    /// The code for this moment, or none before the start and from the end on.
    pub fn code(&self, unix: u64) -> Result<Option<String>> {
        if unix < self.start || unix >= self.end {
            return Ok(None);
        }
        let width = bits(self.digits)?;
        let packed = Zeroizing::new(unb64url(&self.codes)?);
        let i = ((unix - self.start) / self.period) as usize;
        let mut v = 0u32;
        for b in 0..width {
            let at = i * width + b;
            let byte = packed
                .get(at / 8)
                .ok_or_else(|| Error::invalid("these codes are damaged"))?;
            v = v << 1 | (byte >> (7 - at % 8) & 1) as u32;
        }
        Ok(Some(format!("{v:0width$}", width = self.digits as usize)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(digits: u32, period: u64) -> Account {
        let mut a = Account::parse("JBSWY3DPEHPK3PXP", "fox", "itch.io").unwrap();
        a.digits = digits;
        a.period = period;
        a
    }

    #[test]
    fn every_code_matches_the_real_one() {
        for (digits, period) in [(6, 30), (7, 30), (8, 30), (6, 60), (8, 17)] {
            let a = account(digits, period);
            let now = 1_766_500_011;
            let t = Timed::new(&a, now, 15).unwrap();
            t.check().unwrap();
            for unix in now - 5..now + 15 * 60 {
                assert_eq!(
                    t.code(unix).unwrap().unwrap(),
                    a.code(unix).unwrap(),
                    "{digits}/{period}"
                );
            }
        }
    }

    #[test]
    fn nothing_after_the_end() {
        let a = account(6, 30);
        let now = 1_766_500_011;
        let t = Timed::new(&a, now, 5).unwrap();
        assert!(t.code(now + 299).unwrap().is_some());
        assert!(t.code(now + 300).unwrap().is_none());
        assert!(t.code(t.start - 1).unwrap().is_none());
        // The bytes hold no more codes than the time needs either.
        let n = (t.end - t.start).div_ceil(30) as usize;
        assert_eq!(unb64url(&t.codes).unwrap().len(), (n * 20).div_ceil(8));
    }

    #[test]
    fn limits() {
        let a = account(6, 30);
        assert!(Timed::new(&a, 1_766_500_011, 0).is_err());
        assert!(Timed::new(&a, 1_766_500_011, 8 * 60).is_ok());
        assert!(Timed::new(&a, 1_766_500_011, 9 * 60).is_err());
        assert!(Timed::new(&a, 1_766_500_011, u64::MAX).is_err());
        assert!(Timed::new(&account(6, 1), 1_766_500_011, 60).is_err());
    }

    #[test]
    fn damaged_ones_are_refused() {
        let good = Timed::new(&account(6, 30), 1_766_500_011, 5).unwrap();
        let broken: [fn(&mut Timed); 7] = [
            |t| t.digits = 9,
            |t| t.period = 0,
            |t| t.start += 1,
            |t| t.end = t.start,
            |t| t.end = u64::MAX,
            |t| t.end += 3600,
            |t| t.codes = "AAAA".into(),
        ];
        for f in broken {
            let mut t = good.clone();
            f(&mut t);
            assert!(t.check().is_err());
        }
    }
}
