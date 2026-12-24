//! Password generator and a simple, dependency-free strength estimate.

use crate::error::{Error, Result};
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>/?~";
const AMBIGUOUS: &str = "Il1O0o|`'\"";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PasswordOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    /// Extra characters never to use.
    pub exclude: String,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            exclude: String::new(),
        }
    }
}

fn classes(o: &PasswordOptions) -> Vec<Vec<char>> {
    let mut out = Vec::new();
    for (on, set) in [
        (o.lower, LOWER),
        (o.upper, UPPER),
        (o.digits, DIGITS),
        (o.symbols, SYMBOLS),
    ] {
        if !on {
            continue;
        }
        let chars: Vec<char> = set
            .chars()
            .filter(|c| !(o.exclude_ambiguous && AMBIGUOUS.contains(*c)) && !o.exclude.contains(*c))
            .collect();
        if !chars.is_empty() {
            out.push(chars);
        }
    }
    out
}

/// Bits of entropy for a password drawn uniformly with these options.
pub fn entropy_bits(o: &PasswordOptions) -> f64 {
    let pool: usize = classes(o).iter().map(Vec::len).sum();
    if pool == 0 {
        0.0
    } else {
        o.length as f64 * (pool as f64).log2()
    }
}

/// Uniformly random password with at least one character from every chosen class.
pub fn generate(o: &PasswordOptions) -> Result<Zeroizing<String>> {
    if !(4..=256).contains(&o.length) {
        return Err(Error::invalid("length must be between 4 and 256"));
    }
    let cls = classes(o);
    if cls.is_empty() {
        return Err(Error::invalid("choose at least one character set"));
    }
    if cls.len() > o.length {
        return Err(Error::invalid(
            "length is shorter than the number of character sets",
        ));
    }
    let pool: Vec<char> = cls.iter().flatten().copied().collect();
    let mut rng = rand::rngs::OsRng;
    let mut chars: Vec<char> = cls.iter().map(|c| c[rng.gen_range(0..c.len())]).collect();
    while chars.len() < o.length {
        chars.push(pool[rng.gen_range(0..pool.len())]);
    }
    chars.shuffle(&mut rng);
    let s = Zeroizing::new(chars.iter().collect::<String>());
    chars.iter_mut().for_each(|c| *c = '\0');
    Ok(s)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Strength {
    /// 0 (very weak) to 4 (very strong).
    pub score: u8,
    pub bits: f64,
    pub label: String,
    pub warning: Option<String>,
}

const COMMON: &[&str] = &[
    "password", "123456", "12345678", "qwerty", "letmein", "welcome", "admin", "iloveyou", "monkey",
    "dragon", "football", "baseball", "abc123", "111111", "sunshine", "princess", "passw0rd", "trustno1",
    "pacman", "paccrypt",
];

/// Rough estimate: character-pool entropy with penalties for repeats, runs and common words.
pub fn strength(password: &str) -> Strength {
    let chars: Vec<char> = password.chars().collect();
    let mut pool = 0u32;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if chars.iter().any(|c| c.is_ascii_punctuation() || *c == ' ') {
        pool += 33;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let mut effective = 0.0f64;
    let mut prev: Option<char> = None;
    for &c in &chars {
        let step = match prev {
            Some(p) if p == c => 0.25,
            Some(p) if (c as i64 - p as i64).abs() == 1 => 0.4,
            _ => 1.0,
        };
        effective += step;
        prev = Some(c);
    }
    let mut bits = effective * (pool.max(1) as f64).log2();
    let lower = password.to_lowercase();
    let mut warning = None;
    if let Some(w) = COMMON.iter().find(|w| lower.contains(*w)) {
        bits = (bits - (w.len() as f64) * 3.5).max(bits * 0.3);
        warning = Some(format!("contains the common word \"{w}\""));
    }
    if chars.len() < 8 {
        warning.get_or_insert_with(|| "shorter than 8 characters".into());
    }
    let score = match bits {
        b if b < 28.0 => 0,
        b if b < 40.0 => 1,
        b if b < 60.0 => 2,
        b if b < 80.0 => 3,
        _ => 4,
    };
    let label = ["Very weak", "Weak", "Fair", "Strong", "Very strong"][score as usize].to_string();
    Strength {
        score,
        bits: (bits * 10.0).round() / 10.0,
        label,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_options() {
        let o = PasswordOptions {
            length: 64,
            symbols: false,
            exclude_ambiguous: true,
            exclude: "xyz".into(),
            ..Default::default()
        };
        for _ in 0..50 {
            let p = generate(&o).unwrap();
            assert_eq!(p.chars().count(), 64);
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
            assert!(!p.chars().any(|c| "Il1O0oxyz".contains(c)));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        }
    }

    #[test]
    fn rejects_nonsense() {
        let none = PasswordOptions {
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(generate(&none).is_err());
        assert!(generate(&PasswordOptions {
            length: 2,
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn entropy_and_strength() {
        let o = PasswordOptions::default();
        assert!(entropy_bits(&o) > 120.0);
        assert_eq!(strength("password").score, 0);
        assert!(strength("password").warning.is_some());
        assert!(strength("correct horse battery staple").score >= 3);
        assert!(strength("aaaaaaaaaaaa").score <= 1);
    }
}
