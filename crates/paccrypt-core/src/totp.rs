//! TOTP (RFC 6238) and `otpauth://` URIs, as authenticator apps use them.

use crate::error::{Error, Result};
use crate::util::random_bytes;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(Error::invalid(format!("unknown TOTP algorithm {s}"))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// An account as stored in the vault. `secret` is base32 (RFC 4648, no padding).
#[derive(Clone)]
pub struct Account {
    pub issuer: String,
    pub label: String,
    pub alg: HashAlg,
    pub digits: u32,
    pub period: u64,
    pub secret: Zeroizing<String>,
}

fn hotp_raw(alg: HashAlg, key: &[u8], counter: u64) -> u32 {
    let msg = counter.to_be_bytes();
    let h: Vec<u8> = match alg {
        HashAlg::Sha1 => {
            let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        HashAlg::Sha256 => {
            let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        HashAlg::Sha512 => {
            let mut m = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).expect("any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
    };
    let o = (h[h.len() - 1] & 0x0f) as usize;
    u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]])
}

pub fn code_from_key(alg: HashAlg, key: &[u8], digits: u32, period: u64, unix: u64) -> String {
    let v = hotp_raw(alg, key, unix / period) % 10u32.pow(digits);
    format!("{v:0width$}", width = digits as usize)
}

/// Decodes a base32 secret, forgiving spaces, dashes, lower case and missing padding.
pub fn decode_secret(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        return Err(Error::invalid("the secret is empty"));
    }
    let key = data_encoding::BASE32_NOPAD
        .decode(clean.as_bytes())
        .map_err(|_| Error::invalid("the secret isn't valid base32 (letters A–Z and digits 2–7)"))?;
    if key.len() < 10 {
        return Err(Error::invalid("the secret is too short (needs at least 80 bits)"));
    }
    Ok(Zeroizing::new(key))
}

fn normalize_secret(s: &str) -> Result<Zeroizing<String>> {
    let key = decode_secret(s)?;
    Ok(Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&key)))
}

impl Account {
    pub fn code(&self, unix: u64) -> Result<String> {
        let key = decode_secret(&self.secret)?;
        Ok(code_from_key(self.alg, &key, self.digits, self.period, unix))
    }

    pub fn remaining(&self, unix: u64) -> u64 {
        self.period - unix % self.period
    }

    /// Builds an account from a pasted `otpauth://totp/…` URI or a bare base32 secret.
    pub fn parse(input: &str, label: &str, issuer: &str) -> Result<Self> {
        let t = input.trim();
        if t.len() > 2048 {
            return Err(Error::invalid("that is too long for a secret"));
        }
        if t.to_ascii_lowercase().starts_with("otpauth://") {
            return Self::from_uri(t);
        }
        let acct = Self {
            issuer: issuer.trim().chars().take(64).collect(),
            label: label.trim().chars().take(64).collect(),
            alg: HashAlg::Sha1,
            digits: 6,
            period: 30,
            secret: normalize_secret(t)?,
        };
        acct.check()
    }

    pub(crate) fn check(self) -> Result<Self> {
        if !(self.digits == 6 || self.digits == 7 || self.digits == 8) {
            return Err(Error::invalid("codes must have 6, 7 or 8 digits"));
        }
        if !(1..=300).contains(&self.period) {
            return Err(Error::invalid("the period must be 1–300 seconds"));
        }
        Ok(self)
    }

    pub fn from_uri(uri: &str) -> Result<Self> {
        let rest = uri
            .get(10..)
            .filter(|_| uri[..10].eq_ignore_ascii_case("otpauth://"))
            .ok_or_else(|| Error::invalid("not an otpauth:// link"))?;
        let (kind, rest) = rest
            .split_once('/')
            .ok_or_else(|| Error::invalid("bad otpauth link"))?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(Error::Unsupported(
                "only time-based (TOTP) codes are supported".into(),
            ));
        }
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let path = pct_decode(path);
        let (mut issuer, label) = match path.split_once(':') {
            Some((i, l)) => (i.trim().to_string(), l.trim().to_string()),
            None => (String::new(), path.trim().to_string()),
        };
        let mut secret = None;
        let mut alg = HashAlg::Sha1;
        let mut digits = 6;
        let mut period = 30;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = pct_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(normalize_secret(&v)?),
                "issuer" => issuer = v.trim().to_string(),
                "algorithm" => alg = HashAlg::parse(&v)?,
                "digits" => digits = v.parse().map_err(|_| Error::invalid("bad digits"))?,
                "period" => period = v.parse().map_err(|_| Error::invalid("bad period"))?,
                _ => {}
            }
        }
        Self {
            issuer: issuer.chars().take(64).collect(),
            label: label.chars().take(64).collect(),
            alg,
            digits,
            period,
            secret: secret.ok_or_else(|| Error::invalid("the link has no secret"))?,
        }
        .check()
    }

    pub fn to_uri(&self) -> Zeroizing<String> {
        let name = if self.issuer.is_empty() {
            pct_encode(&self.label)
        } else {
            format!("{}:{}", pct_encode(&self.issuer), pct_encode(&self.label))
        };
        let mut s = format!(
            "otpauth://totp/{name}?secret={}&algorithm={}&digits={}&period={}",
            self.secret.as_str(),
            self.alg.name(),
            self.digits,
            self.period
        );
        if !self.issuer.is_empty() {
            s.push_str(&format!("&issuer={}", pct_encode(&self.issuer)));
        }
        Zeroizing::new(s)
    }

    /// A new random 160-bit secret.
    pub fn generate(label: &str, issuer: &str) -> Self {
        let key = Zeroizing::new(random_bytes::<20>());
        Self {
            issuer: issuer.trim().chars().take(64).collect(),
            label: label.trim().chars().take(64).collect(),
            alg: HashAlg::Sha1,
            digits: 6,
            period: 30,
            secret: Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&key[..])),
        }
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // Bytes, not a string slice: the next two bytes may be the middle of a character.
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pct_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B. Seeds are the ASCII strings, repeated to the hash length.
    const S1: &[u8] = b"12345678901234567890";
    const S256: &[u8] = b"12345678901234567890123456789012";
    const S512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc6238_vectors() {
        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, c1, c256, c512) in cases {
            assert_eq!(code_from_key(HashAlg::Sha1, S1, 8, 30, *t), *c1);
            assert_eq!(code_from_key(HashAlg::Sha256, S256, 8, 30, *t), *c256);
            assert_eq!(code_from_key(HashAlg::Sha512, S512, 8, 30, *t), *c512);
        }
    }

    #[test]
    fn demo_secret_and_uri_roundtrip() {
        let a = Account::parse("jbsw y3dp ehpk 3pxp", "pixelfox", "Demo").unwrap();
        assert_eq!(a.secret.as_str(), "JBSWY3DPEHPK3PXP");
        // Reference value computed with Python's hmac module.
        assert_eq!(a.code(1_700_000_000).unwrap(), "324550");
        let uri = a.to_uri();
        let b = Account::from_uri(&uri).unwrap();
        assert_eq!(b.label, "pixelfox");
        assert_eq!(b.issuer, "Demo");
        assert_eq!(b.code(1_700_000_000).unwrap(), a.code(1_700_000_000).unwrap());
    }

    #[test]
    fn parses_typical_uri() {
        let a = Account::from_uri(
            "otpauth://totp/ACME%20Co:pixel%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(a.issuer, "ACME Co");
        assert_eq!(a.label, "pixel@example.test");
        assert_eq!(a.alg, HashAlg::Sha256);
        assert_eq!((a.digits, a.period), (8, 60));
        assert_eq!(a.remaining(61), 59);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Account::parse("not base32 !!", "", "").is_err());
        assert!(Account::parse("JBSWY3DP", "", "").is_err()); // too short
        assert!(Account::from_uri("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(Account::from_uri("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12").is_err());
        let g = Account::generate("me", "PacCrypt");
        assert_eq!(decode_secret(&g.secret).unwrap().len(), 20);
    }
}
