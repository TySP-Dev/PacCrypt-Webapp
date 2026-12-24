//! Key derivation: PBKDF2-SHA256 (text and simple files), Argon2id (everything else) and HKDF-SHA256.

use crate::error::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The default PBKDF2-HMAC-SHA256 count. Existing ciphertext depends on it: never change it.
pub const BASE_PBKDF2_ITERATIONS: u32 = 200_000;

pub type Key32 = Zeroizing<[u8; 32]>;

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, out);
}

/// Argon2id cost parameters. Stored next to every salt so they can change later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory in KiB.
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// The most memory PacCrypt will spend on one Argon2id call (and the most it ever asks for).
pub const MAX_MIB: u32 = 256;

impl Argon2Params {
    /// Profile and vault default: 64 MiB, t=3, p=1 (PLAN §5.1).
    pub const PROFILE: Argon2Params = Argon2Params {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
    /// PacShare and file passwords: 32 MiB, t=3 (recipients may be on phones).
    pub const SHARE: Argon2Params = Argon2Params {
        m_kib: 32 * 1024,
        t: 3,
        p: 1,
    };
    /// For tests only.
    pub const TEST: Argon2Params = Argon2Params {
        m_kib: 256,
        t: 1,
        p: 1,
    };

    pub fn with_memory_mib(mib: u32) -> Self {
        Argon2Params {
            m_kib: mib.clamp(8, MAX_MIB) * 1024,
            t: 3,
            p: 1,
        }
    }

    fn check(&self) -> Result<()> {
        // Refuse parameters from untrusted headers (a crafted PacShare link or file) that would
        // hang or exhaust a phone browser. PacCrypt itself never makes anything above these.
        if self.m_kib < 8
            || self.m_kib > MAX_MIB * 1024
            || self.t == 0
            || self.t > 8
            || self.p == 0
            || self.p > 4
        {
            return Err(Error::invalid("Argon2 parameters out of range"));
        }
        Ok(())
    }
}

pub fn argon2id(password: &[u8], salt: &[u8], params: Argon2Params) -> Result<Key32> {
    params.check()?;
    let p =
        Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|e| Error::Crypto(e.to_string()))?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(password, salt, out.as_mut())
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(out)
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Key32 {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_rfc7914_vector() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256, P="passwd", S="salt", c=1, dkLen=64
        let mut out = [0u8; 64];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out);
        assert_eq!(&out[..8], &[0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f]);
    }

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let okm = hkdf_sha256(&ikm, &salt, &info);
        assert_eq!(&okm[..4], &[0x3c, 0xb2, 0x5f, 0x25]);
    }

    #[test]
    fn argon2id_rfc9106_shape() {
        let a = argon2id(b"password", b"somesalt", Argon2Params::TEST).unwrap();
        let b = argon2id(b"password", b"somesalt", Argon2Params::TEST).unwrap();
        let c = argon2id(b"password", b"othersalt", Argon2Params::TEST).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }

    #[test]
    fn argon2_refuses_absurd_params() {
        let p = Argon2Params {
            m_kib: 4 * 1024 * 1024,
            t: 3,
            p: 1,
        };
        assert_eq!(argon2id(b"x", b"saltsalt", p).unwrap_err().code(), "invalid");
        for (m_kib, t) in [(512 * 1024, 3), (64 * 1024, 20)] {
            let p = Argon2Params { m_kib, t, p: 1 };
            assert_eq!(argon2id(b"x", b"saltsalt", p).unwrap_err().code(), "invalid");
        }
    }
}
