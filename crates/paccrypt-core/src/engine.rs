//! The password-based engines behind one enum, with v1-compatible text (base64) and byte layouts.

use crate::error::{Error, Result};
use crate::util::{b64, unb64};
use crate::{aes_cbc, aes_gcm, xchacha};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    AesGcm,
    AesCbc,
    Xchacha,
}

impl Algorithm {
    pub const ALL: [Algorithm; 3] = [Algorithm::AesGcm, Algorithm::Xchacha, Algorithm::AesCbc];

    /// The id used by v1 (`aes_gcm`, `aes_cbc`, `xchacha`), in file names and RSA headers.
    pub fn id(self) -> &'static str {
        match self {
            Algorithm::AesGcm => "aes_gcm",
            Algorithm::AesCbc => "aes_cbc",
            Algorithm::Xchacha => "xchacha",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Algorithm::AesGcm => "AES-GCM",
            Algorithm::AesCbc => "AES-CBC",
            Algorithm::Xchacha => "XChaCha20-Poly1305",
        }
    }

    pub fn parse(id: &str) -> Result<Self> {
        match id {
            "aes_gcm" => Ok(Algorithm::AesGcm),
            "aes_cbc" => Ok(Algorithm::AesCbc),
            "xchacha" => Ok(Algorithm::Xchacha),
            other => Err(Error::Unsupported(format!("algorithm {other}"))),
        }
    }

    fn password_bytes(self, password: &str) -> Zeroizing<Vec<u8>> {
        match self {
            Algorithm::Xchacha => xchacha::password_bytes(password),
            _ => Zeroizing::new(password.as_bytes().to_vec()),
        }
    }

    /// Cheap layout check, so "auto" decryption skips engines that cannot match.
    fn plausible(self, raw: &[u8]) -> bool {
        match self {
            Algorithm::AesCbc => {
                raw.len() >= 80
                    && (raw.len() - aes_cbc::SALT_LEN - aes_cbc::IV_LEN - aes_cbc::MAC_LEN) % 16 == 0
            }
            Algorithm::AesGcm => raw.len() >= aes_gcm::SALT_LEN + aes_gcm::IV_LEN + aes_gcm::TAG_LEN,
            Algorithm::Xchacha => raw.len() >= xchacha::SALT_LEN + xchacha::NONCE_LEN + xchacha::TAG_LEN,
        }
    }
}

pub fn encrypt_bytes(alg: Algorithm, plaintext: &[u8], password: &str, iterations: u32) -> Result<Vec<u8>> {
    let pw = alg.password_bytes(password);
    match alg {
        Algorithm::AesGcm => aes_gcm::encrypt(plaintext, &pw, iterations),
        Algorithm::AesCbc => aes_cbc::encrypt(plaintext, &pw, iterations),
        Algorithm::Xchacha => xchacha::encrypt(plaintext, &pw, iterations),
    }
}

pub fn decrypt_bytes(
    alg: Algorithm,
    raw: &[u8],
    password: &str,
    iterations: u32,
) -> Result<Zeroizing<Vec<u8>>> {
    let pw = alg.password_bytes(password);
    match alg {
        Algorithm::AesGcm => aes_gcm::decrypt(raw, &pw, iterations),
        Algorithm::AesCbc => aes_cbc::decrypt(raw, &pw, iterations),
        Algorithm::Xchacha => xchacha::decrypt(raw, &pw, iterations),
    }
}

/// v1 text format: base64 of the engine's byte layout.
pub fn encrypt_text(alg: Algorithm, plaintext: &str, password: &str, iterations: u32) -> Result<String> {
    Ok(b64(&encrypt_bytes(
        alg,
        plaintext.as_bytes(),
        password,
        iterations,
    )?))
}

pub fn decrypt_text(
    alg: Algorithm,
    ciphertext: &str,
    password: &str,
    iterations: u32,
) -> Result<Zeroizing<String>> {
    let raw = unb64(ciphertext)?;
    let pt = decrypt_bytes(alg, &raw, password, iterations)?;
    String::from_utf8(pt.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| Error::invalid("decrypted data is not text"))
}

/// Tries every engine whose layout fits, at each iteration count given (the configured one, then v1's).
pub fn decrypt_text_auto(
    ciphertext: &str,
    password: &str,
    iterations: &[u32],
) -> Result<(Algorithm, Zeroizing<String>)> {
    let raw = unb64(ciphertext)?;
    let mut last = Error::invalid("no engine matches this data");
    for &it in iterations {
        for alg in Algorithm::ALL {
            if !alg.plausible(&raw) {
                continue;
            }
            match decrypt_bytes(alg, &raw, password, it) {
                Ok(pt) => {
                    let s = String::from_utf8(pt.to_vec())
                        .map_err(|_| Error::invalid("decrypted data is not text"))?;
                    return Ok((alg, Zeroizing::new(s)));
                }
                Err(e) => last = e,
            }
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    const IT: u32 = 1000;

    #[test]
    fn round_trips_every_engine() {
        for alg in Algorithm::ALL {
            for text in ["", "hi", "🍒 ünïcødé", &"z".repeat(5000)] {
                let ct = encrypt_text(alg, text, "pw", IT).unwrap();
                assert_eq!(decrypt_text(alg, &ct, "pw", IT).unwrap().as_str(), text);
                assert_eq!(
                    decrypt_text(alg, &ct, "nope", IT).unwrap_err(),
                    Error::BadPassword
                );
            }
        }
    }

    #[test]
    fn tamper_is_detected() {
        for alg in Algorithm::ALL {
            let mut raw = encrypt_bytes(alg, b"pellets", "pw", IT).unwrap();
            let n = raw.len();
            raw[n - 20] ^= 1;
            assert!(decrypt_bytes(alg, &raw, "pw", IT).is_err());
        }
    }

    #[test]
    fn auto_finds_the_engine() {
        for alg in Algorithm::ALL {
            let ct = encrypt_text(alg, "auto", "pw", IT).unwrap();
            let (found, pt) = decrypt_text_auto(&ct, "pw", &[IT]).unwrap();
            assert_eq!((found, pt.as_str()), (alg, "auto"));
        }
    }

    #[test]
    fn garbage_is_invalid_not_panic() {
        assert_eq!(
            decrypt_text(Algorithm::AesGcm, "!!!", "pw", IT)
                .unwrap_err()
                .code(),
            "invalid"
        );
        assert_eq!(
            decrypt_text(Algorithm::AesCbc, "AAAA", "pw", IT)
                .unwrap_err()
                .code(),
            "invalid"
        );
    }
}
