//! XChaCha20-Poly1305 in the v1 layout: `salt(16) ‖ nonce(24) ‖ ct ‖ tag(16)`.
//!
//! v1 quirk: the XChaCha engine used PyCryptodome's PBKDF2, which encodes `str` passwords as
//! **Latin-1**, not UTF-8. [`password_bytes`] reproduces that, so v1 ciphertext with passwords
//! such as "ünïcødé" still opens. Passwords outside Latin-1 never worked in v1; v2 uses UTF-8 for them.

use crate::error::{Error, Result};
use crate::kdf::pbkdf2_sha256;
use crate::util::random_bytes;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// The bytes v1 fed to PBKDF2 for this password.
pub fn password_bytes(password: &str) -> Zeroizing<Vec<u8>> {
    if password.chars().all(|c| (c as u32) < 256) {
        Zeroizing::new(password.chars().map(|c| c as u8).collect())
    } else {
        Zeroizing::new(password.as_bytes().to_vec())
    }
}

pub fn encrypt(plaintext: &[u8], password: &[u8], iterations: u32) -> Result<Vec<u8>> {
    let salt = random_bytes::<SALT_LEN>();
    let nonce = random_bytes::<NONCE_LEN>();
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(password, &salt, iterations, key.as_mut());
    let ct = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(|_| Error::Crypto("XChaCha20 encryption failed".into()))?;
    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt(raw: &[u8], password: &[u8], iterations: u32) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() < SALT_LEN + NONCE_LEN + TAG_LEN {
        return Err(Error::invalid("XChaCha20 data is too short"));
    }
    let (salt, rest) = raw.split_at(SALT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(password, salt, iterations, key.as_mut());
    XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .decrypt(XNonce::from_slice(nonce), ct)
        .map(Zeroizing::new)
        .map_err(|_| Error::BadPassword)
}
