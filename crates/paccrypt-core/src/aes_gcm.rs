//! AES-256-GCM in the v1 layout: `salt(16) ‖ iv(12) ‖ ct ‖ tag(16)`, key = PBKDF2-SHA256(password, salt).

use crate::error::{Error, Result};
use crate::kdf::pbkdf2_sha256;
use crate::util::random_bytes;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;
pub const IV_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

pub fn encrypt(plaintext: &[u8], password: &[u8], iterations: u32) -> Result<Vec<u8>> {
    let salt = random_bytes::<SALT_LEN>();
    let iv = random_bytes::<IV_LEN>();
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(password, &salt, iterations, key.as_mut());
    let ct = Aes256Gcm::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .encrypt(Nonce::from_slice(&iv), plaintext)
        .map_err(|_| Error::Crypto("AES-GCM encryption failed".into()))?;
    let mut out = Vec::with_capacity(SALT_LEN + IV_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt(raw: &[u8], password: &[u8], iterations: u32) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() < SALT_LEN + IV_LEN + TAG_LEN {
        return Err(Error::invalid("AES-GCM data is too short"));
    }
    let (salt, rest) = raw.split_at(SALT_LEN);
    let (iv, ct) = rest.split_at(IV_LEN);
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(password, salt, iterations, key.as_mut());
    Aes256Gcm::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .decrypt(Nonce::from_slice(iv), ct)
        .map(Zeroizing::new)
        .map_err(|_| Error::BadPassword)
}
