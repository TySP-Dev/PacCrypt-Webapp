//! AES-256-CBC + HMAC-SHA256 in the v1 layout: `salt(16) ‖ iv(16) ‖ ct ‖ hmac(32)`.
//! PBKDF2-SHA256 yields 64 bytes: the AES key, then the HMAC key. The HMAC covers
//! `salt ‖ iv ‖ ct` and is checked (in constant time) before decrypting.

use crate::error::{Error, Result};
use crate::kdf::pbkdf2_sha256;
use crate::util::{ct_eq, random_bytes};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;
pub const IV_LEN: usize = 16;
pub const MAC_LEN: usize = 32;

type Enc = cbc::Encryptor<aes::Aes256>;
type Dec = cbc::Decryptor<aes::Aes256>;

fn keys(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 64]> {
    let mut k = Zeroizing::new([0u8; 64]);
    pbkdf2_sha256(password, salt, iterations, k.as_mut());
    k
}

fn mac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

pub fn encrypt(plaintext: &[u8], password: &[u8], iterations: u32) -> Result<Vec<u8>> {
    let salt = random_bytes::<SALT_LEN>();
    let iv = random_bytes::<IV_LEN>();
    let k = keys(password, &salt, iterations);
    let ct = Enc::new_from_slices(&k[..32], &iv)
        .expect("key and iv sizes")
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(SALT_LEN + IV_LEN + ct.len() + MAC_LEN);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    let tag = mac(&k[32..], &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

pub fn decrypt(raw: &[u8], password: &[u8], iterations: u32) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() < SALT_LEN + IV_LEN + 16 + MAC_LEN {
        return Err(Error::invalid("AES-CBC data is too short"));
    }
    let (body, tag) = raw.split_at(raw.len() - MAC_LEN);
    let salt = &body[..SALT_LEN];
    let iv = &body[SALT_LEN..SALT_LEN + IV_LEN];
    let ct = &body[SALT_LEN + IV_LEN..];
    let k = keys(password, salt, iterations);
    if !ct_eq(&mac(&k[32..], body), tag) {
        return Err(Error::BadPassword);
    }
    Dec::new_from_slices(&k[..32], iv)
        .expect("key and iv sizes")
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map(Zeroizing::new)
        .map_err(|_| Error::BadPassword)
}
