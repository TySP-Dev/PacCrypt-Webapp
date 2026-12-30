//! Key derivation and wrapping for the account hierarchy.

use super::Binding;
use crate::crockford;
use crate::error::{Error, Result};
use crate::kdf::{argon2id, hkdf_sha256, Argon2Params, Key32};
use crate::util::{b64url, random_bytes, unb64url};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// A secret encrypted under another key: XChaCha20-Poly1305, base64url fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrapped {
    pub nonce: String,
    pub ct: String,
}

pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let nonce = random_bytes::<24>();
    let ct = XChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte key")
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .expect("XChaCha20 encryption cannot fail for in-memory data");
    (nonce.to_vec(), ct)
}

pub fn open(key: &[u8; 32], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != 24 {
        return Err(Error::invalid("bad nonce"));
    }
    XChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte key")
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::BadPassword)
}

pub fn wrap(key: &Key32, secret: &[u8], aad: &str) -> Wrapped {
    let (n, c) = seal(key, secret, aad.as_bytes());
    Wrapped {
        nonce: b64url(&n),
        ct: b64url(&c),
    }
}

pub fn unwrap32(key: &Key32, w: &Wrapped, aad: &str) -> Result<Key32> {
    let pt = open(key, &unb64url(&w.nonce)?, &unb64url(&w.ct)?, aad.as_bytes())?;
    let arr: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| Error::invalid("wrapped key has the wrong length"))?;
    Ok(Zeroizing::new(arr))
}

pub fn random_key() -> Key32 {
    Zeroizing::new(random_bytes::<32>())
}

fn concat(a: &[u8], b: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

pub fn pass_key(passphrase: &str, salt: &[u8], params: Argon2Params) -> Result<Key32> {
    argon2id(passphrase.as_bytes(), salt, params)
}

/// PMK = HKDF(AK ‖ Argon2id(passphrase), info = "paccrypt/pmk/v1|username|memberSince").
pub fn pmk(ak: &Key32, pass_key: &Key32, b: &Binding) -> Key32 {
    hkdf_sha256(
        &concat(ak.as_ref(), pass_key.as_ref()),
        b"paccrypt/pmk",
        format!("paccrypt/pmk/v1|{}", b.tag()).as_bytes(),
    )
}

/// What a PacCrypt server checks at sign-in. It comes from the same Argon2id run as the PMK but
/// under its own label, so the server can check a sign-in and still can't derive the PMK.
pub fn auth_key(pass_key: &Key32) -> Key32 {
    hkdf_sha256(pass_key.as_ref(), b"paccrypt/auth", b"paccrypt/auth/v1")
}

/// Proves to the server that someone holds the recovery code, without revealing it.
pub fn recovery_auth(code: &[u8]) -> Key32 {
    hkdf_sha256(code, b"paccrypt/recovery-auth", b"paccrypt/recovery-auth/v1")
}

/// The recovery key needs both the recovery code and the account (AK).
pub fn recovery_key(code: &[u8], ak: &Key32, b: &Binding) -> Key32 {
    hkdf_sha256(
        &concat(code, ak.as_ref()),
        b"paccrypt/recovery",
        format!("paccrypt/recovery/v1|{}", b.tag()).as_bytes(),
    )
}

/// Quick-unlock key: device secret (held by a non-extractable WebCrypto key) + Argon2id(PIN) + AK.
/// Without AK (the Patchwork account) a stolen device can't brute-force the PIN offline.
pub fn device_key(device_secret: &[u8], pin_key: &Key32, ak: &Key32, b: &Binding, device_id: &str) -> Key32 {
    let ikm = concat(&concat(device_secret, pin_key.as_ref()), ak.as_ref());
    hkdf_sha256(
        &ikm,
        b"paccrypt/device",
        format!("paccrypt/device/v1|{}|{device_id}", b.tag()).as_bytes(),
    )
}

pub fn slot_key(dk: &Key32, slot: &str) -> Key32 {
    hkdf_sha256(
        dk.as_ref(),
        b"paccrypt/slot",
        format!("paccrypt/slot/v1|{slot}").as_bytes(),
    )
}

/// Short public id of a DK, used to tell when it was rotated.
pub fn key_id(k: &Key32) -> String {
    let id = hkdf_sha256(k.as_ref(), b"paccrypt/id", b"key-id");
    id[..6].iter().map(|b| format!("{b:02x}")).collect()
}

pub const RECOVERY_BYTES: usize = 20;

/// A new 160-bit recovery code, shown as 8 groups of 4 Crockford base32 characters.
pub fn new_recovery_code() -> (Zeroizing<Vec<u8>>, Zeroizing<String>) {
    let bytes = Zeroizing::new(random_bytes::<RECOVERY_BYTES>().to_vec());
    let text = crockford::group(&crockford::encode_bits(&bytes, RECOVERY_BYTES * 8), 4);
    (bytes, Zeroizing::new(text))
}

pub fn parse_recovery_code(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let clean: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if clean.len() != 32 {
        return Err(Error::invalid(
            "a recovery code has 32 characters (8 groups of 4)",
        ));
    }
    Ok(Zeroizing::new(crockford::decode(&clean, RECOVERY_BYTES)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_changes_keys() {
        let ak = random_key();
        let pk = random_key();
        let a = pmk(&ak, &pk, &Binding::new("pixelfox", "2025-06-02"));
        let b = pmk(&ak, &pk, &Binding::new("pixelf0x", "2025-06-02"));
        let c = pmk(&ak, &pk, &Binding::new("pixelfox", "2025-06-03"));
        assert_ne!(*a, *b);
        assert_ne!(*a, *c);
    }

    /// Fixed values: a change here would lock every PacCrypt account out.
    #[test]
    fn server_auth_keys_are_stable_and_separate() {
        let pk: Key32 = Zeroizing::new([7u8; 32]);
        let ak: Key32 = Zeroizing::new([9u8; 32]);
        assert_eq!(
            b64url(auth_key(&pk).as_ref()),
            "g762nltwb5j-tPrurwEsgdf3_fN_hPVEnYpHs28HEMM"
        );
        assert_eq!(
            b64url(recovery_auth(&[7u8; 20]).as_ref()),
            "od9n3cqLWqDiOCOzyIvDvrR11B5y3_co1FIB56kr6T4"
        );
        let b = Binding::new("pc:0123", "2026-12-29");
        assert_ne!(*auth_key(&pk), *pmk(&ak, &pk, &b));
        assert_ne!(*recovery_auth(&[7u8; 20]), *recovery_key(&[7u8; 20], &ak, &b));
    }

    #[test]
    fn wrap_round_trip_and_aad() {
        let k = random_key();
        let s = random_key();
        let w = wrap(&k, s.as_ref(), "aad-1");
        assert_eq!(*unwrap32(&k, &w, "aad-1").unwrap(), *s);
        assert_eq!(unwrap32(&k, &w, "aad-2").unwrap_err(), Error::BadPassword);
    }

    #[test]
    fn recovery_code_format() {
        let (bytes, text) = new_recovery_code();
        assert_eq!(text.len(), 32 + 7);
        assert_eq!(text.split('-').count(), 8);
        assert_eq!(*parse_recovery_code(&text.to_lowercase()).unwrap(), *bytes);
        assert!(parse_recovery_code("ABCD").is_err());
    }
}
