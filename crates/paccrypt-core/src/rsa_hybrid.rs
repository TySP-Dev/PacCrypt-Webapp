//! RSA-4096 hybrid in the v1 layout (text only, as in v1):
//!
//! `base64( u16_be(len(rsa_ct)) ‖ rsa_ct ‖ {"alg": "<inner>"} ‖ 0x00 ‖ <inner engine base64 text> )`
//!
//! `rsa_ct` is RSA-OAEP(SHA-256, MGF1-SHA-256) over a random 32-byte key. v1 then used the
//! **hex string of that key as the inner engine's password** (PBKDF2 at 200k), so v2 does too.

use crate::engine::{self, Algorithm};
use crate::error::{Error, Result};
use crate::kdf::V1_PBKDF2_ITERATIONS;
use crate::util::{b64, hex, random_bytes, unb64};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const KEY_BITS: usize = 4096;

pub fn generate(bits: usize) -> Result<RsaPrivateKey> {
    if !(2048..=4096).contains(&bits) {
        return Err(Error::invalid("RSA key size must be 2048-4096 bits"));
    }
    RsaPrivateKey::new(&mut rand::rngs::OsRng, bits).map_err(|e| Error::Crypto(e.to_string()))
}

/// PKCS#1 "RSA PRIVATE KEY" PEM, as v1 exported (TraditionalOpenSSL, unencrypted).
pub fn private_to_pem(key: &RsaPrivateKey) -> Result<Zeroizing<String>> {
    key.to_pkcs1_pem(LineEnding::LF)
        .map_err(|e| Error::Crypto(e.to_string()))
}

/// SubjectPublicKeyInfo "PUBLIC KEY" PEM, as v1 exported.
pub fn public_to_pem(key: &RsaPublicKey) -> Result<String> {
    key.to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::Crypto(e.to_string()))
}

pub fn private_from_pem(pem: &str) -> Result<RsaPrivateKey> {
    let pem = pem.trim();
    RsaPrivateKey::from_pkcs1_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs8_pem(pem))
        .map_err(|_| Error::BadKey("not an unencrypted RSA private key PEM".into()))
}

pub fn public_from_pem(pem: &str) -> Result<RsaPublicKey> {
    let pem = pem.trim();
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .or_else(|_| private_from_pem(pem).map(|k| k.to_public_key()))
        .map_err(|_| Error::BadKey("not an RSA public key PEM".into()))
}

/// Short fingerprint for display: first 8 bytes of SHA-256 over the modulus, hex in pairs.
pub fn fingerprint(key: &RsaPublicKey) -> String {
    use sha2::Digest;
    let d = Sha256::digest(key.n().to_bytes_be());
    d[..8]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn encrypt_text(plaintext: &str, public: &RsaPublicKey, inner: Algorithm) -> Result<String> {
    let aes_key = Zeroizing::new(random_bytes::<32>());
    let enc_key = public
        .encrypt(&mut rand::rngs::OsRng, Oaep::new::<Sha256>(), aes_key.as_ref())
        .map_err(|e| Error::Crypto(e.to_string()))?;
    let password = Zeroizing::new(hex(aes_key.as_ref()));
    let inner_b64 = engine::encrypt_text(inner, plaintext, &password, V1_PBKDF2_ITERATIONS)?;
    let header = format!("{{\"alg\": \"{}\"}}", inner.id());
    let mut payload = Vec::with_capacity(2 + enc_key.len() + header.len() + 1 + inner_b64.len());
    payload.extend_from_slice(&(enc_key.len() as u16).to_be_bytes());
    payload.extend_from_slice(&enc_key);
    payload.extend_from_slice(header.as_bytes());
    payload.push(0);
    payload.extend_from_slice(inner_b64.as_bytes());
    Ok(b64(&payload))
}

#[derive(serde::Deserialize)]
struct Header {
    alg: String,
}

pub fn decrypt_text(ciphertext: &str, private: &RsaPrivateKey) -> Result<(Algorithm, Zeroizing<String>)> {
    let raw = unb64(ciphertext)?;
    if raw.len() < 2 {
        return Err(Error::invalid("RSA hybrid data is too short"));
    }
    let n = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let rest = raw.get(2..).unwrap_or_default();
    if rest.len() < n {
        return Err(Error::invalid("RSA hybrid data is truncated"));
    }
    let (enc_key, rest) = rest.split_at(n);
    let zero = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::invalid("RSA hybrid header missing"))?;
    let header: Header =
        serde_json::from_slice(&rest[..zero]).map_err(|_| Error::invalid("RSA hybrid header is not JSON"))?;
    let inner = Algorithm::parse(&header.alg)?;
    let inner_b64 =
        std::str::from_utf8(&rest[zero + 1..]).map_err(|_| Error::invalid("inner data is not text"))?;
    let aes_key = Zeroizing::new(
        private
            .decrypt(Oaep::new::<Sha256>(), enc_key)
            .map_err(|_| Error::BadPassword)?,
    );
    let password = Zeroizing::new(hex(&aes_key));
    let pt = engine::decrypt_text(inner, inner_b64, &password, V1_PBKDF2_ITERATIONS)?;
    Ok((inner, pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_pem() {
        let key = generate(2048).unwrap();
        let pem = private_to_pem(&key).unwrap();
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
        let key2 = private_from_pem(&pem).unwrap();
        let pub_pem = public_to_pem(&key2.to_public_key()).unwrap();
        assert!(pub_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        let public = public_from_pem(&pub_pem).unwrap();
        for inner in Algorithm::ALL {
            let ct = encrypt_text("hybrid ✓", &public, inner).unwrap();
            let (alg, pt) = decrypt_text(&ct, &key2).unwrap();
            assert_eq!((alg, pt.as_str()), (inner, "hybrid ✓"));
        }
        let other = generate(2048).unwrap();
        let ct = encrypt_text("x", &public, Algorithm::AesGcm).unwrap();
        assert_eq!(decrypt_text(&ct, &other).unwrap_err(), Error::BadPassword);
        assert_eq!(fingerprint(&public).len(), 23);
    }

    #[test]
    fn rejects_bad_pem() {
        assert_eq!(private_from_pem("nope").unwrap_err().code(), "bad_key");
        assert_eq!(public_from_pem("nope").unwrap_err().code(), "bad_key");
    }
}
