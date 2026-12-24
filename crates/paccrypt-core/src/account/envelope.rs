//! The slot envelope `{ v, kind, rev, nonce, ct }`: a JSON document, deflated, then sealed with
//! XChaCha20-Poly1305 under the slot's sub-key. AAD = slot ‖ username ‖ memberSince ‖ schema ‖ rev,
//! so a slot swapped for another, moved to another account or rolled back to an old rev fails.

use super::keys;
use super::Binding;
use crate::error::{Error, Result};
use crate::kdf::Key32;
use crate::util::{b64url, unb64url};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA: u32 = 1;
const MAX_INFLATED: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub kind: String,
    pub rev: u64,
    pub nonce: String,
    pub ct: String,
}

fn aad(slot: &str, b: &Binding, rev: u64) -> String {
    format!("paccrypt/slot/v1|{slot}|{}|{SCHEMA}|{rev}", b.tag())
}

pub fn seal(key: &Key32, slot: &str, b: &Binding, rev: u64, doc: &Value) -> Envelope {
    let json = zeroize::Zeroizing::new(serde_json::to_vec(doc).expect("JSON value serialises"));
    let packed = zeroize::Zeroizing::new(miniz_oxide::deflate::compress_to_vec(&json, 6));
    let (n, c) = keys::seal(key, &packed, aad(slot, b, rev).as_bytes());
    Envelope {
        v: 1,
        kind: slot.into(),
        rev,
        nonce: b64url(&n),
        ct: b64url(&c),
    }
}

/// About how many bytes `doc` takes once sealed and written as JSON (never less).
pub fn sealed_len(doc: &Value) -> usize {
    let json = zeroize::Zeroizing::new(serde_json::to_vec(doc).expect("JSON value serialises"));
    let packed = zeroize::Zeroizing::new(miniz_oxide::deflate::compress_to_vec(&json, 6));
    packed.len() * 4 / 3 + 256
}

pub fn open(key: &Key32, slot: &str, b: &Binding, env: &Envelope) -> Result<Value> {
    if env.v != 1 {
        return Err(Error::Unsupported(format!("slot envelope v{}", env.v)));
    }
    if env.kind != slot {
        return Err(Error::invalid(format!(
            "expected the {slot} slot, found {}",
            env.kind
        )));
    }
    let packed = keys::open(
        key,
        &unb64url(&env.nonce)?,
        &unb64url(&env.ct)?,
        aad(slot, b, env.rev).as_bytes(),
    )?;
    let json = zeroize::Zeroizing::new(
        miniz_oxide::inflate::decompress_to_vec_with_limit(&packed, MAX_INFLATED)
            .map_err(|_| Error::invalid("slot data is damaged"))?,
    );
    serde_json::from_slice(&json).map_err(|_| Error::invalid("slot data is not JSON"))
}

pub fn parse(json: &str) -> Result<Envelope> {
    serde_json::from_str(json).map_err(|e| Error::invalid(format!("envelope: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn seal_open_and_bindings() {
        let k = keys::random_key();
        let b = Binding::new("pixelfox", "2025-06-02");
        let doc = json!({"items": {"a": {"id": "a", "n": "ü".repeat(500)}}});
        let env = seal(&k, "vault", &b, 7, &doc);
        assert!(env.ct.len() < 1000, "compressed before encryption");
        assert_eq!(open(&k, "vault", &b, &env).unwrap(), doc);
        // Wrong slot name, wrong account, rolled-back rev.
        let mut moved = env.clone();
        moved.kind = "notes".into();
        assert!(open(&k, "notes", &b, &moved).is_err());
        assert!(open(&k, "vault", &Binding::new("ghostbyte", "2025-06-02"), &env).is_err());
        let mut rolled = env.clone();
        rolled.rev = 6;
        assert!(open(&k, "vault", &b, &rolled).is_err());
    }
}
