//! `.pacbackup`: every slot document, encrypted with a password the user picks (PCF2 with
//! Argon2id). Restoring merges into whatever profile is unlocked, on any account, so it is
//! also the way out if a Patchwork account is deleted.

use super::Binding;
use crate::engine::Algorithm;
use crate::error::{Error, Result};
use crate::kdf::Argon2Params;
use crate::stream;
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub const MAGIC: &str = "paccrypt-backup";

pub fn export(
    docs: &Value,
    from: &Binding,
    password: &str,
    params: Argon2Params,
    now: u64,
) -> Result<Vec<u8>> {
    let body = Zeroizing::new(
        serde_json::to_vec(&json!({"magic": MAGIC, "v": 1, "from": from, "created": now, "docs": docs}))
            .expect("serialises"),
    );
    let packed = Zeroizing::new(miniz_oxide::deflate::compress_to_vec(&body, 6));
    stream::encrypt_all(
        &packed,
        password,
        Algorithm::Xchacha,
        params,
        stream::DEFAULT_CHUNK,
    )
}

pub struct Restored {
    pub docs: Value,
    pub from: Binding,
    pub created: u64,
}

pub fn import(data: &[u8], password: &str) -> Result<Restored> {
    let packed = stream::decrypt_all(data, password)?;
    let body = Zeroizing::new(
        miniz_oxide::inflate::decompress_to_vec_with_limit(&packed, 64 * 1024 * 1024)
            .map_err(|_| Error::invalid("backup is damaged"))?,
    );
    let v: Value = serde_json::from_slice(&body).map_err(|_| Error::invalid("backup is damaged"))?;
    if v["magic"] != MAGIC {
        return Err(Error::invalid("this is not a PacCrypt backup"));
    }
    Ok(Restored {
        from: serde_json::from_value(v["from"].clone()).map_err(|_| Error::invalid("backup is damaged"))?,
        created: v["created"].as_u64().unwrap_or(0),
        docs: v["docs"].clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let docs = json!({"vault": {"items": {"a": {"id": "a", "secret": "s"}}}});
        let b = Binding::new("pixelfox", "2025-06-02");
        let bytes = export(&docs, &b, "backup pw", Argon2Params::TEST, 5).unwrap();
        assert!(stream::is_pcf2(&bytes));
        let r = import(&bytes, "backup pw").unwrap();
        assert_eq!(r.docs, docs);
        assert_eq!(r.from, b);
        assert!(import(&bytes, "nope").is_err());
    }
}
