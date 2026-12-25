//! PacShare (PLAN §7): a self-contained share for people without a Patchwork account.
//!
//! Layout (all integers big-endian):
//! ```text
//! "PSv2" ‖ ver(1)=1 ‖ m_kib(u32) ‖ t(1) ‖ p(1) ‖ meta_salt(16) ‖ meta_nonce(24) ‖ meta_len(u32) ‖ meta_ct
//! ‖ payload chunks (STREAM, see `stream`)
//! ```
//! - Metadata (JSON) is XChaCha20-Poly1305 under Argon2id(pickup password, meta_salt); the bytes
//!   before `meta_ct` are its AAD.
//! - Payload key = HKDF-SHA256(Argon2id(encryption password, salt1) ‖ Argon2id(release code, salt2),
//!   info = "paccrypt/pacshare/v2" ‖ share id). Without the release code gate, the IKM is the first
//!   half only. The whole outer header (through `meta_ct`) is the AAD of every payload chunk.
//! - The release code is 50 random bits shown as 10 Crockford base32 characters. It is never in
//!   the share; the sender keeps it in their vault.

use crate::crockford;
use crate::engine::Algorithm;
use crate::error::{Error, Result};
use crate::kdf::{argon2id, hkdf_sha256, Argon2Params, Key32};
use crate::stream::{self, StreamDecryptor, StreamEncryptor, TAG_LEN};
use crate::totp;
use crate::util::{b64url, random_bytes, random_vec, unb64url};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"PSv2";
const FIXED: usize = 4 + 1 + 4 + 1 + 1 + 16 + 24 + 4;
pub const CHUNK: u32 = 256 * 1024;
/// Largest share we build or open (it is held in memory once).
pub const MAX_PAYLOAD: usize = 256 * 1024 * 1024;
pub const LINK_PREFIX: &str = "ps1.";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub share_id: String,
    /// "text", "file", "item" (a vault entry) or "code" (authenticator codes for a while)
    pub kind: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub note: String,
    pub sender: String,
    pub created: u64,
    /// ms since the epoch; 0 = never
    pub expires: u64,
    pub release: bool,
    pub totp: bool,
    pub compressed: bool,
    pub alg: String,
    pub kdf: KdfMeta,
    pub salt1: String,
    pub salt2: String,
    pub prefix: String,
    pub chunk: u32,
    /// Only when the authenticator gate is on (browser-checked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct KdfMeta {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

impl From<KdfMeta> for Argon2Params {
    fn from(k: KdfMeta) -> Self {
        Argon2Params {
            m_kib: k.m,
            t: k.t,
            p: k.p,
        }
    }
}

pub struct Options<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub mime: &'a str,
    pub note: &'a str,
    pub sender: &'a str,
    pub pickup_password: &'a str,
    pub encryption_password: &'a str,
    pub release: bool,
    pub totp: bool,
    pub expires: u64,
    pub alg: Algorithm,
    pub params: Argon2Params,
    pub now: u64,
}

pub struct Created {
    pub bytes: Vec<u8>,
    pub share_id: String,
    pub release_code: Option<Zeroizing<String>>,
    pub totp_secret: Option<Zeroizing<String>>,
}

pub fn new_release_code() -> Zeroizing<String> {
    let raw = Zeroizing::new(random_bytes::<7>());
    let s = crockford::encode_bits(&raw[..], 50);
    Zeroizing::new(format!("{}-{}", &s[..5], &s[5..]))
}

/// Canonical form of a typed release code (Crockford rules, dashes and case ignored).
pub fn normalize_release_code(code: &str) -> Result<Zeroizing<String>> {
    let clean: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if clean.len() != 10 {
        return Err(Error::invalid(
            "a release code has 10 characters, like K7P2Q-X9MDA",
        ));
    }
    let bytes = Zeroizing::new(crockford::decode(&clean, 7)?);
    let s = crockford::encode_bits(&bytes, 50);
    Ok(Zeroizing::new(format!("{}-{}", &s[..5], &s[5..])))
}

fn new_share_id() -> String {
    format!("PS-{}", crockford::encode_bits(&random_bytes::<3>(), 20))
}

fn payload_key(meta: &Meta, enc_pw: &str, release_code: Option<&str>) -> Result<Key32> {
    let params: Argon2Params = meta.kdf.into();
    let a1 = argon2id(enc_pw.as_bytes(), &unb64url(&meta.salt1)?, params)?;
    let mut ikm = Zeroizing::new(a1.to_vec());
    if meta.release {
        let code = normalize_release_code(release_code.unwrap_or(""))?;
        let a2 = argon2id(code.as_bytes(), &unb64url(&meta.salt2)?, params)?;
        ikm.extend_from_slice(a2.as_ref());
    }
    let info = format!("paccrypt/pacshare/v2{}", meta.share_id);
    Ok(hkdf_sha256(&ikm, b"", info.as_bytes()))
}

fn alg_id(a: Algorithm) -> &'static str {
    a.id()
}

pub fn create(payload: &[u8], o: &Options) -> Result<Created> {
    if payload.len() > MAX_PAYLOAD {
        return Err(Error::invalid("shares are limited to 256 MB"));
    }
    if o.pickup_password.is_empty() || o.encryption_password.is_empty() {
        return Err(Error::invalid("both passwords are needed"));
    }
    if o.pickup_password == o.encryption_password {
        return Err(Error::invalid(
            "use two different passwords: the pickup password only opens the label",
        ));
    }
    if !matches!(o.alg, Algorithm::Xchacha | Algorithm::AesGcm) {
        return Err(Error::Unsupported("PacShare uses XChaCha20 or AES-GCM".into()));
    }
    let share_id = new_share_id();
    let release_code = o.release.then(new_release_code);
    let totp_acct = o.totp.then(|| totp::Account::generate(&share_id, "PacShare"));
    let compressed = !matches!(o.kind, "file" | "files");
    let body: Zeroizing<Vec<u8>> = if compressed {
        Zeroizing::new(miniz_oxide::deflate::compress_to_vec(payload, 9))
    } else {
        Zeroizing::new(payload.to_vec())
    };
    let mut meta = Meta {
        share_id: share_id.clone(),
        kind: o.kind.into(),
        name: o.name.chars().take(200).collect(),
        mime: o.mime.chars().take(100).collect(),
        size: payload.len() as u64,
        note: o.note.chars().take(500).collect(),
        sender: o.sender.chars().take(64).collect(),
        created: o.now,
        expires: o.expires,
        release: o.release,
        totp: o.totp,
        compressed,
        alg: alg_id(o.alg).into(),
        kdf: KdfMeta {
            m: o.params.m_kib,
            t: o.params.t,
            p: o.params.p,
        },
        salt1: b64url(&random_vec(16)),
        salt2: b64url(&random_vec(16)),
        prefix: String::new(),
        chunk: CHUNK,
        totp_secret: totp_acct.as_ref().map(|a| a.secret.to_string()),
    };
    let key = payload_key(
        &meta,
        o.encryption_password,
        release_code.as_deref().map(|s| s.as_str()),
    )?;
    let prefix = stream::new_prefix(o.alg)?;
    meta.prefix = b64url(&prefix);

    // Outer header + encrypted metadata.
    let meta_json = Zeroizing::new(serde_json::to_vec(&meta).map_err(|e| Error::invalid(e.to_string()))?);
    let meta_salt = random_vec(16);
    let meta_nonce = random_vec(24);
    let mut out = Vec::with_capacity(FIXED + meta_json.len() + body.len() + 64);
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.extend_from_slice(&o.params.m_kib.to_be_bytes());
    out.push(o.params.t as u8);
    out.push(o.params.p as u8);
    out.extend_from_slice(&meta_salt);
    out.extend_from_slice(&meta_nonce);
    out.extend_from_slice(&((meta_json.len() + TAG_LEN) as u32).to_be_bytes());
    let mkey = argon2id(o.pickup_password.as_bytes(), &meta_salt, o.params)?;
    let c = XChaCha20Poly1305::new_from_slice(mkey.as_ref()).expect("32-byte key");
    let meta_ct = c
        .encrypt(
            XNonce::from_slice(&meta_nonce),
            Payload {
                msg: &meta_json,
                aad: &out,
            },
        )
        .map_err(|_| Error::Crypto("metadata encryption failed".into()))?;
    out.extend_from_slice(&meta_ct);

    // Payload: STREAM under the payload key, bound to the whole header.
    let mut enc = StreamEncryptor::with_key(&key, o.alg, prefix, CHUNK, out.clone())?;
    let mut chunks = body.chunks(CHUNK as usize).peekable();
    if chunks.peek().is_none() {
        out.extend(enc.push(&[], true)?);
    }
    while let Some(ch) = chunks.next() {
        let last = chunks.peek().is_none();
        out.extend(enc.push(ch, last)?);
    }
    Ok(Created {
        bytes: out,
        share_id,
        release_code,
        totp_secret: totp_acct.map(|a| a.secret),
    })
}

pub fn is_pacshare(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == MAGIC
}

/// Step 1 for the recipient: the pickup password opens the metadata.
pub struct Opened {
    pub meta: Meta,
    header_len: usize,
}

pub fn open_meta(data: &[u8], pickup_password: &str) -> Result<Opened> {
    if !is_pacshare(data) || data.len() < FIXED {
        return Err(Error::invalid("this isn't a PacShare"));
    }
    if data[4] != 1 {
        return Err(Error::Unsupported("this PacShare needs a newer PacCrypt".into()));
    }
    let m_kib = u32::from_be_bytes(data[5..9].try_into().unwrap());
    let params = Argon2Params {
        m_kib,
        t: data[9] as u32,
        p: data[10] as u32,
    };
    let meta_salt = &data[11..27];
    let meta_nonce = &data[27..51];
    let meta_len = u32::from_be_bytes(data[51..55].try_into().unwrap()) as usize;
    if meta_len > 64 * 1024 || data.len() < FIXED + meta_len {
        return Err(Error::invalid("this PacShare is damaged"));
    }
    let mkey = argon2id(pickup_password.as_bytes(), meta_salt, params)?;
    let c = XChaCha20Poly1305::new_from_slice(mkey.as_ref()).expect("32-byte key");
    let pt = Zeroizing::new(
        c.decrypt(
            XNonce::from_slice(meta_nonce),
            Payload {
                msg: &data[FIXED..FIXED + meta_len],
                aad: &data[..FIXED],
            },
        )
        .map_err(|_| Error::BadPassword)?,
    );
    let meta: Meta = serde_json::from_slice(&pt).map_err(|_| Error::invalid("this PacShare is damaged"))?;
    Ok(Opened {
        meta,
        header_len: FIXED + meta_len,
    })
}

impl Opened {
    /// Browser-checked authenticator code, ±1 window.
    pub fn check_totp(&self, code: &str, unix: u64) -> bool {
        let Some(secret) = &self.meta.totp_secret else {
            return true;
        };
        let code: String = code.chars().filter(char::is_ascii_digit).collect();
        let Ok(key) = totp::decode_secret(secret) else {
            return false;
        };
        [unix.saturating_sub(30), unix, unix + 30]
            .iter()
            .any(|t| totp::code_from_key(totp::HashAlg::Sha1, &key, 6, 30, *t) == code)
    }

    /// Final step: both secrets open the payload.
    pub fn decrypt(
        &self,
        data: &[u8],
        encryption_password: &str,
        release_code: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let key = payload_key(&self.meta, encryption_password, release_code)?;
        let alg = Algorithm::parse(&self.meta.alg)?;
        let chunk = self.meta.chunk;
        let mut dec = StreamDecryptor::with_key(
            &key,
            alg,
            unb64url(&self.meta.prefix)?,
            chunk,
            data[..self.header_len].to_vec(),
        )?;
        let body = &data[self.header_len..];
        let clen = chunk as usize + TAG_LEN;
        let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
        let mut pieces = body.chunks(clen).peekable();
        if pieces.peek().is_none() {
            return Err(Error::invalid("this PacShare is cut short"));
        }
        while let Some(p) = pieces.next() {
            let last = pieces.peek().is_none();
            out.extend_from_slice(&dec.push(p, last).map_err(|e| match e {
                Error::BadPassword if self.meta.release => Error::BadPassword,
                other => other,
            })?);
        }
        if !dec.finished() {
            return Err(Error::invalid("this PacShare is cut short"));
        }
        if self.meta.compressed {
            let raw = miniz_oxide::inflate::decompress_to_vec_with_limit(&out, MAX_PAYLOAD)
                .map_err(|_| Error::invalid("this PacShare is damaged"))?;
            return Ok(Zeroizing::new(raw));
        }
        Ok(out)
    }
}

pub fn to_link_fragment(bytes: &[u8]) -> String {
    format!("{LINK_PREFIX}{}", b64url(bytes))
}

pub fn from_link_fragment(frag: &str) -> Result<Vec<u8>> {
    let f = frag.trim_start_matches('#');
    let body = f
        .strip_prefix(LINK_PREFIX)
        .ok_or_else(|| Error::invalid("not a PacShare link"))?;
    unb64url(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts<'a>(release: bool, totp: bool) -> Options<'a> {
        Options {
            kind: "text",
            name: "note.txt",
            mime: "text/plain",
            note: "for you",
            sender: "Pixel Fox",
            pickup_password: "pickup-1",
            encryption_password: "enc-2",
            release,
            totp,
            expires: 0,
            alg: Algorithm::Xchacha,
            params: Argon2Params::TEST,
            now: 1,
        }
    }

    #[test]
    fn three_gates() {
        let msg = b"the jam server password is hunter2".repeat(20);
        let c = create(&msg, &opts(true, true)).unwrap();
        let code = c.release_code.clone().unwrap();
        assert!(!String::from_utf8_lossy(&c.bytes).contains(code.as_str()));
        assert!(open_meta(&c.bytes, "wrong").is_err());
        let o = open_meta(&c.bytes, "pickup-1").unwrap();
        assert_eq!(o.meta.share_id, c.share_id);
        assert!(o.meta.release && o.meta.totp);
        // Encryption password alone is not enough; the release code is part of the key.
        assert!(o.decrypt(&c.bytes, "enc-2", None).is_err());
        assert_eq!(
            o.decrypt(&c.bytes, "enc-2", Some("00000-00000"))
                .unwrap_err()
                .code(),
            "bad_password"
        );
        assert_eq!(
            o.decrypt(&c.bytes, "wrong", Some(&code)).unwrap_err().code(),
            "bad_password"
        );
        // Codes are case- and dash-insensitive.
        let typed = code.replace('-', "").to_lowercase();
        assert_eq!(&o.decrypt(&c.bytes, "enc-2", Some(&typed)).unwrap()[..], &msg[..]);
        // Authenticator code, ±1 window.
        let secret = c.totp_secret.unwrap();
        let key = totp::decode_secret(&secret).unwrap();
        let now = 1_700_000_000;
        let good = totp::code_from_key(totp::HashAlg::Sha1, &key, 6, 30, now - 30);
        assert!(o.check_totp(&good, now));
        assert!(!o.check_totp("000000", now) || good == "000000");
    }

    #[test]
    fn two_password_mode_files_and_links() {
        let mut o = opts(false, false);
        o.kind = "file";
        o.alg = Algorithm::AesGcm;
        let data: Vec<u8> = (0..(CHUNK as usize * 2 + 77)).map(|i| (i * 7) as u8).collect();
        let c = create(&data, &o).unwrap();
        assert!(c.release_code.is_none());
        let op = open_meta(&c.bytes, "pickup-1").unwrap();
        assert_eq!(&op.decrypt(&c.bytes, "enc-2", None).unwrap()[..], &data[..]);
        // Truncation is caught.
        let cut = &c.bytes[..c.bytes.len() - 10];
        assert!(op.decrypt(cut, "enc-2", None).is_err());
        // Link round trip.
        let empty = create(b"", &opts(false, false)).unwrap();
        let link = to_link_fragment(&empty.bytes);
        let back = from_link_fragment(&format!("#{link}")).unwrap();
        let op = open_meta(&back, "pickup-1").unwrap();
        assert!(op.decrypt(&back, "enc-2", None).unwrap().is_empty());
    }

    #[test]
    fn release_codes() {
        let c = new_release_code();
        assert_eq!(c.len(), 11);
        assert_eq!(normalize_release_code(&c.to_lowercase()).unwrap(), c);
        assert!(normalize_release_code("short").is_err());
        assert!(create(
            b"x",
            &Options {
                pickup_password: "same",
                encryption_password: "same",
                ..opts(true, false)
            }
        )
        .is_err());
    }
}
