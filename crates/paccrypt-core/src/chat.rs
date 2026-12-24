//! Secure Chat Share (PLAN §6): account-tied identity keys, key cards, safety numbers and the
//! per-recipient envelope carried in Patchwork chat messages.
//!
//! Envelope (big-endian):
//! ```text
//! ver(1)=1 ‖ type(1) ‖ msg_id(8) ‖ eph_pub(32) ‖ nonce(24) ‖ n(1) ‖ n × (key_id(8) ‖ wrapped_ck(48))
//! ‖ ct_len(u32) ‖ ct ‖ sig(64)
//! ```
//! - CK is random. Each recipient (the sender included, to read their own history) gets CK
//!   wrapped with XChaCha20-Poly1305 under HKDF(X25519(eph, recipient), salt = eph_pub ‖ rcpt_pub,
//!   info = "paccrypt-chat-v1"); `key_id` = SHA-256(rcpt_pub)[..8].
//! - ct = XChaCha20-Poly1305(CK, nonce, deflate(json)), AAD = header ‖ "|from|to".
//! - sig = Ed25519 over everything before it ‖ "|from|to", so a message replayed into another
//!   conversation, or from another account, fails.

use crate::error::{Error, Result};
use crate::kdf::hkdf_sha256;
use crate::util::{b64url, random_bytes, unb64url};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Marks PacCrypt's own lines in Patchwork chat (must match `chat/service.ts`). Kept short:
/// every character here comes out of the 500 a message may have.
pub const KEYCARD_PREFIX: &str = "PCKEY1.";
pub const CHUNK_PREFIX: &str = "PCMSG1.";
/// Patchwork chat messages are at most 500 characters.
pub const MAX_MESSAGE: usize = 500;

/// Private identity: X25519 secret ‖ Ed25519 seed (64 bytes), kept in the vault.
pub struct Identity {
    x: StaticSecret,
    ed: SigningKey,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicIdentity {
    pub x_pub: String,
    pub ed_pub: String,
    pub created: u64,
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_bytes(&Zeroizing::new(random_bytes::<64>())[..]).expect("64 bytes")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != 64 {
            return Err(Error::BadKey("identity key has the wrong length".into()));
        }
        let mut x = Zeroizing::new([0u8; 32]);
        let mut e = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&b[..32]);
        e.copy_from_slice(&b[32..]);
        Ok(Self {
            x: StaticSecret::from(*x),
            ed: SigningKey::from_bytes(&e),
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(64));
        v.extend_from_slice(self.x.as_bytes());
        v.extend_from_slice(self.ed.as_bytes());
        v
    }

    pub fn public(&self, created: u64) -> PublicIdentity {
        PublicIdentity {
            x_pub: b64url(PublicKey::from(&self.x).as_bytes()),
            ed_pub: b64url(self.ed.verifying_key().as_bytes()),
            created,
        }
    }

    /// `PCKEY1.` + b64url(ver ‖ x_pub ‖ ed_pub ‖ created(u64) ‖ sig): about 190 characters.
    pub fn keycard(&self, username: &str, created: u64) -> String {
        let x = PublicKey::from(&self.x);
        let ed = self.ed.verifying_key();
        let mut body = vec![1u8];
        body.extend_from_slice(x.as_bytes());
        body.extend_from_slice(ed.as_bytes());
        body.extend_from_slice(&created.to_be_bytes());
        let sig = self.ed.sign(&card_msg(username, &body[1..]));
        body.extend_from_slice(&sig.to_bytes());
        format!("{KEYCARD_PREFIX}{}", b64url(&body))
    }
}

fn card_msg(username: &str, keys_and_created: &[u8]) -> Vec<u8> {
    let mut m = b"paccrypt-keycard-v1".to_vec();
    m.extend_from_slice(username.as_bytes());
    m.push(0);
    m.extend_from_slice(keys_and_created);
    m
}

/// Checks a key card sent by `username` (Patchwork authenticates the sender of every message).
pub fn parse_keycard(text: &str, username: &str) -> Result<PublicIdentity> {
    let body = text
        .trim()
        .strip_prefix(KEYCARD_PREFIX)
        .ok_or_else(|| Error::invalid("not a PacCrypt key card"))?;
    let b = unb64url(body)?;
    if b.len() != 1 + 32 + 32 + 8 + 64 || b[0] != 1 {
        return Err(Error::invalid(
            "this key card is damaged or from a newer PacCrypt",
        ));
    }
    let ed = VerifyingKey::from_bytes(b[33..65].try_into().unwrap())
        .map_err(|_| Error::BadKey("bad signing key".into()))?;
    let sig = Signature::from_bytes(b[73..137].try_into().unwrap());
    ed.verify(&card_msg(username, &b[1..73]), &sig)
        .map_err(|_| Error::BadKey("the key card's signature doesn't match its sender".into()))?;
    Ok(PublicIdentity {
        x_pub: b64url(&b[1..33]),
        ed_pub: b64url(&b[33..65]),
        created: u64::from_be_bytes(b[65..73].try_into().unwrap()),
    })
}

/// 60 digits (12 groups of 5) both players see; equal numbers mean no one is in the middle.
pub fn safety_number(a_user: &str, a: &PublicIdentity, b_user: &str, b: &PublicIdentity) -> String {
    let mut parts = [(a_user, a), (b_user, b)];
    parts.sort_by(|x, y| x.0.cmp(y.0));
    let mut h = Sha512::new();
    h.update(b"paccrypt-safety-v1");
    for (u, k) in parts {
        h.update(u.as_bytes());
        h.update([0]);
        h.update(k.x_pub.as_bytes());
        h.update(k.ed_pub.as_bytes());
    }
    let d = h.finalize();
    (0..12)
        .map(|i| {
            let c = &d[i * 5..i * 5 + 5];
            let n = c.iter().fold(0u64, |acc, x| (acc << 8) | *x as u64) % 100_000;
            format!("{n:05}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn key_id(x_pub: &[u8]) -> [u8; 8] {
    Sha256::digest(x_pub)[..8].try_into().unwrap()
}

/// Sender: (eph secret, rcpt pub). Recipient: (own secret, eph pub). Same shared secret.
fn wrap_key(
    secret: &StaticSecret,
    other: &[u8; 32],
    eph_pub: &[u8; 32],
    rcpt: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let shared = Zeroizing::new(secret.diffie_hellman(&PublicKey::from(*other)).to_bytes());
    let mut salt = eph_pub.to_vec();
    salt.extend_from_slice(rcpt);
    hkdf_sha256(&shared[..], &salt, b"paccrypt-chat-v1")
}

fn ctx_tail(from: &str, to: &str) -> Vec<u8> {
    format!("|{from}|{to}").into_bytes()
}

fn pub32(s: &str) -> Result<[u8; 32]> {
    unb64url(s)?
        .try_into()
        .map_err(|_| Error::BadKey("bad public key".into()))
}

/// The decrypted content of a message.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Content {
    /// "text", "file", "offer", "offer-end", "item" (a vault entry) or "code" (timed codes)
    pub kind: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mime: String,
    /// File bytes, base64url.
    #[serde(default)]
    pub data: String,
    pub sent: u64,
}

pub struct Sealed {
    pub msg_id: String,
    pub bytes: Vec<u8>,
}

/// Encrypts `content` for `recipients` (public X25519 keys, the sender's own included).
pub fn seal(
    me: &Identity,
    from: &str,
    to: &str,
    recipients: &[&PublicIdentity],
    content: &Content,
) -> Result<Sealed> {
    if recipients.is_empty() || recipients.len() > 16 {
        return Err(Error::invalid("1–16 recipients"));
    }
    let ck = Zeroizing::new(random_bytes::<32>());
    let eph = StaticSecret::from(random_bytes::<32>());
    let eph_pub = *PublicKey::from(&eph).as_bytes();
    let msg_id = random_bytes::<8>();
    let nonce = random_bytes::<24>();
    let mut out = vec![1u8, if content.kind == "file" { 2 } else { 1 }];
    out.extend_from_slice(&msg_id);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&nonce);
    out.push(recipients.len() as u8);
    for r in recipients {
        let rp = pub32(&r.x_pub)?;
        let wk = wrap_key(&eph, &rp, &eph_pub, &rp);
        let c = XChaCha20Poly1305::new_from_slice(&wk[..]).expect("32-byte key");
        let w = c
            .encrypt(XNonce::from_slice(&[0u8; 24]), &ck[..])
            .map_err(|_| Error::Crypto("wrap failed".into()))?;
        out.extend_from_slice(&key_id(&rp));
        out.extend_from_slice(&w);
    }
    let json = Zeroizing::new(serde_json::to_vec(content).map_err(|e| Error::invalid(e.to_string()))?);
    let packed = Zeroizing::new(miniz_oxide::deflate::compress_to_vec(&json, 9));
    let mut aad = out.clone();
    aad.extend_from_slice(&ctx_tail(from, to));
    let c = XChaCha20Poly1305::new_from_slice(&ck[..]).expect("32-byte key");
    let ct = c
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &packed,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Crypto("encryption failed".into()))?;
    out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&ct);
    let mut signed = out.clone();
    signed.extend_from_slice(&ctx_tail(from, to));
    out.extend_from_slice(&me.ed.sign(&signed).to_bytes());
    Ok(Sealed {
        msg_id: crate::util::hex(&msg_id),
        bytes: out,
    })
}

/// Verifies (with the sender's pinned Ed25519 key) and decrypts a message for `me`.
pub fn open(me: &Identity, from: &str, to: &str, sender: &PublicIdentity, data: &[u8]) -> Result<Content> {
    let bad = || Error::invalid("this message is damaged");
    if data.len() < 1 + 1 + 8 + 32 + 24 + 1 + 4 + 64 || data[0] != 1 {
        return Err(bad());
    }
    let (body, sig) = data.split_at(data.len() - 64);
    let vk = VerifyingKey::from_bytes(&pub32(&sender.ed_pub)?)
        .map_err(|_| Error::BadKey("bad signing key".into()))?;
    let mut signed = body.to_vec();
    signed.extend_from_slice(&ctx_tail(from, to));
    vk.verify(&signed, &Signature::from_bytes(sig.try_into().unwrap()))
        .map_err(|_| Error::BadKey("the signature doesn't match the sender's key".into()))?;
    let eph_pub: [u8; 32] = body[10..42].try_into().unwrap();
    let nonce = &body[42..66];
    let n = body[66] as usize;
    let list_end = 67 + n * 56;
    if body.len() < list_end + 4 {
        return Err(bad());
    }
    let my_pub = *PublicKey::from(&me.x).as_bytes();
    let my_id = key_id(&my_pub);
    let entry = (0..n)
        .map(|i| &body[67 + i * 56..67 + (i + 1) * 56])
        .find(|e| e[..8] == my_id)
        .ok_or_else(|| Error::BadKey("this message wasn't encrypted for your key".into()))?;
    let wk = wrap_key(&me.x, &eph_pub, &eph_pub, &my_pub);
    let ck = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(&wk[..])
            .expect("32-byte key")
            .decrypt(XNonce::from_slice(&[0u8; 24]), &entry[8..])
            .map_err(|_| Error::BadPassword)?,
    );
    let ct_len = u32::from_be_bytes(body[list_end..list_end + 4].try_into().unwrap()) as usize;
    if body.len() != list_end + 4 + ct_len {
        return Err(bad());
    }
    let mut aad = body[..list_end].to_vec();
    aad.extend_from_slice(&ctx_tail(from, to));
    let packed = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(&ck[..])
            .expect("32-byte key")
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &body[list_end + 4..],
                    aad: &aad,
                },
            )
            .map_err(|_| Error::BadPassword)?,
    );
    let json = Zeroizing::new(
        miniz_oxide::inflate::decompress_to_vec_with_limit(&packed, 8 * 1024 * 1024).map_err(|_| bad())?,
    );
    serde_json::from_slice(&json).map_err(|_| bad())
}

/// Splits an envelope into chat messages: `PCMSG1.<msg_id>.<i>/<n>.<part>`, each ≤ 500 chars.
pub fn chunk(msg_id: &str, bytes: &[u8], max_chunks: usize) -> Result<Vec<String>> {
    let text = b64url(bytes);
    let head = CHUNK_PREFIX.chars().count() + msg_id.len() + 8;
    let per = MAX_MESSAGE - head;
    let n = text.len().div_ceil(per).max(1);
    if n > max_chunks {
        return Err(Error::invalid(format!(
            "too long for chat: it needs {n} messages and the limit is {max_chunks}; send it as a file instead"
        )));
    }
    Ok((0..n)
        .map(|i| {
            format!(
                "{CHUNK_PREFIX}{msg_id}.{}/{n}.{}",
                i + 1,
                &text[i * per..((i + 1) * per).min(text.len())]
            )
        })
        .collect())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Chunk {
    pub msg_id: String,
    pub index: usize,
    pub total: usize,
    pub part: String,
}

pub fn parse_chunk(line: &str) -> Option<Chunk> {
    let rest = line.trim().strip_prefix(CHUNK_PREFIX)?;
    let mut it = rest.splitn(3, '.');
    let msg_id = it.next()?.to_string();
    let (i, n) = it.next()?.split_once('/')?;
    let part = it.next()?.to_string();
    let (index, total) = (i.parse().ok()?, n.parse().ok()?);
    if msg_id.len() != 16 || index == 0 || index > total || total > 64 {
        return None;
    }
    Some(Chunk {
        msg_id,
        index,
        total,
        part,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(t: &str) -> Content {
        Content {
            kind: "text".into(),
            text: t.into(),
            name: String::new(),
            mime: String::new(),
            data: String::new(),
            sent: 1,
        }
    }

    #[test]
    fn keycards_bind_to_the_username() {
        let id = Identity::generate();
        let card = id.keycard("pixelfox", 42);
        assert!(card.chars().count() < MAX_MESSAGE);
        let p = parse_keycard(&card, "pixelfox").unwrap();
        assert_eq!(p, id.public(42));
        assert!(parse_keycard(&card, "ghostbyte").is_err());
        let back = Identity::from_bytes(&id.to_bytes()).unwrap();
        assert_eq!(back.public(42), id.public(42));
    }

    #[test]
    fn safety_numbers_match_both_ways() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (pa, pb) = (a.public(1), b.public(1));
        let s1 = safety_number("pixelfox", &pa, "ghostbyte", &pb);
        let s2 = safety_number("ghostbyte", &pb, "pixelfox", &pa);
        assert_eq!(s1, s2);
        assert_eq!(s1.replace(' ', "").len(), 60);
        let c = Identity::generate();
        assert_ne!(s1, safety_number("pixelfox", &pa, "ghostbyte", &c.public(1)));
    }

    #[test]
    fn envelope_round_trip_and_binding() {
        let (alice, bob, eve) = (Identity::generate(), Identity::generate(), Identity::generate());
        let (pa, pb) = (alice.public(1), bob.public(1));
        let s = seal(
            &alice,
            "pixelfox",
            "ghostbyte",
            &[&pb, &pa],
            &content("jam server: hunter2"),
        )
        .unwrap();
        // Bob reads it; Alice reads her own copy; Eve can't.
        assert_eq!(
            open(&bob, "pixelfox", "ghostbyte", &pa, &s.bytes).unwrap().text,
            "jam server: hunter2"
        );
        assert_eq!(
            open(&alice, "pixelfox", "ghostbyte", &pa, &s.bytes).unwrap().text,
            "jam server: hunter2"
        );
        assert!(open(&eve, "pixelfox", "ghostbyte", &pa, &s.bytes).is_err());
        // Replayed into another conversation, or claimed by another sender: refused.
        assert!(open(&bob, "pixelfox", "cherrybit", &pa, &s.bytes).is_err());
        assert!(open(&bob, "pixelfox", "ghostbyte", &eve.public(1), &s.bytes).is_err());
        // Tampering is caught.
        let mut t = s.bytes.clone();
        t[80] ^= 1;
        assert!(open(&bob, "pixelfox", "ghostbyte", &pa, &t).is_err());
    }

    #[test]
    fn chunks() {
        let a = Identity::generate();
        let pa = a.public(1);
        let s = seal(&a, "a", "b", &[&pa], &content(&"x".repeat(50))).unwrap();
        let lines = chunk(&s.msg_id, &s.bytes, 8).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines.iter().all(|l| l.chars().count() <= MAX_MESSAGE));
        let random: String = (0..3000)
            .map(|i| char::from(b'a' + ((i * 7919) % 26) as u8))
            .collect();
        let big = seal(
            &a,
            "a",
            "b",
            &[&pa],
            &Content {
                data: crate::util::b64url(&crate::util::random_vec(1500)),
                kind: "file".into(),
                ..content(&random)
            },
        )
        .unwrap();
        let lines = chunk(&big.msg_id, &big.bytes, 16).unwrap();
        assert!(lines.len() > 1 && lines.iter().all(|l| l.chars().count() <= MAX_MESSAGE));
        let parsed: Vec<Chunk> = lines.iter().map(|l| parse_chunk(l).unwrap()).collect();
        let joined: String = parsed.iter().map(|c| c.part.as_str()).collect();
        assert_eq!(unb64url(&joined).unwrap(), big.bytes);
        assert!(chunk(&big.msg_id, &big.bytes, 2).is_err());
        assert!(parse_chunk("hello").is_none());
    }
}
