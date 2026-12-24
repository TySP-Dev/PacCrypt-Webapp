//! Attacker simulations against every format that reads untrusted bytes: bit flips, truncation,
//! garbage, KDF bombs, decompression bombs, swapped contexts and forged senders. A pass means a
//! clean error: never a panic, never plaintext, never a long hang.

use paccrypt_core::account::keyring::Keyring;
use paccrypt_core::account::{backup, envelope, Binding};
use paccrypt_core::chat::{self, Content, Identity};
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::pacshare::{self, Options};
use paccrypt_core::{engine, stream, totp, Algorithm};
use serde_json::json;
use std::time::{Duration, Instant};

/// Deterministic noise, so a failure can be reproduced.
struct Noise(u64);
impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn share(release: bool) -> (Vec<u8>, Option<String>) {
    let c = pacshare::create(
        b"the secret payload",
        &Options {
            kind: "text",
            name: "note.txt",
            mime: "text/plain",
            note: "",
            sender: "Pixel Fox",
            pickup_password: "pickup-1",
            encryption_password: "enc-22",
            release,
            totp: false,
            expires: 0,
            alg: Algorithm::Xchacha,
            params: Argon2Params::TEST,
            now: 1,
        },
    )
    .unwrap();
    (c.bytes, c.release_code.map(|c| c.to_string()))
}

fn open_share(data: &[u8], code: Option<&str>) -> Option<Vec<u8>> {
    let o = pacshare::open_meta(data, "pickup-1").ok()?;
    o.decrypt(data, "enc-22", code).ok().map(|p| p.to_vec())
}

fn text(t: &str) -> Content {
    serde_json::from_value(json!({"kind":"text","text":t,"name":"","mime":"","data":"","sent":1})).unwrap()
}

#[test]
fn every_flipped_byte_in_a_pacshare_is_refused() {
    let (good, code) = share(true);
    assert_eq!(open_share(&good, code.as_deref()).unwrap(), b"the secret payload");
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 1;
        assert!(open_share(&bad, code.as_deref()).is_none(), "byte {i} accepted");
    }
}

#[test]
fn every_truncation_of_a_pacshare_is_refused() {
    let (good, code) = share(true);
    for n in 0..good.len() {
        assert!(
            open_share(&good[..n], code.as_deref()).is_none(),
            "length {n} accepted"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert!(
        open_share(&longer, code.as_deref()).is_none(),
        "trailing data accepted"
    );
}

#[test]
fn a_share_never_opens_without_its_release_code() {
    let (data, code) = share(true);
    for c in [None, Some(""), Some("AAAAA-BBBBB"), Some("0000000000")] {
        assert!(open_share(&data, c).is_none(), "{c:?} opened it");
    }
    // One wrong character in the right code.
    let code = code.unwrap();
    let mut wrong: Vec<char> = code.chars().collect();
    wrong[0] = if wrong[0] == 'A' { 'B' } else { 'A' };
    assert!(open_share(&data, Some(&wrong.into_iter().collect::<String>())).is_none());
}

#[test]
fn every_flipped_byte_and_truncation_of_a_file_is_refused() {
    for alg in [Algorithm::Xchacha, Algorithm::AesGcm] {
        let good = stream::encrypt_all(&[7u8; 3000], "pw", alg, Argon2Params::TEST, 1024).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(stream::decrypt_all(&bad, "pw").is_err(), "{alg:?} byte {i}");
        }
        for n in 0..good.len() {
            assert!(
                stream::decrypt_all(&good[..n], "pw").is_err(),
                "{alg:?} length {n}"
            );
        }
    }
}

#[test]
fn v1_text_engines_refuse_tampering() {
    for alg in Algorithm::ALL {
        let good = engine::encrypt_bytes(alg, b"legacy", "pw", 10).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(
                engine::decrypt_bytes(alg, &bad, "pw", 10).is_err(),
                "{alg:?} byte {i}"
            );
        }
        for n in 0..good.len() {
            assert!(engine::decrypt_bytes(alg, &good[..n], "pw", 10).is_err());
        }
    }
}

#[test]
fn kdf_bombs_are_refused_before_any_work() {
    let (good, _) = share(false);
    let file = stream::encrypt_all(b"x", "pw", Algorithm::Xchacha, Argon2Params::TEST, 1024).unwrap();
    let b = Binding::new("pixelfox", "2025-06-02");
    let (kr, _, _) = Keyring::create(&b, "pass", Argon2Params::TEST, 1).unwrap();
    let t0 = Instant::now();
    for m in [u32::MAX, 1024 * 1024 * 4, 256 * 1024 + 1, 0] {
        let mut s = good.clone();
        s[5..9].copy_from_slice(&m.to_be_bytes());
        assert!(pacshare::open_meta(&s, "pickup-1").is_err());
        let mut f = file.clone();
        f[6..10].copy_from_slice(&m.to_be_bytes());
        assert!(stream::decrypt_all(&f, "pw").is_err());
        let mut v: serde_json::Value = serde_json::from_str(&kr.to_json()).unwrap();
        v["kdf"]["m"] = json!(m);
        let hostile = Keyring::parse(&v.to_string());
        assert!(hostile.and_then(|k| k.unlock_passphrase(&b, "pass")).is_err());
    }
    for (t, p) in [(255u8, 1u8), (0, 1), (1, 255), (1, 0)] {
        let mut s = good.clone();
        s[9] = t;
        s[10] = p;
        assert!(pacshare::open_meta(&s, "pickup-1").is_err());
    }
    assert!(t0.elapsed() < Duration::from_secs(2), "took {:?}", t0.elapsed());
}

#[test]
fn garbage_never_panics_a_parser() {
    let mut n = Noise(0x9E37_79B9_7F4A_7C15);
    let me = Identity::generate();
    let peer = Identity::generate().public(1);
    for round in 0..4000usize {
        let len = (n.next() % 400) as usize;
        let mut b = n.bytes(len);
        // Half the time, keep a valid magic so parsing goes past the first check.
        if round % 2 == 0 && b.len() > 12 {
            let magic: &[u8] = if round % 4 == 0 { b"PSv2" } else { b"PCF2" };
            b[..4].copy_from_slice(magic);
            b[4] = 1;
            // Out-of-range KDF cost: tests the parser, not Argon2.
            b[9] = 0;
            b[10] = 0;
        }
        let s = String::from_utf8_lossy(&b).to_string();
        assert!(pacshare::open_meta(&b, "x").is_err());
        assert!(stream::decrypt_all(&b, "x").is_err());
        assert!(backup::import(&b, "x").is_err());
        assert!(chat::open(&me, "a", "b", &peer, &b).is_err());
        assert!(envelope::parse(&s).is_err());
        assert!(Keyring::parse(&s).is_err());
        assert!(chat::parse_keycard(&format!("{}{s}", chat::KEYCARD_PREFIX), "a").is_err());
        let _ = chat::parse_chunk(&format!("{}{s}", chat::CHUNK_PREFIX));
        let _ = pacshare::from_link_fragment(&format!("ps1.{s}"));
        let _ = pacshare::normalize_release_code(&s);
        let _ = totp::Account::from_uri(&format!("otpauth://totp/{s}"));
        let _ = totp::decode_secret(&s);
    }
}

#[test]
fn hostile_otpauth_links_do_not_panic() {
    for uri in [
        "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&period=0",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=0",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=18446744073709551615",
        "otpauth://totp/%?secret=%%%&issuer=%E0%A4%A",
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
        "otpauth://totp/é%zz?secret=é",
        "otpauth://",
        "",
    ] {
        if let Ok(a) = totp::Account::from_uri(uri) {
            let code = a.code(1_700_000_000).unwrap();
            assert!((6..=8).contains(&code.len()), "{uri} gave {code}");
            assert!(a.remaining(1_700_000_000) <= a.period);
        }
    }
}

#[test]
fn chat_messages_cannot_be_forged_redirected_or_changed() {
    let (alice, bob, mallory) = (Identity::generate(), Identity::generate(), Identity::generate());
    let (a, b) = (alice.public(1), bob.public(1));
    let m = chat::seal(&alice, "alice", "bob", &[&b, &a], &text("hi")).unwrap();
    assert_eq!(chat::open(&bob, "alice", "bob", &a, &m.bytes).unwrap().text, "hi");
    // Someone else can't read it, even holding the ciphertext.
    assert!(chat::open(&mallory, "alice", "bob", &a, &m.bytes).is_err());
    // Mallory's own message can't pass as Alice's.
    let forged = chat::seal(&mallory, "alice", "bob", &[&b], &text("send money")).unwrap();
    assert!(chat::open(&bob, "alice", "bob", &a, &forged.bytes).is_err());
    // A real message can't be replayed into another conversation or direction.
    assert!(chat::open(&bob, "alice", "carol", &a, &m.bytes).is_err());
    assert!(chat::open(&bob, "carol", "bob", &a, &m.bytes).is_err());
    assert!(chat::open(&alice, "bob", "alice", &a, &m.bytes).is_err());
    for i in 0..m.bytes.len() {
        let mut bad = m.bytes.clone();
        bad[i] ^= 1;
        assert!(
            chat::open(&bob, "alice", "bob", &a, &bad).is_err(),
            "byte {i} accepted"
        );
    }
    for n in 0..m.bytes.len() {
        assert!(chat::open(&bob, "alice", "bob", &a, &m.bytes[..n]).is_err());
    }
}

#[test]
fn a_key_card_only_works_for_its_owner() {
    let mallory = Identity::generate();
    let card = mallory.keycard("mallory", 1);
    assert!(chat::parse_keycard(&card, "mallory").is_ok());
    assert!(chat::parse_keycard(&card, "alice").is_err());
}

#[test]
fn save_slots_cannot_be_swapped_or_given_to_another_account() {
    let b = Binding::new("pixelfox", "2025-06-02");
    let key = paccrypt_core::account::keys::random_key();
    let env = envelope::seal(&key, "vault", &b, 7, &json!({"items": {}}));
    assert!(envelope::open(&key, "vault", &b, &env).is_ok());
    // Served as another slot, with or without the label changed to match.
    assert!(envelope::open(&key, "notes", &b, &env).is_err());
    let mut relabelled = env.clone();
    relabelled.kind = "notes".into();
    assert!(envelope::open(&key, "notes", &b, &relabelled).is_err());
    // A faked revision number, another user, and a re-registered username.
    let mut rev = env.clone();
    rev.rev = 99;
    assert!(envelope::open(&key, "vault", &b, &rev).is_err());
    for other in [
        Binding::new("ghostbyte", "2025-06-02"),
        Binding::new("pixelfox", "2026-06-02"),
    ] {
        assert!(envelope::open(&key, "vault", &other, &env).is_err());
    }
}

#[test]
fn a_keyring_is_useless_under_another_account() {
    let b = Binding::new("pixelfox", "2025-06-02");
    let (kr, _, code) = Keyring::create(&b, "right pass", Argon2Params::TEST, 1).unwrap();
    let other = Binding::new("ghostbyte", "2025-06-02");
    assert!(kr.unlock_passphrase(&other, "right pass").is_err());
    assert!(kr.unlock_recovery(&other, &code).is_err());
    assert!(kr.unlock_passphrase(&b, "Right pass").is_err());
}

#[test]
fn decompression_bombs_are_capped() {
    // 200 MB of zeros packs into ~200 KB; the backup reader stops at 64 MB.
    let bomb = miniz_oxide::deflate::compress_to_vec(&vec![0u8; 200 * 1024 * 1024], 6);
    assert!(bomb.len() < 1024 * 1024);
    let data = stream::encrypt_all(
        &bomb,
        "pw",
        Algorithm::Xchacha,
        Argon2Params::TEST,
        stream::DEFAULT_CHUNK,
    )
    .unwrap();
    assert!(backup::import(&data, "pw").is_err());
}

#[test]
fn encrypting_twice_never_repeats_ciphertext() {
    let mut seen = std::collections::HashSet::new();
    for alg in Algorithm::ALL {
        for _ in 0..50 {
            let c = engine::encrypt_bytes(alg, b"same", "same", 1).unwrap();
            assert!(
                seen.insert(c[..32].to_vec()),
                "{alg:?} repeated its salt and nonce"
            );
        }
    }
    let codes: std::collections::HashSet<String> = (0..2000)
        .map(|_| pacshare::new_release_code().to_string())
        .collect();
    assert_eq!(codes.len(), 2000);
}
