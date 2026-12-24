//! v2 must open everything v1 produced. Vectors come from the Python engines in v1/paccrypt_algos
//! (see tests/vectors/gen_v1_vectors.py).

use paccrypt_core::kdf::V1_PBKDF2_ITERATIONS as IT;
use paccrypt_core::util::unb64;
use paccrypt_core::{engine, rsa_hybrid, Algorithm};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/v1.json")).unwrap()
}

#[test]
fn v1_text_vectors_decrypt() {
    let v = vectors();
    let items = v["text"].as_array().unwrap();
    assert_eq!(items.len(), 15);
    for t in items {
        let alg = Algorithm::parse(t["alg"].as_str().unwrap()).unwrap();
        let pt = engine::decrypt_text(
            alg,
            t["ciphertext"].as_str().unwrap(),
            t["password"].as_str().unwrap(),
            IT,
        )
        .unwrap_or_else(|e| panic!("{} {:?}: {e}", alg.id(), t["password"]));
        assert_eq!(pt.as_str(), t["plaintext"].as_str().unwrap());
    }
}

#[test]
fn v1_text_vectors_auto_detect() {
    let v = vectors();
    for t in v["text"].as_array().unwrap().iter().step_by(4) {
        let (alg, pt) = engine::decrypt_text_auto(
            t["ciphertext"].as_str().unwrap(),
            t["password"].as_str().unwrap(),
            &[IT],
        )
        .unwrap();
        assert_eq!(alg.id(), t["alg"].as_str().unwrap());
        assert_eq!(pt.as_str(), t["plaintext"].as_str().unwrap());
    }
}

#[test]
fn v1_file_vectors_decrypt() {
    let v = vectors();
    for f in v["file"].as_array().unwrap() {
        let alg = Algorithm::parse(f["alg"].as_str().unwrap()).unwrap();
        let ct = unb64(f["ciphertext_b64"].as_str().unwrap()).unwrap();
        let pt = engine::decrypt_bytes(alg, &ct, f["password"].as_str().unwrap(), IT).unwrap();
        assert_eq!(&*pt, &unb64(f["plaintext_b64"].as_str().unwrap()).unwrap());
    }
}

#[test]
fn v1_rsa_hybrid_vectors_decrypt() {
    let v = vectors();
    let key = rsa_hybrid::private_from_pem(v["rsa"]["private_pem"].as_str().unwrap()).unwrap();
    let public = rsa_hybrid::public_from_pem(v["rsa"]["public_pem"].as_str().unwrap()).unwrap();
    assert_eq!(public, key.to_public_key());
    for it in v["rsa"]["items"].as_array().unwrap() {
        let (alg, pt) = rsa_hybrid::decrypt_text(it["ciphertext"].as_str().unwrap(), &key).unwrap();
        assert_eq!(alg.id(), it["inner"].as_str().unwrap());
        assert_eq!(pt.as_str(), it["plaintext"].as_str().unwrap());
    }
}

#[test]
fn v1_wrong_password_is_bad_password() {
    let v = vectors();
    let t = &v["text"][0];
    let alg = Algorithm::parse(t["alg"].as_str().unwrap()).unwrap();
    let e = engine::decrypt_text(alg, t["ciphertext"].as_str().unwrap(), "definitely wrong", IT).unwrap_err();
    assert_eq!(e.code(), "bad_password");
}
