//! Prints v2-made ciphertext as JSON so v1's Python engines can be checked against it
//! (v2 → v1 direction). Used by tests/vectors/check_v2_in_v1.py.
use paccrypt_core::{engine, kdf::V1_PBKDF2_ITERATIONS as IT, rsa_hybrid, Algorithm};

fn main() {
    let key = rsa_hybrid::generate(2048).unwrap();
    let mut items = Vec::new();
    for alg in Algorithm::ALL {
        for (pt, pw) in [("v2 → v1 ✓", "password"), ("ünï", "ünïcødé")] {
            items.push(
                serde_json::json!({"alg": alg.id(), "password": pw, "plaintext": pt,
                "ciphertext": engine::encrypt_text(alg, pt, pw, IT).unwrap()}),
            );
        }
    }
    let public = key.to_public_key();
    let rsa: Vec<_> = Algorithm::ALL
        .iter()
        .map(|a| serde_json::json!({"inner": a.id(), "plaintext": "rsa ✓", "ciphertext": rsa_hybrid::encrypt_text("rsa ✓", &public, *a).unwrap()}))
        .collect();
    let out = serde_json::json!({"text": items, "rsa": {"private_pem": rsa_hybrid::private_to_pem(&key).unwrap().as_str(), "items": rsa}});
    println!("{out}");
}
