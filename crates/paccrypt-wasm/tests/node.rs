//! Run with `wasm-pack test --node crates/paccrypt-wasm`.
use paccrypt_wasm::*;
use wasm_bindgen_test::*;

#[wasm_bindgen_test]
fn text_round_trip_all_algorithms() {
    for a in ["aes_gcm", "aes_cbc", "xchacha"] {
        let ct = encrypt_text(a, "pellets 🍒", "pw", 1000).unwrap();
        let out = decrypt_text("auto", &ct, "pw", 1000).unwrap();
        let text = js_sys::Reflect::get(&out, &"text".into())
            .unwrap()
            .as_string()
            .unwrap();
        assert_eq!(text, "pellets 🍒");
    }
}

#[wasm_bindgen_test]
fn rsa_handles_never_expose_private_key_by_default() {
    let h = rsa_generate(2048).unwrap();
    let ct = rsa_encrypt_text(h, "hybrid", "xchacha").unwrap();
    let out = rsa_decrypt_text(h, &ct).unwrap();
    assert_eq!(
        js_sys::Reflect::get(&out, &"text".into())
            .unwrap()
            .as_string()
            .unwrap(),
        "hybrid"
    );
    let info = rsa_info(h).unwrap();
    let pem = js_sys::Reflect::get(&info, &"publicPem".into())
        .unwrap()
        .as_string()
        .unwrap();
    assert!(pem.contains("PUBLIC KEY") && !pem.contains("PRIVATE"));
    let pub_only = rsa_import(&pem).unwrap();
    assert!(rsa_decrypt_text(pub_only, &ct).is_err());
    keys_clear();
    assert_eq!(handle_count(), 0);
    assert!(rsa_encrypt_text(h, "x", "aes_gcm").is_err());
}

#[wasm_bindgen_test]
fn stream_round_trip() {
    let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    let e = stream_encrypt_begin("pw", "xchacha", 8, 1024).unwrap();
    let mut out = stream_header(e).unwrap();
    let chunks: Vec<&[u8]> = data.chunks(1024).collect();
    for (i, c) in chunks.iter().enumerate() {
        out.extend(stream_push(e, c, i + 1 == chunks.len()).unwrap());
    }
    assert!(file_is_chunked(&out));
    let begin = stream_decrypt_begin("pw", &out).unwrap();
    let get = |k: &str| js_sys::Reflect::get(&begin, &k.into()).unwrap().as_f64().unwrap() as usize;
    let (h, hl, cl) = (get("handle") as u32, get("headerLen"), get("chunkLen"));
    let body = &out[hl..];
    let parts: Vec<&[u8]> = body.chunks(cl).collect();
    let mut plain = Vec::new();
    for (i, c) in parts.iter().enumerate() {
        plain.extend(stream_push(h, c, i + 1 == parts.len()).unwrap());
    }
    assert_eq!(plain, data);
}
