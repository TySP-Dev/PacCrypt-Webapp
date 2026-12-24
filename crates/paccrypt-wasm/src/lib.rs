//! wasm-bindgen bindings over `paccrypt-core`. Runs inside the crypto web worker only.
//!
//! **Opaque handles:** keys live in a registry inside WASM memory and JavaScript only ever holds
//! a `u32` handle. Private key bytes leave WASM only through an explicit export call
//! (`rsa_private_pem`). `keys_clear()` (lock) drops and zeroizes everything.
//!
//! Errors are thrown as `Error("code: message")`; the worker splits the code out for the UI.

use paccrypt_core::kdf::{Argon2Params, BASE_PBKDF2_ITERATIONS};
use paccrypt_core::password::{self, PasswordOptions};
use paccrypt_core::stream::{self, StreamDecryptor, StreamEncryptor};
use paccrypt_core::{engine, rsa_hybrid, Algorithm, Error};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::HashMap;
use wasm_bindgen::prelude::*;

mod account;
mod chat;
mod handles;
mod item;
mod share;
mod vault;

pub(crate) use handles::{drop_handle, insert, with, Slot};

pub(crate) fn js_err(e: Error) -> JsError {
    JsError::new(&e.to_string())
}

pub(crate) type JsResult<T> = Result<T, JsError>;

pub(crate) fn to_js<T: Serialize>(v: &T) -> JsResult<JsValue> {
    v.serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| JsError::new(&format!("crypto: {e}")))
}

fn alg(id: &str) -> JsResult<Algorithm> {
    Algorithm::parse(id).map_err(js_err)
}

#[wasm_bindgen]
pub fn hello(name: &str) -> String {
    paccrypt_core::hello(name)
}

#[wasm_bindgen]
pub fn version() -> String {
    paccrypt_core::VERSION.to_string()
}

// ---------------------------------------------------------------- text

#[wasm_bindgen]
pub fn encrypt_text(algorithm: &str, plaintext: &str, password: &str, iterations: u32) -> JsResult<String> {
    engine::encrypt_text(alg(algorithm)?, plaintext, password, iterations).map_err(js_err)
}

#[derive(Serialize)]
struct Decrypted {
    algorithm: &'static str,
    text: String,
}

/// `algorithm` may be `"auto"`. Tries the configured iteration count, then the default 200,000.
#[wasm_bindgen]
pub fn decrypt_text(algorithm: &str, ciphertext: &str, password: &str, iterations: u32) -> JsResult<JsValue> {
    let mut its = vec![iterations];
    if iterations != BASE_PBKDF2_ITERATIONS {
        its.push(BASE_PBKDF2_ITERATIONS);
    }
    let (a, text) = if algorithm == "auto" {
        engine::decrypt_text_auto(ciphertext, password, &its).map_err(js_err)?
    } else {
        let a = alg(algorithm)?;
        let mut last = None;
        let mut found = None;
        for it in its {
            match engine::decrypt_text(a, ciphertext, password, it) {
                Ok(t) => {
                    found = Some(t);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        (a, found.ok_or_else(|| js_err(last.unwrap()))?)
    };
    to_js(&Decrypted {
        algorithm: a.id(),
        text: text.to_string(),
    })
}

// ---------------------------------------------------------------- RSA, behind handles

#[wasm_bindgen]
pub fn rsa_generate(bits: u32) -> JsResult<u32> {
    let k = rsa_hybrid::generate(bits as usize).map_err(js_err)?;
    Ok(insert(Slot::RsaPrivate(Box::new(k))))
}

/// Imports a private or public PEM. Returns a handle.
#[wasm_bindgen]
pub fn rsa_import(pem: &str) -> JsResult<u32> {
    if let Ok(k) = rsa_hybrid::private_from_pem(pem) {
        return Ok(insert(Slot::RsaPrivate(Box::new(k))));
    }
    let p = rsa_hybrid::public_from_pem(pem).map_err(js_err)?;
    Ok(insert(Slot::RsaPublic(Box::new(p))))
}

pub(crate) fn public_of(h: u32) -> JsResult<RsaPublicKey> {
    with(h, |s| match s {
        Slot::RsaPrivate(k) => Ok(k.to_public_key()),
        Slot::RsaPublic(p) => Ok((**p).clone()),
        _ => Err(Error::BadKey("not an RSA key".into())),
    })
}

pub(crate) fn private_of<T>(
    h: u32,
    f: impl FnOnce(&RsaPrivateKey) -> paccrypt_core::Result<T>,
) -> JsResult<T> {
    with(h, |s| match s {
        Slot::RsaPrivate(k) => f(k),
        _ => Err(Error::BadKey(
            "this is a public key; decrypting needs the private key".into(),
        )),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RsaInfo {
    has_private: bool,
    bits: usize,
    fingerprint: String,
    public_pem: String,
}

#[wasm_bindgen]
pub fn rsa_info(handle: u32) -> JsResult<JsValue> {
    use rsa::traits::PublicKeyParts;
    let p = public_of(handle)?;
    let has_private = with(handle, |s| Ok(matches!(s, Slot::RsaPrivate(_))))?;
    to_js(&RsaInfo {
        has_private,
        bits: p.size() * 8,
        fingerprint: rsa_hybrid::fingerprint(&p),
        public_pem: rsa_hybrid::public_to_pem(&p).map_err(js_err)?,
    })
}

/// Explicit export of the private key (the user pressed "Export private key").
#[wasm_bindgen]
pub fn rsa_private_pem(handle: u32) -> JsResult<String> {
    private_of(handle, |k| rsa_hybrid::private_to_pem(k).map(|z| z.to_string()))
}

#[wasm_bindgen]
pub fn rsa_encrypt_text(handle: u32, plaintext: &str, inner: &str) -> JsResult<String> {
    let p = public_of(handle)?;
    rsa_hybrid::encrypt_text(plaintext, &p, alg(inner)?).map_err(js_err)
}

#[wasm_bindgen]
pub fn rsa_decrypt_text(handle: u32, ciphertext: &str) -> JsResult<JsValue> {
    let (a, text) = private_of(handle, |k| rsa_hybrid::decrypt_text(ciphertext, k))?;
    to_js(&Decrypted {
        algorithm: a.id(),
        text: text.to_string(),
    })
}

#[wasm_bindgen]
pub fn key_drop(handle: u32) {
    drop_handle(handle);
}

/// Drops (and zeroizes) every key and stream. Called on lock.
#[wasm_bindgen]
pub fn keys_clear() {
    handles::clear();
    account::clear();
    STREAMS.with(|s| s.borrow_mut().clear());
}

#[wasm_bindgen]
pub fn handle_count() -> u32 {
    handles::count() + STREAMS.with(|s| s.borrow().len() as u32)
}

// ---------------------------------------------------------------- passwords

#[wasm_bindgen]
pub fn password_generate(options: JsValue) -> JsResult<String> {
    let o: PasswordOptions =
        serde_wasm_bindgen::from_value(options).map_err(|e| JsError::new(&format!("invalid: {e}")))?;
    password::generate(&o).map(|p| p.to_string()).map_err(js_err)
}

#[wasm_bindgen]
pub fn password_entropy(options: JsValue) -> JsResult<f64> {
    let o: PasswordOptions =
        serde_wasm_bindgen::from_value(options).map_err(|e| JsError::new(&format!("invalid: {e}")))?;
    Ok(password::entropy_bits(&o))
}

#[wasm_bindgen]
pub fn password_strength(pw: &str) -> JsResult<JsValue> {
    to_js(&password::strength(pw))
}

// ---------------------------------------------------------------- files

/// Simple file layout, in one piece (AES-CBC, and `.encrypted` files).
#[wasm_bindgen]
pub fn file_encrypt_simple(
    algorithm: &str,
    data: &[u8],
    password: &str,
    iterations: u32,
) -> JsResult<Vec<u8>> {
    engine::encrypt_bytes(alg(algorithm)?, data, password, iterations).map_err(js_err)
}

#[wasm_bindgen]
pub fn file_decrypt_simple(
    algorithm: &str,
    data: &[u8],
    password: &str,
    iterations: u32,
) -> JsResult<Vec<u8>> {
    let a = alg(algorithm)?;
    engine::decrypt_bytes(a, data, password, iterations)
        .or_else(|e| {
            if iterations != BASE_PBKDF2_ITERATIONS {
                engine::decrypt_bytes(a, data, password, BASE_PBKDF2_ITERATIONS)
            } else {
                Err(e)
            }
        })
        .map(|z| z.to_vec())
        .map_err(js_err)
}

#[wasm_bindgen]
pub fn file_is_chunked(head: &[u8]) -> bool {
    stream::is_pcf2(head)
}

enum Stream {
    Enc(Box<StreamEncryptor>),
    Dec(Box<StreamDecryptor>),
}

thread_local! {
    static STREAMS: RefCell<HashMap<u32, Stream>> = RefCell::new(HashMap::new());
    static NEXT_STREAM: RefCell<u32> = const { RefCell::new(1) };
}

fn new_stream(s: Stream) -> u32 {
    let id = NEXT_STREAM.with(|n| {
        let mut n = n.borrow_mut();
        *n += 1;
        *n
    });
    STREAMS.with(|m| m.borrow_mut().insert(id, s));
    id
}

#[wasm_bindgen]
pub fn stream_encrypt_begin(
    password: &str,
    algorithm: &str,
    memory_mib: u32,
    chunk_size: u32,
) -> JsResult<u32> {
    let e = StreamEncryptor::new(
        password,
        alg(algorithm)?,
        Argon2Params::with_memory_mib(memory_mib),
        chunk_size,
    )
    .map_err(js_err)?;
    Ok(new_stream(Stream::Enc(Box::new(e))))
}

#[wasm_bindgen]
pub fn stream_header(handle: u32) -> JsResult<Vec<u8>> {
    STREAMS.with(|m| match m.borrow().get(&handle) {
        Some(Stream::Enc(e)) => Ok(e.header().to_vec()),
        _ => Err(js_err(Error::Locked("no such stream".into()))),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecBegin {
    handle: u32,
    header_len: usize,
    chunk_len: usize,
    algorithm: &'static str,
}

#[wasm_bindgen]
pub fn stream_decrypt_begin(password: &str, head: &[u8]) -> JsResult<JsValue> {
    let (d, info) = StreamDecryptor::new(password, head).map_err(js_err)?;
    let chunk_len = d.ciphertext_chunk_len();
    let handle = new_stream(Stream::Dec(Box::new(d)));
    to_js(&DecBegin {
        handle,
        header_len: info.header_len,
        chunk_len,
        algorithm: info.algorithm.id(),
    })
}

#[wasm_bindgen]
pub fn stream_push(handle: u32, chunk: &[u8], last: bool) -> JsResult<Vec<u8>> {
    let out = STREAMS.with(|m| match m.borrow_mut().get_mut(&handle) {
        Some(Stream::Enc(e)) => e.push(chunk, last),
        Some(Stream::Dec(d)) => d.push(chunk, last).map(|z| z.to_vec()),
        None => Err(Error::Locked("no such stream".into())),
    });
    if last {
        STREAMS.with(|m| m.borrow_mut().remove(&handle));
    }
    out.map_err(js_err)
}

#[wasm_bindgen]
pub fn stream_free(handle: u32) {
    STREAMS.with(|m| m.borrow_mut().remove(&handle));
}
