//! Secure Chat Share bindings. The identity's private keys live in the vault and are only
//! used here; transfer keys for live file transfers stay behind handles.

use crate::account::with_profile;
use crate::handles::{insert, with, Slot};
use crate::item::{receive, shared, Received};
use crate::{js_err, to_js, JsResult};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use paccrypt_core::chat::{self, Content, Identity, PublicIdentity};
use paccrypt_core::util::{b64url, random_bytes, unb64url};
use paccrypt_core::Error;
use serde::Serialize;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

/// `me` is this user's name on the network the message is for. Each network has its own identity, so
/// neither can link or replay the other's keys. PacCrypt names start with `pc:`; an identity
/// without a network is Patchwork's, from before PacCrypt had its own chat.
fn identity(me: &str, create_at: Option<u64>) -> JsResult<(Identity, u64)> {
    let net = if me.starts_with("pc:") {
        "paccrypt"
    } else {
        "patchwork"
    };
    with_profile(|p| {
        let items = p.view("vault")?;
        let found = items
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i.get("type").and_then(Value::as_str) == Some("identity"))
            .filter(|i| i.get("network").and_then(Value::as_str).unwrap_or("patchwork") == net)
            // Two devices that each made one before syncing settle on the oldest.
            .min_by_key(|i| {
                (
                    i.get("keyCreated").and_then(Value::as_u64).unwrap_or(0),
                    i.get("id").and_then(Value::as_str).map(str::to_string),
                )
            })
            .and_then(|i| i.get("id").and_then(Value::as_str).map(str::to_string));
        if let Some(id) = found {
            let m = p.item("vault", &id)?;
            let secret = Zeroizing::new(unb64url(
                m.get("identitySecret")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            )?);
            let created = m.get("keyCreated").and_then(Value::as_u64).unwrap_or(0);
            return Ok((Identity::from_bytes(&secret)?, created));
        }
        let Some(now) = create_at else {
            return Err(Error::Locked("no chat identity yet".into()));
        };
        let id = Identity::generate();
        let public = id.public(now);
        let secret = Zeroizing::new(b64url(&id.to_bytes()));
        p.put_item(
            "vault",
            json!({
                "type": "identity",
                "name": "Chat identity",
                "network": net,
                "xPub": public.x_pub,
                "edPub": public.ed_pub,
                "keyCreated": now,
                "identitySecret": secret.as_str(),
            }),
            now,
        )?;
        Ok((id, now))
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Mine {
    x_pub: String,
    ed_pub: String,
    created: u64,
    card: String,
}

/// This account's identity (made on first use) and its key card.
#[wasm_bindgen]
pub fn chat_identity(username: &str, now: f64) -> JsResult<JsValue> {
    let (id, created) = identity(username, Some(now as u64))?;
    let p = id.public(created);
    to_js(&Mine {
        x_pub: p.x_pub,
        ed_pub: p.ed_pub,
        created,
        card: id.keycard(username, created),
    })
}

#[wasm_bindgen]
pub fn chat_parse_keycard(text: &str, from: &str) -> JsResult<JsValue> {
    to_js(&chat::parse_keycard(text, from).map_err(js_err)?)
}

fn pubid(v: JsValue) -> JsResult<PublicIdentity> {
    serde_wasm_bindgen::from_value(v).map_err(|e| JsError::new(&format!("invalid: {e}")))
}

#[wasm_bindgen]
pub fn chat_safety_number(me: &str, them: &str, their: JsValue) -> JsResult<String> {
    let (id, created) = identity(me, None)?;
    Ok(chat::safety_number(me, &id.public(created), them, &pubid(their)?))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SealedOut {
    msg_id: String,
    lines: Vec<String>,
}

/// Encrypts text or a small file for `to` (and for ourselves) as chat lines.
#[wasm_bindgen]
pub fn chat_seal(
    from: &str,
    to: &str,
    recipient: JsValue,
    content: JsValue,
    max_chunks: u32,
) -> JsResult<JsValue> {
    let (id, created) = identity(from, None)?;
    let r = pubid(recipient)?;
    let c: Content =
        serde_wasm_bindgen::from_value(content).map_err(|e| JsError::new(&format!("invalid: {e}")))?;
    let me = id.public(created);
    let s = chat::seal(&id, from, to, &[&r, &me], &c).map_err(js_err)?;
    let lines = chat::chunk(&s.msg_id, &s.bytes, max_chunks as usize).map_err(js_err)?;
    to_js(&SealedOut {
        msg_id: s.msg_id,
        lines,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SealedItem {
    msg_id: String,
    lines: Vec<String>,
    kind: &'static str,
    /// The entry as the friend will get it, for the sender's own side of the chat.
    copy: Received,
}

/// Encrypts the vault entry `id` for `to`. For an authenticator account only the codes for the
/// next `minutes` go in, never its secret. `code_id` adds such codes to a login.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn chat_seal_item(
    from: &str,
    to: &str,
    recipient: JsValue,
    id: &str,
    code_id: Option<String>,
    minutes: u32,
    max_chunks: u32,
    now: f64,
) -> JsResult<JsValue> {
    let (me, created) = identity(from, None)?;
    let r = pubid(recipient)?;
    let entry = shared(id, code_id.as_deref(), minutes, 4 * 60, now)?;
    let bytes = entry.to_bytes().map_err(js_err)?;
    let mut c = Content {
        kind: entry.kind().into(),
        text: String::from_utf8_lossy(&bytes).into_owned(),
        name: String::new(),
        mime: String::new(),
        data: String::new(),
        sent: now as u64,
    };
    let sealed = chat::seal(&me, from, to, &[&r, &me.public(created)], &c);
    c.text.zeroize();
    let s = sealed.map_err(js_err)?;
    let lines = chat::chunk(&s.msg_id, &s.bytes, max_chunks as usize).map_err(js_err)?;
    to_js(&SealedItem {
        msg_id: s.msg_id,
        lines,
        kind: entry.kind(),
        copy: receive(entry.kind(), &bytes).map_err(js_err)?,
    })
}

/// The same envelope as bytes, for a recipient-targeted package sent outside chat.
#[wasm_bindgen]
pub fn chat_seal_package(from: &str, to: &str, recipient: JsValue, content: JsValue) -> JsResult<Vec<u8>> {
    let (id, created) = identity(from, None)?;
    let r = pubid(recipient)?;
    let c: Content =
        serde_wasm_bindgen::from_value(content).map_err(|e| JsError::new(&format!("invalid: {e}")))?;
    let me = id.public(created);
    let mut out = b"PCMSG1".to_vec();
    out.extend(chat::seal(&id, from, to, &[&r, &me], &c).map_err(js_err)?.bytes);
    Ok(out)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Opened {
    #[serde(flatten)]
    content: Content,
    /// A transfer key (`offer`) or a shared entry (`item`, `code`), behind a handle.
    key_handle: Option<u32>,
    /// A shared entry without its secrets.
    item: Option<Value>,
}

fn opened(mut c: Content) -> JsResult<JsValue> {
    let mut key_handle = None;
    let mut item = None;
    if c.kind == "item" || c.kind == "code" {
        let r = receive(&c.kind, c.text.as_bytes());
        c.text.zeroize();
        let r = r.map_err(js_err)?;
        key_handle = Some(r.handle);
        item = Some(r.view);
    }
    if c.kind == "offer" {
        let k: [u8; 32] = unb64url(&c.data)
            .map_err(js_err)?
            .try_into()
            .map_err(|_| js_err(Error::invalid("bad offer")))?;
        key_handle = Some(insert(Slot::Key32(Zeroizing::new(k))));
        c.data = String::new();
    }
    to_js(&Opened {
        content: c,
        key_handle,
        item,
    })
}

/// Verifies and decrypts reassembled chat chunks (the joined base64url parts).
#[wasm_bindgen]
pub fn chat_open(from: &str, to: &str, sender: JsValue, joined: &str) -> JsResult<JsValue> {
    let (id, _) = identity(from, None)?;
    let bytes = unb64url(joined).map_err(js_err)?;
    opened(chat::open(&id, from, to, &pubid(sender)?, &bytes).map_err(js_err)?)
}

#[wasm_bindgen]
pub fn chat_open_package(from: &str, to: &str, sender: JsValue, data: &[u8]) -> JsResult<JsValue> {
    let (id, _) = identity(from, None)?;
    let body = data
        .strip_prefix(b"PCMSG1")
        .ok_or_else(|| js_err(Error::invalid("not a PacCrypt chat package")))?;
    opened(chat::open(&id, from, to, &pubid(sender)?, body).map_err(js_err)?)
}

// ---- live transfer: STREAM-like segments under a per-transfer key -------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Offer {
    msg_id: String,
    lines: Vec<String>,
    key_handle: u32,
}

/// Makes a transfer key and an encrypted offer (as chat lines) that carries it to `to`.
#[wasm_bindgen]
pub fn chat_offer(
    from: &str,
    to: &str,
    recipient: JsValue,
    meta_json: &str,
    name: &str,
    max_chunks: u32,
    now: f64,
) -> JsResult<JsValue> {
    let (id, created) = identity(from, None)?;
    let r = pubid(recipient)?;
    let key = Zeroizing::new(random_bytes::<32>());
    let c = Content {
        kind: "offer".into(),
        text: meta_json.chars().take(600).collect(),
        name: name.chars().take(200).collect(),
        mime: String::new(),
        data: b64url(&key[..]),
        sent: now as u64,
    };
    let me = id.public(created);
    let s = chat::seal(&id, from, to, &[&r, &me], &c).map_err(js_err)?;
    let lines = chat::chunk(&s.msg_id, &s.bytes, max_chunks as usize).map_err(js_err)?;
    let key_handle = insert(Slot::Key32(key));
    to_js(&Offer {
        msg_id: s.msg_id,
        lines,
        key_handle,
    })
}

fn seg_nonce(transfer: &str, index: u32, last: bool) -> [u8; 24] {
    let mut n = [0u8; 24];
    let t = transfer.as_bytes();
    n[..t.len().min(16)].copy_from_slice(&t[..t.len().min(16)]);
    n[16..20].copy_from_slice(&index.to_be_bytes());
    n[20] = last as u8;
    n
}

#[wasm_bindgen]
pub fn xfer_seal(handle: u32, transfer: &str, index: u32, last: bool, data: &[u8]) -> JsResult<Vec<u8>> {
    with(handle, |s| match s {
        Slot::Key32(k) => XChaCha20Poly1305::new_from_slice(&k[..])
            .expect("32-byte key")
            .encrypt(
                XNonce::from_slice(&seg_nonce(transfer, index, last)),
                Payload {
                    msg: data,
                    aad: transfer.as_bytes(),
                },
            )
            .map_err(|_| Error::Crypto("segment encryption failed".into())),
        _ => Err(Error::invalid("not a transfer key")),
    })
}

#[wasm_bindgen]
pub fn xfer_open(handle: u32, transfer: &str, index: u32, last: bool, data: &[u8]) -> JsResult<Vec<u8>> {
    with(handle, |s| match s {
        Slot::Key32(k) => XChaCha20Poly1305::new_from_slice(&k[..])
            .expect("32-byte key")
            .decrypt(
                XNonce::from_slice(&seg_nonce(transfer, index, last)),
                Payload {
                    msg: data,
                    aad: transfer.as_bytes(),
                },
            )
            .map_err(|_| Error::invalid("a segment failed its check; the transfer was stopped")),
        _ => Err(Error::invalid("not a transfer key")),
    })
}
