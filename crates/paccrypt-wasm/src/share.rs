//! PacShare bindings. Creating one stores its release code and authenticator secret in the
//! sender's vault (inside WASM); opening one keeps the share behind a handle.

use crate::account::with_profile;
use crate::handles::{insert, with, Slot};
use crate::item::{receive, shared};
use crate::{js_err, to_js, JsResult};
use paccrypt_core::item::Shared;
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::pacshare::{self, Options};
use paccrypt_core::{bundle, Algorithm, Error};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOpts {
    kind: String,
    name: String,
    mime: String,
    note: String,
    sender: String,
    label: String,
    pickup_password: String,
    encryption_password: String,
    release: bool,
    totp: bool,
    expires: f64,
    alg: String,
    /// Also keep both passwords, as an entry under Logins.
    #[serde(default)]
    save_passwords: bool,
}

impl Drop for CreateOpts {
    fn drop(&mut self) {
        self.pickup_password.zeroize();
        self.encryption_password.zeroize();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedOut {
    share_id: String,
    item_id: String,
    /// The vault entry with both passwords, when it was asked for.
    saved_id: Option<String>,
    /// `ps1.…` when the share is small enough for a link, else empty.
    fragment: String,
    size: usize,
}

/// Builds a share and records it under "My shares". Returns the bytes separately (for a
/// `.pacshare` file) through `pacshare_take_bytes`.
#[wasm_bindgen]
pub fn profile_pacshare_create(
    data: &[u8],
    opts: JsValue,
    mem_mib: u32,
    link_max: u32,
    now: f64,
) -> JsResult<JsValue> {
    create(data, &options(opts)?, mem_mib, link_max, now)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sealed<'a> {
    share_id: &'a str,
    /// Shown to the sender once. It isn't in the share.
    release_code: Option<&'a str>,
}

/// Builds a share without a vault, for integrations (`packages/client`). Nothing is recorded, so
/// the caller must show the release code. The bytes come from `pacshare_take_bytes`.
#[wasm_bindgen]
pub fn pacshare_seal(data: &[u8], opts: JsValue, mem_mib: u32, now: f64) -> JsResult<JsValue> {
    let o = options(opts)?;
    let c = build(data, &o, mem_mib, now)?;
    let out = to_js(&Sealed {
        share_id: &c.share_id,
        release_code: c.release_code.as_deref().map(|s| s.as_str()),
    });
    LAST.with(|l| *l.borrow_mut() = Some(c.bytes));
    out
}

fn options(opts: JsValue) -> JsResult<CreateOpts> {
    serde_wasm_bindgen::from_value(opts).map_err(|e| JsError::new(&format!("invalid: {e}")))
}

/// A share of the vault entry `id`. For an authenticator account it holds only the codes for the
/// next `minutes`, never its secret, and ends with them. `code_id` adds such codes to a login, and
/// then only the codes end.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn profile_pacshare_create_item(
    id: &str,
    code_id: Option<String>,
    minutes: u32,
    opts: JsValue,
    mem_mib: u32,
    link_max: u32,
    now: f64,
) -> JsResult<JsValue> {
    let mut o = options(opts)?;
    let entry = shared(id, code_id.as_deref(), minutes, 8 * 60, now)?;
    o.kind = entry.kind().into();
    // The pickup password alone shows this, so it says what is inside and not whose it is.
    o.name = match &entry {
        Shared::Login { code: Some(_), .. } => "Login with 2FA code",
        Shared::Login { .. } => "Login",
        Shared::Wifi { .. } => "Wi-Fi network",
        Shared::Code { .. } => "2FA code",
    }
    .into();
    o.mime = "application/json".into();
    if let Shared::Code { timed, .. } = &entry {
        o.expires = (timed.end * 1000) as f64;
    }
    create(&entry.to_bytes().map_err(js_err)?, &o, mem_mib, link_max, now)
}

fn build(data: &[u8], o: &CreateOpts, mem_mib: u32, now: f64) -> JsResult<pacshare::Created> {
    let alg = Algorithm::parse(&o.alg).map_err(js_err)?;
    pacshare::create(
        data,
        &Options {
            kind: &o.kind,
            name: &o.name,
            mime: &o.mime,
            note: &o.note,
            sender: &o.sender,
            pickup_password: &o.pickup_password,
            encryption_password: &o.encryption_password,
            release: o.release,
            totp: o.totp,
            expires: o.expires as u64,
            alg,
            params: Argon2Params::with_memory_mib(mem_mib),
            now: now as u64,
        },
    )
    .map_err(js_err)
}

fn create(data: &[u8], o: &CreateOpts, mem_mib: u32, link_max: u32, now: f64) -> JsResult<JsValue> {
    let c = build(data, o, mem_mib, now)?;
    let fragment = pacshare::to_link_fragment(&c.bytes);
    let delivery = if fragment.len() <= link_max as usize {
        "link"
    } else {
        "file"
    };
    if o.kind == "code" && delivery != "link" {
        return Err(js_err(Error::invalid(
            "that is too long for a link; choose less time",
        )));
    }
    let item = json!({
        "type": "share",
        "shareId": c.share_id,
        "label": o.label.chars().take(80).collect::<String>(),
        "kind": o.kind,
        "name": o.name.chars().take(200).collect::<String>(),
        "size": data.len(),
        "bytes": c.bytes.len(),
        "expires": o.expires as u64,
        "status": if o.release { "waiting" } else { "open" },
        "release": o.release,
        "totp": o.totp,
        "delivery": delivery,
        "releaseCode": c.release_code.as_deref().map(|s| s.as_str()),
        "otpSecret": c.totp_secret.as_deref().map(|s| s.as_str()),
    });
    let saved = o.save_passwords.then(|| {
        let name = format!("PacShare {} · {}", c.share_id, o.label);
        json!({
            "type": "login",
            "source": "pacshare",
            "shareId": c.share_id,
            "name": name.chars().take(80).collect::<String>(),
            "username": "",
            "url": "",
            "note": "",
            // The entry ends with the share (Profile::drop_ended_passwords).
            "expires": o.expires as u64,
            "pickupPassword": o.pickup_password,
            "password": o.encryption_password,
        })
    });
    // Both or neither: nothing can fail between the two.
    let (item_id, saved_id) = with_profile(|p| {
        let item_id = p.put_item("vault", item, now as u64)?;
        let saved_id = saved.map(|s| p.put_item("vault", s, now as u64)).transpose()?;
        Ok((item_id, saved_id))
    })?;
    LAST.with(|l| *l.borrow_mut() = Some(c.bytes.clone()));
    to_js(&CreatedOut {
        share_id: c.share_id,
        item_id,
        saved_id,
        fragment: if delivery == "link" {
            fragment
        } else {
            String::new()
        },
        size: c.bytes.len(),
    })
}

thread_local! {
    static LAST: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// The bytes of the share just created (once).
#[wasm_bindgen]
pub fn pacshare_take_bytes() -> JsResult<Vec<u8>> {
    LAST.with(|l| l.borrow_mut().take())
        .ok_or_else(|| js_err(Error::invalid("no share was just created")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetaOut {
    handle: u32,
    share_id: String,
    kind: String,
    name: String,
    mime: String,
    size: u64,
    note: String,
    sender: String,
    created: u64,
    expires: u64,
    release: bool,
    totp: bool,
}

#[wasm_bindgen]
pub fn pacshare_from_link(fragment: &str) -> JsResult<Vec<u8>> {
    pacshare::from_link_fragment(fragment).map_err(js_err)
}

#[wasm_bindgen]
pub fn pacshare_is(data: &[u8]) -> bool {
    pacshare::is_pacshare(data)
}

/// Step 1: the pickup password opens the label. Returns a handle for the next steps.
#[wasm_bindgen]
pub fn pacshare_open(data: Vec<u8>, pickup_password: &str) -> JsResult<JsValue> {
    if data.len() > pacshare::MAX_PAYLOAD + 1024 * 1024 {
        return Err(js_err(Error::invalid("shares are limited to 256 MB")));
    }
    let o = pacshare::open_meta(&data, pickup_password).map_err(js_err)?;
    let m = o.meta.clone();
    let handle = insert(Slot::Share(Box::new((o, data))));
    to_js(&MetaOut {
        handle,
        share_id: m.share_id,
        kind: m.kind,
        name: m.name,
        mime: m.mime,
        size: m.size,
        note: m.note,
        sender: m.sender,
        created: m.created,
        expires: m.expires,
        release: m.release,
        totp: m.totp,
    })
}

/// Browser-checked authenticator code (±1 window).
#[wasm_bindgen]
pub fn pacshare_check_totp(handle: u32, code: &str, now_ms: f64) -> JsResult<bool> {
    with(handle, |s| match s {
        Slot::Share(b) => Ok(b.0.check_totp(code, (now_ms / 1000.0) as u64)),
        _ => Err(Error::invalid("not an open share")),
    })
}

/// Final step: encryption password + release code (if the share uses one) → the contents.
#[wasm_bindgen]
pub fn pacshare_decrypt(handle: u32, encryption_password: &str, release_code: &str) -> JsResult<Vec<u8>> {
    with(handle, |s| match s {
        Slot::Share(b) => {
            let code = (!release_code.trim().is_empty()).then_some(release_code);
            b.0.decrypt(&b.1, encryption_password, code).map(|z| z.to_vec())
        }
        _ => Err(Error::invalid("not an open share")),
    })
}

/// The final step for a shared vault entry: it stays in here, and the page gets a view of it.
#[wasm_bindgen]
pub fn pacshare_open_item(handle: u32, encryption_password: &str, release_code: &str) -> JsResult<JsValue> {
    let r = with(handle, |s| match s {
        Slot::Share(b) => {
            let code = (!release_code.trim().is_empty()).then_some(release_code);
            let data = b.0.decrypt(&b.1, encryption_password, code)?;
            Ok((b.0.meta.kind.clone(), data))
        }
        _ => Err(Error::invalid("not an open share")),
    })?;
    to_js(&receive(&r.0, &r.1).map_err(js_err)?)
}

/// What goes in front of several files' contents: `files` is `[{ name, mime, size }]`.
#[wasm_bindgen]
pub fn bundle_head(files: JsValue) -> JsResult<Vec<u8>> {
    let files: Vec<FileEntry> =
        serde_wasm_bindgen::from_value(files).map_err(|e| JsError::new(&format!("invalid: {e}")))?;
    let files = files.into_iter().map(|f| bundle::Entry {
        name: f.name,
        mime: f.mime,
        size: f.size as u64,
    });
    bundle::head(files.collect()).map_err(js_err)
}

#[derive(Serialize, Deserialize)]
struct FileEntry {
    name: String,
    mime: String,
    size: f64,
}

#[derive(Serialize)]
struct BundleIndex {
    /// Where the first file starts.
    from: usize,
    files: Vec<FileEntry>,
}

/// The files in a decrypted bundle, from its first bytes and its whole length.
#[wasm_bindgen]
pub fn bundle_index(start: &[u8], len: f64) -> JsResult<JsValue> {
    let (from, files) = bundle::index(start, len as u64).map_err(js_err)?;
    let files = files.into_iter().map(|f| FileEntry {
        name: f.name,
        mime: f.mime,
        size: f.size as f64,
    });
    to_js(&BundleIndex {
        from,
        files: files.collect(),
    })
}
