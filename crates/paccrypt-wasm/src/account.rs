//! The unlocked profile lives here, inside WASM. JavaScript drives it with these calls and
//! only ever receives envelopes (ciphertext), redacted views and explicitly revealed fields.

use crate::{js_err, to_js, JsResult};
use paccrypt_core::account::backup;
use paccrypt_core::account::envelope::{self, Envelope};
use paccrypt_core::account::keyring::{DeviceWrap, Keyring};
use paccrypt_core::account::profile::Profile;
use paccrypt_core::account::Binding;
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::Error;
use serde::Serialize;
use serde_json::Value;
use std::cell::RefCell;
use wasm_bindgen::prelude::*;

thread_local! {
    static PROFILE: RefCell<Option<Profile>> = const { RefCell::new(None) };
    /// Documents carried from a guest profile into an account (never handed to JS).
    static CARRY: RefCell<Option<Value>> = const { RefCell::new(None) };
}

pub(crate) fn clear() {
    PROFILE.with(|p| p.borrow_mut().take());
    CARRY.with(|c| c.borrow_mut().take());
    crate::vault::vault_import_cancel();
}

pub(crate) fn with_profile<T>(f: impl FnOnce(&mut Profile) -> paccrypt_core::Result<T>) -> JsResult<T> {
    PROFILE.with(|p| match p.borrow_mut().as_mut() {
        Some(pr) => f(pr).map_err(js_err),
        None => Err(js_err(Error::Locked("PacCrypt is locked".into()))),
    })
}

fn set(p: Profile) {
    PROFILE.with(|slot| *slot.borrow_mut() = Some(p));
}

fn params(mem_mib: u32) -> Argon2Params {
    Argon2Params::with_memory_mib(mem_mib)
}

fn from_js<T: serde::de::DeserializeOwned>(v: JsValue) -> JsResult<T> {
    serde_wasm_bindgen::from_value(v).map_err(|e| JsError::new(&format!("invalid: {e}")))
}

fn parse_env(json: &str) -> JsResult<Envelope> {
    envelope::parse(json).map_err(js_err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Created {
    keyring: String,
    recovery_code: String,
}

#[wasm_bindgen]
pub fn profile_create(
    username: &str,
    member_since: &str,
    passphrase: &str,
    mem_mib: u32,
    device_id: &str,
    now: f64,
) -> JsResult<JsValue> {
    let b = Binding::new(username, member_since);
    let (kr, keys, code) = Keyring::create(&b, passphrase, params(mem_mib), now as u64).map_err(js_err)?;
    let out = Created {
        keyring: kr.to_json(),
        recovery_code: code.to_string(),
    };
    set(Profile::new(b, kr, keys, device_id));
    to_js(&out)
}

#[wasm_bindgen]
pub fn profile_unlock(
    keyring: &str,
    username: &str,
    member_since: &str,
    passphrase: &str,
    device_id: &str,
) -> JsResult<()> {
    let b = Binding::new(username, member_since);
    let kr = Keyring::parse(keyring).map_err(js_err)?;
    let keys = kr.unlock_passphrase(&b, passphrase).map_err(js_err)?;
    set(Profile::new(b, kr, keys, device_id));
    Ok(())
}

/// Forgot passphrase: the recovery code opens the profile and a new passphrase is set at once.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn profile_unlock_recovery(
    keyring: &str,
    username: &str,
    member_since: &str,
    code: &str,
    new_passphrase: &str,
    mem_mib: u32,
    device_id: &str,
    now: f64,
) -> JsResult<JsValue> {
    let b = Binding::new(username, member_since);
    let kr = Keyring::parse(keyring).map_err(js_err)?;
    let keys = kr.unlock_recovery(&b, code).map_err(js_err)?;
    let mut p = Profile::new(b, kr, keys, device_id);
    // A used recovery code may have leaked: setting the new passphrase re-keys everything
    // and issues a new code, which the UI shows once.
    let code = p
        .set_passphrase(new_passphrase, params(mem_mib), now as u64)
        .map_err(js_err)?;
    let out = NewCode {
        keyring: p.keyring.to_json(),
        recovery_code: code.to_string(),
    };
    set(p);
    to_js(&out)
}

#[allow(clippy::too_many_arguments)]
#[wasm_bindgen]
pub fn profile_unlock_device(
    keyring: &str,
    username: &str,
    member_since: &str,
    wrap: &str,
    secret: &[u8],
    pin: &str,
    device_id: &str,
    now: f64,
) -> JsResult<()> {
    let b = Binding::new(username, member_since);
    let kr = Keyring::parse(keyring).map_err(js_err)?;
    let w: DeviceWrap = serde_json::from_str(wrap).map_err(|e| JsError::new(&format!("invalid: {e}")))?;
    let keys = kr
        .unlock_device(&b, &w, secret, pin, now as u64)
        .map_err(js_err)?;
    let mut p = Profile::new(b, kr, keys, device_id);
    p.keyring.mark_unlock(device_id, now as u64);
    set(p);
    Ok(())
}

#[wasm_bindgen]
pub fn profile_lock() {
    clear();
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    unlocked: bool,
    can_manage_keys: bool,
    username: Option<String>,
    keyring_rev: u64,
    dk_id: Option<String>,
    devices: Value,
    created: u64,
}

#[wasm_bindgen]
pub fn profile_status() -> JsResult<JsValue> {
    PROFILE.with(|p| {
        let p = p.borrow();
        let s = match p.as_ref() {
            None => Status {
                unlocked: false,
                can_manage_keys: false,
                username: None,
                keyring_rev: 0,
                dk_id: None,
                devices: Value::Null,
                created: 0,
            },
            Some(p) => Status {
                unlocked: true,
                can_manage_keys: p.can_manage_keys(),
                username: Some(p.binding.username.clone()),
                keyring_rev: p.keyring.rev,
                dk_id: Some(p.keyring.dk_id.clone()),
                devices: serde_json::to_value(&p.keyring.devices).unwrap_or(Value::Null),
                created: p.keyring.created,
            },
        };
        to_js(&s)
    })
}

#[wasm_bindgen]
pub fn profile_keyring() -> JsResult<String> {
    with_profile(|p| Ok(p.keyring.to_json()))
}

/// Adopts a newer keyring from another device (e.g. its device list changed) if it still
/// opens with the keys we hold. Returns false if DK was rotated elsewhere (we must lock).
#[wasm_bindgen]
pub fn profile_adopt_keyring(keyring: &str) -> JsResult<bool> {
    let kr = Keyring::parse(keyring).map_err(js_err)?;
    with_profile(|p| {
        if kr.dk_id != p.keyring.dk_id || kr.ak != p.keyring.ak {
            return Ok(false);
        }
        if kr.rev > p.keyring.rev {
            p.keyring = kr;
        }
        Ok(true)
    })
}

#[wasm_bindgen]
pub fn profile_load(slot: &str, envelope_json: Option<String>) -> JsResult<()> {
    let env = envelope_json.as_deref().map(parse_env).transpose()?;
    with_profile(|p| p.load(slot, env.as_ref()))
}

#[wasm_bindgen]
pub fn profile_merge(slot: &str, envelope_json: &str) -> JsResult<bool> {
    let env = parse_env(envelope_json)?;
    with_profile(|p| p.merge_remote(slot, &env))
}

#[wasm_bindgen]
pub fn profile_seal(slot: &str, now: f64) -> JsResult<String> {
    with_profile(|p| {
        p.seal(slot, now as u64)
            .map(|e| serde_json::to_string(&e).expect("serialises"))
    })
}

#[wasm_bindgen]
pub fn profile_rev(slot: &str) -> JsResult<f64> {
    with_profile(|p| Ok(p.rev(slot) as f64))
}

#[wasm_bindgen]
pub fn profile_dirty() -> JsResult<JsValue> {
    let d = with_profile(|p| Ok(p.dirty()))?;
    to_js(&d)
}

#[wasm_bindgen]
pub fn profile_view(slot: &str) -> JsResult<JsValue> {
    let v = with_profile(|p| p.view(slot))?;
    to_js(&v)
}

#[wasm_bindgen]
pub fn profile_put(slot: &str, item: JsValue, now: f64) -> JsResult<String> {
    let v: Value = from_js(item)?;
    // The chat identity is made inside WASM only; JS can't plant a key it knows.
    if v.get("type").and_then(Value::as_str) == Some("identity")
        || NEVER_REVEALED
            .iter()
            .any(|f| v.get(*f).is_some_and(|x| x.get("$secret").is_none()))
    {
        return Err(js_err(Error::invalid("identity keys can't be set from outside")));
    }
    with_profile(|p| p.put_item(slot, v, now as u64))
}

#[wasm_bindgen]
pub fn profile_delete(slot: &str, id: &str, now: f64) -> JsResult<()> {
    with_profile(|p| p.delete_item(slot, id, now as u64))
}

/// Deletes the saved passwords of PacShares that expired or were revoked. Returns how many.
#[wasm_bindgen]
pub fn profile_drop_ended(now: f64) -> JsResult<usize> {
    with_profile(|p| p.drop_ended_passwords(now as u64))
}

#[wasm_bindgen]
pub fn profile_set_field(key: &str, value: JsValue, now: f64) -> JsResult<()> {
    let v: Value = from_js(value)?;
    with_profile(|p| p.set_field(key, v, now as u64))
}

/// Secret fields only WASM uses (the chat identity's private keys).
const NEVER_REVEALED: &[&str] = &["identitySecret", "cardKey"];

#[wasm_bindgen]
pub fn profile_reveal(slot: &str, id: &str, field: &str) -> JsResult<String> {
    // Key material used inside WASM never crosses to JS, even on request.
    if NEVER_REVEALED.contains(&field) {
        return Err(js_err(paccrypt_core::Error::invalid(
            "this field is never revealed",
        )));
    }
    with_profile(|p| p.reveal(slot, id, field).map(|z| z.to_string()))
}

#[wasm_bindgen]
pub fn profile_set_passphrase(new_passphrase: &str, mem_mib: u32, now: f64) -> JsResult<JsValue> {
    let out = with_profile(|p| {
        let code = p.set_passphrase(new_passphrase, params(mem_mib), now as u64)?;
        Ok(NewCode {
            keyring: p.keyring.to_json(),
            recovery_code: code.to_string(),
        })
    })?;
    to_js(&out)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewCode {
    keyring: String,
    recovery_code: String,
}

#[wasm_bindgen]
pub fn profile_new_recovery(now: f64) -> JsResult<JsValue> {
    let out = with_profile(|p| {
        let code = p.rekey(now as u64)?;
        Ok(NewCode {
            keyring: p.keyring.to_json(),
            recovery_code: code.to_string(),
        })
    })?;
    to_js(&out)
}

/// "Revoke all devices": a full re-key, like a new recovery code. Every slot is now dirty.
#[wasm_bindgen]
pub fn profile_rotate(now: f64) -> JsResult<JsValue> {
    profile_new_recovery(now)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Enrolled {
    #[serde(with = "serde_bytes_b64")]
    secret: Vec<u8>,
    wrap: String,
    keyring: String,
}

mod serde_bytes_b64 {
    pub fn serialize<S: serde::Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&paccrypt_core::util::b64url(v))
    }
}

/// Quick unlock on this device. The returned `secret` must be encrypted at once under a
/// non-extractable WebCrypto key and the plain copy dropped.
#[wasm_bindgen]
pub fn profile_enroll_device(name: &str, pin: &str, mem_mib: u32, now: f64, days: u32) -> JsResult<JsValue> {
    let out = with_profile(|p| {
        let (secret, wrap) = p.enroll_device(name, pin, params(mem_mib), now as u64, days as u64)?;
        Ok(Enrolled {
            secret: secret.to_vec(),
            wrap: serde_json::to_string(&wrap).expect("serialises"),
            keyring: p.keyring.to_json(),
        })
    })?;
    to_js(&out)
}

#[wasm_bindgen]
pub fn profile_forget_device(device_id: &str, now: f64) -> JsResult<String> {
    with_profile(|p| {
        p.keyring.forget_device(device_id, now as u64);
        Ok(p.keyring.to_json())
    })
}

#[wasm_bindgen]
pub fn profile_backup_export(password: &str, mem_mib: u32, now: f64) -> JsResult<Vec<u8>> {
    with_profile(|p| {
        backup::export(
            &p.export_docs(),
            &p.binding,
            password,
            params(mem_mib),
            now as u64,
        )
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Imported {
    changed: Vec<String>,
    from: String,
    created: u64,
}

#[wasm_bindgen]
pub fn profile_backup_import(data: &[u8], password: &str) -> JsResult<JsValue> {
    let r = backup::import(data, password).map_err(js_err)?;
    let changed = with_profile(|p| p.import_docs(&r.docs))?;
    to_js(&Imported {
        changed,
        from: r.from.username,
        created: r.created,
    })
}

/// Guest → account: keeps the unlocked guest documents inside WASM for `profile_take_carry`.
#[wasm_bindgen]
pub fn profile_carry_out() -> JsResult<()> {
    let docs = with_profile(|p| Ok(p.export_docs()))?;
    CARRY.with(|c| *c.borrow_mut() = Some(docs));
    PROFILE.with(|p| p.borrow_mut().take());
    Ok(())
}

#[wasm_bindgen]
pub fn profile_take_carry() -> JsResult<JsValue> {
    let Some(docs) = CARRY.with(|c| c.borrow_mut().take()) else {
        return to_js(&Vec::<String>::new());
    };
    let changed = with_profile(|p| p.import_docs(&docs))?;
    to_js(&changed)
}
