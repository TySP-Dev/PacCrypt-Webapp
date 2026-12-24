//! Sharing a vault entry (a login, a Wi-Fi network, or authenticator codes for a while) and
//! holding a received one. The page passes the entry's ID and gets a view without its secrets;
//! the entry itself stays in here.

use crate::account::with_profile;
use crate::handles::{drop_handle, insert, with, with_mut, Slot};
use crate::vault::account_of;
use crate::{to_js, JsResult};
use paccrypt_core::item::Shared;
use paccrypt_core::{qr, wifi, Error, Result};
use serde::Serialize;
use serde_json::{json, Map, Value};
use wasm_bindgen::prelude::*;

/// The entry `id` as it will be sent. `code_id` is an authenticator account whose codes go along
/// with a login. `minutes` is only for authenticator codes.
pub(crate) fn shared(
    id: &str,
    code_id: Option<&str>,
    minutes: u32,
    max_minutes: u32,
    now: f64,
) -> JsResult<Shared> {
    with_profile(|p| {
        let is_code = |m: &Map<String, Value>| m.get("type").and_then(Value::as_str) == Some("totp");
        let m = p.item("vault", id)?;
        if !is_code(m) && code_id.is_none() {
            return Shared::from_vault(m);
        }
        if minutes > max_minutes {
            return Err(Error::invalid(format!(
                "choose {} hours or less",
                max_minutes / 60
            )));
        }
        let (now, minutes) = ((now / 1000.0) as u64, minutes as u64);
        let Some(code_id) = code_id else {
            return Shared::from_account(&account_of(m)?, now, minutes);
        };
        let c = p.item("vault", code_id)?;
        if !is_code(c) {
            return Err(Error::invalid("that is not a 2FA code"));
        }
        let mut s = Shared::from_vault(m)?;
        s.add_code(&account_of(c)?, now, minutes)?;
        Ok(s)
    })
}

#[derive(Serialize)]
pub(crate) struct Received {
    pub handle: u32,
    pub view: Value,
}

/// Checks a received entry and keeps it behind a handle. `kind` is what the sender called it.
pub(crate) fn receive(kind: &str, data: &[u8]) -> Result<Received> {
    let s = Shared::parse(data)?;
    if s.kind() != kind {
        return Err(Error::invalid("this shared entry is damaged"));
    }
    let view = s.view();
    Ok(Received {
        handle: insert(Slot::Item(Box::new(s))),
        view,
    })
}

fn item<T>(handle: u32, f: impl FnOnce(&Shared) -> Result<T>) -> JsResult<T> {
    with(handle, |s| match s {
        Slot::Item(i) => f(i),
        _ => Err(Error::invalid("that is not a shared entry")),
    })
}

/// The password of a received entry, when the player asks to see or copy it.
#[wasm_bindgen]
pub fn item_password(handle: u32) -> JsResult<String> {
    item(handle, |s| Ok(s.password().unwrap_or_default().to_string()))
}

/// The "scan to join" QR code of a received Wi-Fi network.
#[wasm_bindgen]
pub fn item_wifi_qr(handle: u32) -> JsResult<JsValue> {
    let m = item(handle, |s| match s {
        Shared::Wifi {
            name,
            security,
            hidden,
            ..
        } => qr::matrix(&wifi::uri(
            name,
            security,
            s.password().unwrap_or_default(),
            *hidden,
        )?),
        _ => Err(Error::invalid("that is not a Wi-Fi network")),
    })?;
    to_js(&m)
}

/// The code to show now. `state` is `early` when this device's clock is behind, `over` at the end.
#[wasm_bindgen]
pub fn item_code(handle: u32, now_ms: f64) -> JsResult<JsValue> {
    let t = (now_ms / 1000.0) as u64;
    let v = item(handle, |s| {
        let Some(timed) = s.timed() else {
            return Err(Error::invalid("that is not a timed code"));
        };
        Ok(match timed.code(t)? {
            Some(code) => json!({
                "state": "live",
                "next": timed.code(t + timed.period)?.unwrap_or_else(|| code.clone()),
                "code": code,
                "remaining": (timed.period - t % timed.period).min(timed.end - t),
                "period": timed.period,
                "left": timed.end - t,
            }),
            None => json!({ "state": if t < timed.start { "early" } else { "over" } }),
        })
    })?;
    to_js(&v)
}

/// Forgets the codes when their time is up. A login that came with them stays.
#[wasm_bindgen]
pub fn item_code_drop(handle: u32) {
    let keep = with_mut(handle, |s| {
        Ok(match s {
            Slot::Item(i) if i.kind() == "item" => {
                i.drop_code();
                true
            }
            _ => false,
        })
    });
    if matches!(keep, Ok(false)) {
        drop_handle(handle);
    }
}

/// Saves a received login or Wi-Fi network as a new vault entry. Returns its ID.
#[wasm_bindgen]
pub fn item_save(handle: u32, now: f64) -> JsResult<String> {
    let v = item(handle, |s| s.to_vault())?;
    with_profile(|p| p.put_item("vault", v, now as u64))
}
