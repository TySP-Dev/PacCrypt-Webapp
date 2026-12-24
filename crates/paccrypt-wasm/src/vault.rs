//! Vault helpers that must run next to the secrets: TOTP codes, TOTP QR codes and RSA keys.
//! TOTP secrets and private keys are read from the profile here and never sent to JS
//! (except a QR/secret the user asked to see in order to add it to another app).

use crate::account::with_profile;
use crate::handles::{insert, with, Slot};
use crate::{js_err, private_of, public_of, to_js, JsResult};
use paccrypt_core::totp::{Account, HashAlg};
use paccrypt_core::{import, qr, rsa_hybrid, wifi, Error};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::HashSet;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn s(m: &Map<String, Value>, k: &str) -> String {
    m.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

pub(crate) fn account_of(m: &Map<String, Value>) -> paccrypt_core::Result<Account> {
    let share = s(m, "type") == "share";
    if !(s(m, "type") == "totp" || share) || s(m, "otpSecret").is_empty() {
        return Err(Error::invalid("that item is not an authenticator code"));
    }
    Ok(Account {
        issuer: if share { "PacShare".into() } else { s(m, "issuer") },
        label: if share { s(m, "shareId") } else { s(m, "label") },
        alg: HashAlg::parse(&s(m, "alg")).unwrap_or(HashAlg::Sha1),
        digits: m.get("digits").and_then(Value::as_u64).unwrap_or(6) as u32,
        period: m.get("period").and_then(Value::as_u64).unwrap_or(30).max(1),
        secret: Zeroizing::new(s(m, "otpSecret")),
    })
}

fn item_of(a: &Account) -> Value {
    json!({
        "type": "totp",
        "issuer": a.issuer,
        "label": a.label,
        "alg": a.alg.name(),
        "digits": a.digits,
        "period": a.period,
        "otpSecret": a.secret.as_str(),
    })
}

/// Adds an authenticator account from a pasted `otpauth://` link or a base32 secret.
#[wasm_bindgen]
pub fn vault_totp_add(input: &str, label: &str, issuer: &str, now: f64) -> JsResult<String> {
    let a = Account::parse(input, label, issuer).map_err(js_err)?;
    with_profile(|p| p.put_item("vault", item_of(&a), now as u64))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Shown {
    id: String,
    secret: String,
    qr: qr::Matrix,
}

/// Makes a new random secret, stores it, and returns its QR so another app can scan it.
#[wasm_bindgen]
pub fn vault_totp_new(label: &str, issuer: &str, now: f64) -> JsResult<JsValue> {
    let a = Account::generate(label, issuer);
    let id = with_profile(|p| p.put_item("vault", item_of(&a), now as u64))?;
    let qr = qr::matrix(&a.to_uri()).map_err(js_err)?;
    to_js(&Shown {
        id,
        secret: a.secret.to_string(),
        qr,
    })
}

/// Shows an existing account's QR and secret again (an explicit user action).
#[wasm_bindgen]
pub fn vault_totp_show(id: &str) -> JsResult<JsValue> {
    let a = with_profile(|p| account_of(p.item("vault", id)?))?;
    let qr = qr::matrix(&a.to_uri()).map_err(js_err)?;
    to_js(&Shown {
        id: id.into(),
        secret: a.secret.to_string(),
        qr,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Code {
    id: String,
    code: String,
    next: String,
    remaining: u64,
    period: u64,
}

/// Current and next code for every authenticator account. `now_ms` is Date.now().
#[wasm_bindgen]
pub fn vault_totp_codes(now_ms: f64) -> JsResult<JsValue> {
    let t = (now_ms / 1000.0) as u64;
    let codes = with_profile(|p| {
        let items = p.view("vault")?;
        let mut out = vec![];
        for it in items.as_array().into_iter().flatten() {
            let ty = it.get("type").and_then(Value::as_str);
            if !(ty == Some("totp")
                || (ty == Some("share") && it.get("otpSecret").is_some_and(|v| !v.is_null())))
            {
                continue;
            }
            let id = it["id"].as_str().unwrap_or_default();
            let Ok(a) = account_of(p.item("vault", id)?) else {
                continue;
            };
            let (Ok(code), Ok(next)) = (a.code(t), a.code(t + a.period)) else {
                continue;
            };
            out.push(Code {
                id: id.into(),
                code,
                next,
                remaining: a.remaining(t),
                period: a.period,
            });
        }
        Ok(out)
    })?;
    to_js(&codes)
}

#[derive(Serialize)]
struct Opened {
    handle: u32,
    name: String,
}

/// Holds a pasted secret or `otpauth://` link for a one-off code. Nothing is stored; drop the
/// handle when done.
#[wasm_bindgen]
pub fn totp_open(input: &str) -> JsResult<JsValue> {
    let a = Account::parse(input, "", "").map_err(js_err)?;
    let name = [a.issuer.as_str(), a.label.as_str()]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    to_js(&Opened {
        handle: insert(Slot::Totp(Box::new(a))),
        name,
    })
}

/// The code for a handle from `totp_open`. `now_ms` is Date.now().
#[wasm_bindgen]
pub fn totp_code(handle: u32, now_ms: f64) -> JsResult<JsValue> {
    let t = (now_ms / 1000.0) as u64;
    let code = with(handle, |s| match s {
        Slot::Totp(a) => Ok(Code {
            id: String::new(),
            code: a.code(t)?,
            next: a.code(t + a.period)?,
            remaining: a.remaining(t),
            period: a.period,
        }),
        _ => Err(Error::invalid("that is not an authenticator secret")),
    })?;
    to_js(&code)
}

/// The "scan to join" QR code of a saved Wi-Fi network (an explicit user action).
#[wasm_bindgen]
pub fn vault_wifi_qr(id: &str) -> JsResult<JsValue> {
    let m = with_profile(|p| {
        let m = p.item("vault", id)?;
        if s(m, "type") != "wifi" {
            return Err(Error::invalid("that is not a Wi-Fi network"));
        }
        let hidden = m.get("hidden").and_then(Value::as_bool).unwrap_or(false);
        let password = Zeroizing::new(s(m, "password"));
        qr::matrix(&wifi::uri(&s(m, "name"), &s(m, "security"), &password, hidden)?)
    })?;
    to_js(&m)
}

/// Any text as a QR matrix (PacShare links, public keys…).
#[wasm_bindgen]
pub fn qr_matrix(text: &str) -> JsResult<JsValue> {
    to_js(&qr::matrix(text).map_err(js_err)?)
}

/// Saves the RSA key behind `handle` in the vault (private PEM as a secret field).
#[wasm_bindgen]
pub fn vault_rsa_save(handle: u32, name: &str, now: f64) -> JsResult<String> {
    use rsa::traits::PublicKeyParts;
    let public = public_of(handle)?;
    let public_pem = rsa_hybrid::public_to_pem(&public).map_err(js_err)?;
    let private_pem = private_of(handle, |k| rsa_hybrid::private_to_pem(k).map(|z| z.to_string())).ok();
    let fp = rsa_hybrid::fingerprint(&public);
    let mut item = json!({
        "type": "rsa",
        "name": name.trim().chars().take(64).collect::<String>(),
        "bits": public.size() * 8,
        "fingerprint": fp,
        "hasPrivate": private_pem.is_some(),
        "publicPem": public_pem,
    });
    if let Some(pem) = private_pem {
        item["privatePem"] = json!(pem);
    }
    with_profile(|p| p.put_item("vault", item, now as u64))
}

/// Opens a vault RSA key as a handle for the Encrypt tool.
#[wasm_bindgen]
pub fn vault_rsa_open(id: &str) -> JsResult<u32> {
    let slot = with_profile(|p| {
        let m = p.item("vault", id)?;
        if s(m, "type") != "rsa" {
            return Err(Error::invalid("that item is not an RSA key"));
        }
        let pem = Zeroizing::new(s(m, "privatePem"));
        if !pem.is_empty() {
            return Ok(Slot::RsaPrivate(Box::new(rsa_hybrid::private_from_pem(&pem)?)));
        }
        Ok(Slot::RsaPublic(Box::new(rsa_hybrid::public_from_pem(&s(
            m,
            "publicPem",
        ))?)))
    })?;
    Ok(insert(slot))
}

thread_local! {
    /// What was read from another app's export, waiting for the player to confirm. Without duplicates.
    static STAGED: RefCell<Option<import::Parsed>> = const { RefCell::new(None) };
}

#[derive(Serialize)]
struct Named {
    name: String,
    user: String,
}

#[derive(Serialize)]
struct Found {
    logins: Vec<Named>,
    codes: Vec<Named>,
    duplicates: usize,
    other: usize,
    failed: Vec<String>,
    shortened: Vec<String>,
}

/// Reads an export of another password manager and keeps it here. JS gets names, no secrets.
#[wasm_bindgen]
pub fn vault_import_read(data: Vec<u8>) -> JsResult<JsValue> {
    vault_import_cancel();
    let data = Zeroizing::new(data);
    let mut p = import::parse(&data).map_err(js_err)?;
    let (mut seen_logins, mut seen_codes) = with_profile(|pr| {
        let (mut l, mut c) = (HashSet::new(), HashSet::new());
        for it in pr.view("vault")?.as_array().into_iter().flatten() {
            let m = pr.item("vault", it["id"].as_str().unwrap_or_default())?;
            match m.get("type").and_then(Value::as_str) {
                Some("login") => {
                    let pw = Zeroizing::new(s(m, "password"));
                    l.insert(import::login_key(
                        &s(m, "name"),
                        &s(m, "username"),
                        &s(m, "url"),
                        &pw,
                        &s(m, "note"),
                    ));
                }
                Some("totp") => {
                    c.insert(import::code_key(&Zeroizing::new(s(m, "otpSecret"))));
                }
                _ => {}
            }
        }
        Ok((l, c))
    })?;
    let before = p.logins.len() + p.codes.len();
    p.logins.retain(|l| seen_logins.insert(l.key()));
    p.codes.retain(|a| seen_codes.insert(import::code_key(&a.secret)));
    let named = |name: &str, user: &str| Named {
        name: name.into(),
        user: user.into(),
    };
    let out = Found {
        logins: p.logins.iter().map(|l| named(&l.name, &l.username)).collect(),
        codes: p.codes.iter().map(|a| named(&a.issuer, &a.label)).collect(),
        duplicates: before - p.logins.len() - p.codes.len(),
        other: p.other,
        failed: p.failed.clone(),
        shortened: p.shortened.clone(),
    };
    STAGED.with(|s| *s.borrow_mut() = Some(p));
    to_js(&out)
}

/// Saves what `vault_import_read` found: all of it, or nothing if it doesn't fit in `max_bytes`.
#[wasm_bindgen]
pub fn vault_import_save(max_bytes: u32, now: f64) -> JsResult<()> {
    let p = STAGED
        .with(|s| s.borrow_mut().take())
        .ok_or_else(|| js_err(Error::invalid("choose the file again")))?;
    let mut items: Vec<Value> = p.codes.iter().map(item_of).collect();
    for l in &p.logins {
        let mut v = json!({
            "type": "login",
            "name": l.name,
            "username": l.username,
            "url": l.url,
            "note": l.note.as_str(),
            "source": "import",
        });
        if !l.password.is_empty() {
            v["password"] = json!(l.password.as_str());
        }
        items.push(v);
    }
    with_profile(|pr| pr.add_items("vault", items, now as u64, max_bytes as usize))
}

#[wasm_bindgen]
pub fn vault_import_cancel() {
    STAGED.with(|s| s.borrow_mut().take());
}
