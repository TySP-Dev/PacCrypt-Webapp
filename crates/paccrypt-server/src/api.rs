//! API keys, and what other services do with them: encrypt, decrypt and PacShare on the server.
//! Plaintext and passwords exist only in memory while a request runs. Nothing here logs them.
//! There is no RSA: the `rsa` crate's timing weakness (RUSTSEC-2023-0071) matters on a server.

use crate::auth::Who;
use crate::error::{Api, ApiError};
use crate::shares;
use crate::state::{hash, new_id, token, App, HOUR};
use axum::extract::{Multipart, Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use paccrypt_core::kdf::{Argon2Params, BASE_PBKDF2_ITERATIONS};
use paccrypt_core::{engine, pacshare, stream, Algorithm};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const SCOPES: [&str; 6] = [
    "encrypt",
    "decrypt",
    "pacshare:read",
    "pacshare:write",
    "vault:read",
    "vault:write",
];

// ---------------------------------------------------------------- asking for a key

#[derive(Deserialize)]
pub struct Ask {
    name: String,
    reason: String,
    scopes: Vec<String>,
}

pub async fn request(State(app): State<App>, who: Who, Json(b): Json<Ask>) -> Api<Json<Value>> {
    who.user()?;
    if !app.set().api_requests {
        return Err(ApiError::refused("API key requests are closed at the moment."));
    }
    app.limit(format!("askkey:{}", who.id), 5, HOUR)?;
    let (name, reason) = (b.name.trim(), b.reason.trim());
    if name.is_empty() || name.chars().count() > 60 {
        return Err(ApiError::invalid("Give the key a name of up to 60 characters."));
    }
    if reason.chars().count() < 10 || reason.chars().count() > 1000 {
        return Err(ApiError::invalid(
            "Say what the key is for, in 10 to 1,000 characters.",
        ));
    }
    let mut scopes = b.scopes;
    scopes.sort();
    scopes.dedup();
    if scopes.is_empty() || scopes.iter().any(|s| !SCOPES.contains(&s.as_str())) {
        return Err(ApiError::invalid("Choose what the key may do."));
    }
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys WHERE account_id = $1 AND status IN ('pending', 'approved', 'active')",
    )
    .bind(&who.id)
    .fetch_one(&app.db)
    .await?;
    if open >= 10 {
        return Err(ApiError::refused("You can have 10 keys and requests at a time."));
    }
    let id = new_id().replace(['-', '_'], "x");
    sqlx::query("INSERT INTO api_keys (id, account_id, name, reason, scopes) VALUES ($1, $2, $3, $4, $5)")
        .bind(&id)
        .bind(&who.id)
        .bind(name)
        .bind(reason)
        .bind(&scopes)
        .execute(&app.db)
        .await?;
    app.audit(&who.id, "key.requested", &id).await;
    Ok(Json(json!({ "id": id, "status": "pending" })))
}

type KeyRow = (
    String,
    String,
    Vec<String>,
    String,
    String,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    i64,
);

pub async fn keys(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.user()?;
    let rows: Vec<KeyRow> = sqlx::query_as(
        "SELECT id, name, scopes, status, note, requested_at, expires_at, last_used, uses
         FROM api_keys WHERE account_id = $1 ORDER BY requested_at DESC LIMIT 100",
    )
    .bind(&who.id)
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, scopes, status, note, at, expires, used, uses)| {
            json!({ "id": id, "name": name, "scopes": scopes, "status": status, "note": note,
                    "requestedAt": at, "expiresAt": expires, "lastUsed": used, "uses": uses })
        })
        .collect();
    Ok(Json(json!({ "keys": list })))
}

/// Makes an approved key. It is shown here once, and only its hash is kept.
pub async fn claim(State(app): State<App>, who: Who, Path(id): Path<String>) -> Api<Json<Value>> {
    who.sure()?;
    let key = format!("pck_{id}.{}", token());
    let done = sqlx::query(
        "UPDATE api_keys SET hash = $3, status = 'active' WHERE id = $1 AND account_id = $2 AND status = 'approved'",
    )
    .bind(&id)
    .bind(&who.id)
    .bind(hash(&key))
    .execute(&app.db)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::conflict("This key isn't waiting to be collected."));
    }
    app.audit(&who.id, "key.claimed", &id).await;
    Ok(Json(json!({ "key": key })))
}

pub async fn revoke_key(State(app): State<App>, who: Who, Path(id): Path<String>) -> Api<Json<Value>> {
    who.user()?;
    let done = sqlx::query(
        "UPDATE api_keys SET status = 'revoked', hash = NULL
         WHERE id = $1 AND account_id = $2 AND status IN ('pending', 'approved', 'active')",
    )
    .bind(&id)
    .bind(&who.id)
    .execute(&app.db)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("No such key."));
    }
    app.audit(&who.id, "key.revoked", &id).await;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- text

#[derive(Deserialize)]
pub struct EncryptText {
    text: Zeroizing<String>,
    password: Zeroizing<String>,
    algorithm: Option<String>,
}

fn alg(id: Option<&str>) -> Api<Algorithm> {
    Ok(Algorithm::parse(id.unwrap_or("aes_gcm"))?)
}

fn need(password: &str) -> Api<()> {
    if password.is_empty() || password.len() > 1024 {
        return Err(ApiError::invalid("Send a password of up to 1,024 bytes."));
    }
    Ok(())
}

pub async fn encrypt_text(State(app): State<App>, who: Who, Json(b): Json<EncryptText>) -> Api<Json<Value>> {
    who.key_only("encrypt")?;
    need(&b.password)?;
    let a = alg(b.algorithm.as_deref())?;
    let ct = app
        .heavy(move || engine::encrypt_text(a, &b.text, &b.password, BASE_PBKDF2_ITERATIONS))
        .await??;
    Ok(Json(json!({ "ciphertext": ct, "algorithm": a.id() })))
}

#[derive(Deserialize)]
pub struct DecryptText {
    ciphertext: String,
    password: Zeroizing<String>,
    /// Left out: every algorithm whose layout fits is tried
    algorithm: Option<String>,
}

pub async fn decrypt_text(State(app): State<App>, who: Who, Json(b): Json<DecryptText>) -> Api<Json<Value>> {
    who.key_only("decrypt")?;
    need(&b.password)?;
    let a = b.algorithm.as_deref().map(Algorithm::parse).transpose()?;
    let (a, pt) = app
        .heavy(move || match a {
            Some(a) => {
                engine::decrypt_text(a, &b.ciphertext, &b.password, BASE_PBKDF2_ITERATIONS).map(|pt| (a, pt))
            }
            None => engine::decrypt_text_auto(&b.ciphertext, &b.password, &[BASE_PBKDF2_ITERATIONS]),
        })
        .await??;
    Ok(Json(json!({ "text": pt.as_str(), "algorithm": a.id() })))
}

// ---------------------------------------------------------------- files

struct Fields {
    text: HashMap<String, Zeroizing<String>>,
    file: Option<(String, Zeroizing<Vec<u8>>)>,
}

impl Fields {
    fn get(&self, k: &str) -> Option<&str> {
        self.text.get(k).map(|v| v.as_str()).filter(|v| !v.is_empty())
    }
    fn password(&self, k: &str) -> Api<Zeroizing<String>> {
        let v = self.get(k).unwrap_or("");
        need(v).map_err(|_| ApiError::invalid(format!("Send the {k} field.")))?;
        Ok(Zeroizing::new(v.to_string()))
    }
}

/// Reads a multipart form into memory. The caller holds an upload slot, which bounds how many
/// forms are in memory at once.
async fn fields(app: &App, mut form: Multipart) -> Api<Fields> {
    let max = app.set().api_file_mb as usize * 1024 * 1024;
    let cut = |_| ApiError::invalid("The form is damaged or was cut short.");
    let mut out = Fields {
        text: HashMap::new(),
        file: None,
    };
    while let Some(mut f) = form.next_field().await.map_err(cut)? {
        let name = f.name().unwrap_or("").to_string();
        let is_file = name == "file";
        let file_name = f.file_name().unwrap_or("file").to_string();
        let cap = if is_file { max } else { 1024 * 1024 };
        let mut data = Zeroizing::new(Vec::new());
        while let Some(c) = f.chunk().await.map_err(cut)? {
            if data.len() + c.len() > cap {
                return Err(ApiError::too_large(format!(
                    "Files are limited to {} MB here.",
                    max / 1024 / 1024
                )));
            }
            data.extend_from_slice(&c);
        }
        if is_file {
            out.file = Some((file_name, data));
        } else {
            let s =
                std::str::from_utf8(&data).map_err(|_| ApiError::invalid("Fields must be UTF-8 text."))?;
            out.text.insert(name, Zeroizing::new(s.to_string()));
        }
    }
    Ok(out)
}

fn binary(name: &str, data: Vec<u8>) -> Response {
    // Only safe characters reach the header; the caller knows the real name anyway.
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._- ".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(120)
        .collect();
    let head = [
        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{safe}\""),
        ),
    ];
    (head, data).into_response()
}

pub async fn encrypt_file(State(app): State<App>, who: Who, form: Multipart) -> Api<Response> {
    who.key_only("encrypt")?;
    let _slot = app.upload_slot().await?;
    let f = fields(&app, form).await?;
    let pw = f.password("password")?;
    let a = alg(f.get("algorithm"))?;
    let (name, data) = f.file.ok_or_else(|| ApiError::invalid("Send the file field."))?;
    let out = app
        .heavy(move || stream::encrypt_all(&data, &pw, a, Argon2Params::SHARE, pacshare::CHUNK))
        .await??;
    Ok(binary(&format!("{name}.pcf"), out))
}

pub async fn decrypt_file(State(app): State<App>, who: Who, form: Multipart) -> Api<Response> {
    who.key_only("decrypt")?;
    let _slot = app.upload_slot().await?;
    let f = fields(&app, form).await?;
    let pw = f.password("password")?;
    let (name, data) = f.file.ok_or_else(|| ApiError::invalid("Send the file field."))?;
    let out = app.heavy(move || stream::decrypt_all(&data, &pw)).await??;
    Ok(binary(name.strip_suffix(".pcf").unwrap_or(&name), out.to_vec()))
}

// ---------------------------------------------------------------- PacShare

pub async fn share_create(State(app): State<App>, who: Who, form: Multipart) -> Api<Json<Value>> {
    who.key_only("pacshare:write")?;
    app.limit(format!("share:{}", who.id), 60, HOUR)?;
    let _slot = app.upload_slot().await?;
    let mut f = fields(&app, form).await?;
    let num = |k: &str| -> Api<Option<u32>> {
        f.get(k)
            .map(|v| {
                v.parse()
                    .map_err(|_| ApiError::invalid(format!("{k} must be a number.")))
            })
            .transpose()
    };
    let limits = shares::Limits {
        hours: num("hours")?,
        max_downloads: num("maxDownloads")?.map(|n| n.min(i32::MAX as u32) as i32),
    };
    let (expires, _) = limits.check(&app)?;
    let (pickup, enc) = (f.password("pickupPassword")?, f.password("encryptionPassword")?);
    let a = alg(f.get("algorithm"))?;
    let release = f.get("releaseCode") != Some("off");
    let note = f.get("note").unwrap_or("").chars().take(500).collect::<String>();
    let (kind, name, data) = match (f.file.take(), f.text.remove("text")) {
        (Some((name, data)), None) => ("file", name, data),
        (None, Some(t)) => ("text", String::new(), Zeroizing::new(t.as_bytes().to_vec())),
        _ => return Err(ApiError::invalid("Send either the file field or the text field.")),
    };
    let sender = who.username.clone();
    let made = app
        .heavy(move || {
            pacshare::create(
                &data,
                &pacshare::Options {
                    kind,
                    name: &name,
                    mime: if kind == "text" {
                        "text/plain"
                    } else {
                        "application/octet-stream"
                    },
                    note: &note,
                    sender: &sender,
                    pickup_password: &pickup,
                    encryption_password: &enc,
                    release,
                    totp: false,
                    expires: expires.timestamp_millis() as u64,
                    alg: a,
                    params: Argon2Params::SHARE,
                    now: Utc::now().timestamp_millis() as u64,
                },
            )
        })
        .await??;
    let mut v = shares::store(&app, &who, &made.bytes, &limits).await?;
    v["releaseCode"] = json!(made.release_code.as_ref().map(|c| c.as_str()));
    Ok(Json(v))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenShare {
    pickup_password: Zeroizing<String>,
    encryption_password: Zeroizing<String>,
    release_code: Option<Zeroizing<String>>,
}

pub async fn share_open(
    State(app): State<App>,
    who: Who,
    Path(id): Path<String>,
    Json(b): Json<OpenShare>,
) -> Api<Response> {
    who.key_only("pacshare:read")?;
    let _slot = app.upload_slot().await?;
    let (path, _) = shares::take(&app, &id).await?;
    let data = tokio::fs::read(path).await?;
    let (meta, pt) = app
        .heavy(move || -> Api<_> {
            let o = pacshare::open_meta(&data, &b.pickup_password)?;
            if o.meta.totp {
                return Err(ApiError::refused(
                    "This share asks for an authenticator code. Open it in PacCrypt.",
                ));
            }
            let pt = o.decrypt(
                &data,
                &b.encryption_password,
                b.release_code.as_ref().map(|c| c.as_str()),
            )?;
            Ok((o.meta, pt))
        })
        .await??;
    match meta.kind.as_str() {
        "text" => {
            let text = std::str::from_utf8(&pt).map_err(|_| ApiError::invalid("This share is damaged."))?;
            Ok(
                Json(json!({ "kind": "text", "text": text, "sender": meta.sender, "note": meta.note }))
                    .into_response(),
            )
        }
        "file" => Ok(binary(&meta.name, pt.to_vec())),
        k => Err(ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "unsupported",
            format!("Open a share of kind {k} in PacCrypt."),
        )),
    }
}
