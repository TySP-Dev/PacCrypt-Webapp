//! Encrypted vault sections. The server checks their shape and revision, and can't read them.

use crate::auth::{Via, Who};
use crate::error::{Api, ApiError};
use crate::state::{App, MINUTE};
use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use paccrypt_core::account::envelope::{self, Envelope};
use paccrypt_core::account::is_data_slot;
use paccrypt_core::account::keyring::Keyring;
use serde::Deserialize;
use serde_json::{json, Value};

fn known(slot: &str) -> Api<()> {
    if slot == "keyring" || is_data_slot(slot) {
        return Ok(());
    }
    Err(ApiError::not_found("No such vault section."))
}

pub async fn list(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.scope("vault:read")?;
    let rows: Vec<(String, i64, i32, DateTime<Utc>)> =
        sqlx::query_as("SELECT slot, rev, octet_length(data), updated_at FROM slots WHERE account_id = $1")
            .bind(&who.id)
            .fetch_all(&app.db)
            .await?;
    let slots: Vec<Value> = rows
        .into_iter()
        .map(|(slot, rev, bytes, at)| json!({ "slot": slot, "rev": rev, "bytes": bytes, "updatedAt": at }))
        .collect();
    let max = app.set().vault_slot_mb as u64 * 1024 * 1024;
    Ok(Json(json!({ "slots": slots, "slotBytes": max })))
}

pub async fn get(State(app): State<App>, who: Who, Path(slot): Path<String>) -> Api<Json<Value>> {
    who.scope("vault:read")?;
    known(&slot)?;
    let row: Option<(i64, String, DateTime<Utc>)> =
        sqlx::query_as("SELECT rev, data, updated_at FROM slots WHERE account_id = $1 AND slot = $2")
            .bind(&who.id)
            .bind(&slot)
            .fetch_optional(&app.db)
            .await?;
    let (rev, data, at) = row.ok_or_else(|| ApiError::not_found("That section is empty."))?;
    Ok(Json(
        json!({ "slot": slot, "rev": rev, "data": data, "updatedAt": at }),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Put {
    /// The revision this change was made from; 0 for a section that doesn't exist yet.
    base_rev: i64,
    data: String,
}

/// Only an exact envelope is stored, so nothing readable can be saved by mistake.
fn check_envelope(slot: &str, data: &str) -> Api<Envelope> {
    let v: Value =
        serde_json::from_str(data).map_err(|_| ApiError::invalid("That isn't a PacCrypt envelope."))?;
    let env = envelope::parse(data)?;
    if v.as_object().is_none_or(|o| o.len() != 5) || env.kind != slot {
        return Err(ApiError::invalid(
            "That isn't a PacCrypt envelope for this section.",
        ));
    }
    paccrypt_core::util::unb64url(&env.ct)?;
    Ok(env)
}

/// Trusted devices change the keyring too. Anything that touches the keys must go through
/// `rekey`, which also replaces the sign-in key in the same step.
fn check_keyring_edit(old: &str, new: &str) -> Api<()> {
    let (o, n) = (Keyring::parse(old)?, Keyring::parse(new)?);
    let same = o.ak == n.ak
        && o.kdf == n.kdf
        && o.wrap_pmk == n.wrap_pmk
        && o.wrap_rec == n.wrap_rec
        && o.wrap_dk == n.wrap_dk
        && o.dk_id == n.dk_id
        && o.prev_dk == n.prev_dk;
    if same {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "Your keys were changed on another device. Unlock again first.",
        ))
    }
}

pub async fn put(
    State(app): State<App>,
    who: Who,
    Path(slot): Path<String>,
    Json(b): Json<Put>,
) -> Api<Json<Value>> {
    who.scope("vault:write")?;
    known(&slot)?;
    app.limit(format!("vault:{}", who.id), 120, MINUTE)?;
    let max = app.set().vault_slot_mb as usize * 1024 * 1024;
    if b.data.len() > max {
        return Err(ApiError::too_large("This vault section is full."));
    }
    let stale = || ApiError::conflict("This section changed on another device.");
    let mut tx = app.db.begin().await?;
    if slot == "keyring" {
        if matches!(who.via, Via::Key { .. }) {
            return Err(ApiError::refused("API keys can't change the keyring."));
        }
        let old: String = sqlx::query_scalar(
            "SELECT data FROM slots WHERE account_id = $1 AND slot = 'keyring' FOR UPDATE",
        )
        .bind(&who.id)
        .fetch_one(&mut *tx)
        .await?;
        check_keyring_edit(&old, &b.data)?;
    } else {
        check_envelope(&slot, &b.data)?;
    }
    let row: Option<(i64, DateTime<Utc>)> = if b.base_rev == 0 {
        sqlx::query_as(
            "INSERT INTO slots (account_id, slot, data) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING rev, updated_at",
        )
        .bind(&who.id)
        .bind(&slot)
        .bind(&b.data)
        .fetch_optional(&mut *tx)
        .await?
    } else {
        sqlx::query_as(
            "UPDATE slots SET data = $3, rev = rev + 1, updated_at = now()
             WHERE account_id = $1 AND slot = $2 AND rev = $4 RETURNING rev, updated_at",
        )
        .bind(&who.id)
        .bind(&slot)
        .bind(&b.data)
        .bind(b.base_rev)
        .fetch_optional(&mut *tx)
        .await?
    };
    let (rev, at) = row.ok_or_else(stale)?;
    tx.commit().await?;
    Ok(Json(
        json!({ "slot": slot, "rev": rev, "bytes": b.data.len(), "updatedAt": at }),
    ))
}

pub async fn delete(State(app): State<App>, who: Who, Path(slot): Path<String>) -> Api<Json<Value>> {
    who.user()?;
    known(&slot)?;
    if slot == "keyring" {
        return Err(ApiError::refused("Delete the account to remove its keys."));
    }
    let done = sqlx::query("DELETE FROM slots WHERE account_id = $1 AND slot = $2")
        .bind(&who.id)
        .bind(&slot)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "deleted": done.rows_affected() == 1 })))
}
