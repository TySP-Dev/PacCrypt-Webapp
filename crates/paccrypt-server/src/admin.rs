//! The admin page's API. Admins manage accounts, keys and limits. Nothing here can read a vault,
//! a share or a chat, because the server doesn't have the keys.

use crate::accounts;
use crate::auth::Who;
use crate::error::{Api, ApiError};
use crate::mail;
use crate::settings::{self, Settings};
use crate::shares;
use crate::state::{App, HOUR};
use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use paccrypt_core::util::b64url;
use serde::Deserialize;
use serde_json::{json, Value};

pub async fn overview(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.is_admin()?;
    let (users, active, pending, keys, shares, bytes, calls): (i64, i64, i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM accounts),
                (SELECT count(*) FROM accounts WHERE last_seen > now() - interval '7 days'),
                (SELECT count(*) FROM api_keys WHERE status = 'pending'),
                (SELECT count(*) FROM api_keys WHERE status = 'active' AND expires_at > now()),
                (SELECT count(*) FROM shares WHERE expires_at > now()),
                (SELECT coalesce(sum(bytes), 0)::bigint FROM shares WHERE expires_at > now()),
                (SELECT coalesce(sum(uses), 0)::bigint FROM api_keys)",
        )
        .fetch_one(&app.db)
        .await?;
    Ok(Json(json!({
        "users": users, "activeUsers": active, "pendingKeys": pending, "activeKeys": keys,
        "shares": shares, "shareBytes": bytes, "apiCalls": calls,
        "emailReady": mail::ready(&app.set().smtp), "version": paccrypt_core::VERSION,
    })))
}

#[derive(Deserialize)]
pub struct Find {
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: i64,
}

const PAGE: i64 = 50;

pub async fn keys(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.is_admin()?;
    type Row = (
        String,
        String,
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
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT k.id, a.username, k.name, k.reason, k.scopes, k.status, k.note, k.requested_at, k.expires_at, k.last_used, k.uses
         FROM api_keys k JOIN accounts a ON a.id = k.account_id
         ORDER BY k.status = 'pending' DESC, k.requested_at DESC LIMIT 300",
    )
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, user, name, reason, scopes, status, note, at, expires, used, uses)| {
            json!({ "id": id, "username": user, "name": name, "reason": reason, "scopes": scopes, "status": status,
                    "note": note, "requestedAt": at, "expiresAt": expires, "lastUsed": used, "uses": uses })
        })
        .collect();
    Ok(Json(json!({ "keys": list })))
}

#[derive(Deserialize)]
pub struct Decide {
    decision: String,
    #[serde(default)]
    note: String,
    /// Fewer permissions than were asked for
    scopes: Option<Vec<String>>,
}

/// Approves, denies or revokes. Approving never shows the key to the admin: its owner collects it.
pub async fn decide(app: &App, actor: &str, id: &str, b: &Decide) -> Api<()> {
    let (from, to) = match b.decision.as_str() {
        "approve" => (vec!["pending"], "approved"),
        "deny" => (vec!["pending"], "denied"),
        "revoke" => (vec!["approved", "active"], "revoked"),
        _ => return Err(ApiError::invalid("Approve, deny or revoke.")),
    };
    if b.scopes.as_ref().is_some_and(|s| s.is_empty()) {
        return Err(ApiError::invalid("Leave at least one permission."));
    }
    let done = sqlx::query(
        "UPDATE api_keys SET status = $2, note = $3, decided_at = now(),
                hash = CASE WHEN $2 = 'revoked' THEN NULL ELSE hash END,
                scopes = CASE WHEN $5::text[] IS NULL THEN scopes
                              ELSE ARRAY(SELECT s FROM unnest(scopes) s WHERE s = ANY ($5)) END,
                expires_at = CASE WHEN $2 = 'approved' THEN now() + make_interval(days => $6) ELSE expires_at END
         WHERE id = $1 AND status = ANY ($4)",
    )
    .bind(id)
    .bind(to)
    .bind(b.note.chars().take(500).collect::<String>())
    .bind(from.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    .bind(&b.scopes)
    .bind(app.set().api_key_days as i32)
    .execute(&app.db)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::conflict("That request has already been handled."));
    }
    app.audit(actor, &format!("key.{to}"), id).await;
    let owner: String = sqlx::query_scalar("SELECT account_id FROM api_keys WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    match to {
        "approved" => mail::notice(
            app,
            &owner,
            "Your API key was approved",
            "Collect it in PacCrypt under Settings, API keys. It is shown once.",
        ),
        "denied" => mail::notice(
            app,
            &owner,
            "Your API key request was declined",
            "See the reason in PacCrypt under Settings, API keys.",
        ),
        _ => mail::notice(
            app,
            &owner,
            "Your API key was revoked",
            "An admin revoked one of your API keys. It has stopped working.",
        ),
    }
    Ok(())
}

pub async fn decide_key(
    State(app): State<App>,
    who: Who,
    Path(id): Path<String>,
    Json(b): Json<Decide>,
) -> Api<Json<Value>> {
    who.is_admin()?;
    who.sure()?;
    decide(&app, &who.username, &id, &b).await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn users(State(app): State<App>, who: Who, Query(f): Query<Find>) -> Api<Json<Value>> {
    who.is_admin()?;
    type Row = (
        String,
        String,
        String,
        bool,
        bool,
        bool,
        bool,
        Option<DateTime<Utc>>,
        i64,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.id, a.username, a.created_on, a.role = 'admin', a.suspended, a.totp_secret IS NOT NULL, l.username IS NOT NULL, a.last_seen,
                (SELECT coalesce(sum(octet_length(data)), 0)::bigint FROM slots s WHERE s.account_id = a.id),
                (SELECT coalesce(sum(bytes), 0)::bigint FROM shares s WHERE s.account_id = a.id AND s.expires_at > now())
         FROM accounts a LEFT JOIN patchwork_links l ON l.account_id = a.id
         WHERE strpos(a.username, $1) > 0 OR $1 = '' ORDER BY a.created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(f.q.trim().trim_start_matches('@').to_lowercase())
    .bind(PAGE)
    .bind(f.page.clamp(0, 100_000) * PAGE)
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, username, created, admin, suspended, two, linked, seen, vault, shares)| {
            json!({ "id": id, "username": username, "createdOn": created, "admin": admin, "suspended": suspended,
                    "twoFactor": two, "patchwork": linked, "lastSeen": seen, "vaultBytes": vault, "shareBytes": shares })
        })
        .collect();
    Ok(Json(json!({ "more": list.len() as i64 == PAGE, "users": list })))
}

#[derive(Deserialize)]
pub struct Act {
    action: String,
}

pub async fn act(
    State(app): State<App>,
    who: Who,
    Path(id): Path<String>,
    Json(b): Json<Act>,
) -> Api<Json<Value>> {
    who.is_admin()?;
    who.sure()?;
    // Also keeps at least one admin: the one doing this.
    if id == who.id {
        return Err(ApiError::refused(
            "Use Settings in PacCrypt for your own account.",
        ));
    }
    let name: String = sqlx::query_scalar("SELECT username FROM accounts WHERE id = $1")
        .bind(&id)
        .fetch_optional(&app.db)
        .await?
        .ok_or_else(|| ApiError::not_found("No such user."))?;
    let end_sessions = "DELETE FROM sessions WHERE account_id = $1";
    let steps: &[&'static str] = match b.action.as_str() {
        "suspend" => &["UPDATE accounts SET suspended = true WHERE id = $1", end_sessions],
        "restore" => &["UPDATE accounts SET suspended = false WHERE id = $1"],
        "sign_out" => &[end_sessions],
        "2fa_off" => &[
            "UPDATE accounts SET totp_secret = NULL, totp_pending = NULL WHERE id = $1",
            "DELETE FROM backup_codes WHERE account_id = $1",
        ],
        "make_admin" => &["UPDATE accounts SET role = 'admin' WHERE id = $1"],
        "remove_admin" => &["UPDATE accounts SET role = 'user' WHERE id = $1"],
        "delete" => &[],
        _ => return Err(ApiError::invalid("Unknown action.")),
    };
    if b.action == "delete" {
        accounts::remove(&app, &id).await?;
    }
    let mut tx = app.db.begin().await?;
    for q in steps {
        sqlx::query(*q).bind(&id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    if matches!(b.action.as_str(), "suspend" | "sign_out") {
        app.hub.drop_account(&id);
    }
    if b.action == "2fa_off" {
        mail::notice(
            &app,
            &id,
            "Two-factor sign-in was turned off",
            "An admin turned off two-factor sign-in for your account. Your master password is still needed.",
        );
    }
    app.audit(&who.username, &format!("user.{}", b.action), &name)
        .await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn list_shares(State(app): State<App>, who: Who, Query(f): Query<Find>) -> Api<Json<Value>> {
    who.is_admin()?;
    type Row = (
        String,
        String,
        i64,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<i32>,
        i32,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, a.username, s.bytes, s.created_at, s.expires_at, s.max_downloads, s.downloads
         FROM shares s JOIN accounts a ON a.id = s.account_id
         WHERE s.expires_at > now() AND (strpos(a.username, $1) > 0 OR $1 = '') ORDER BY s.created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(f.q.trim().trim_start_matches('@').to_lowercase())
    .bind(PAGE)
    .bind(f.page.clamp(0, 100_000) * PAGE)
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, user, bytes, created, expires, max, n)| {
            json!({ "id": id, "username": user, "bytes": bytes, "createdAt": created, "expiresAt": expires,
                    "maxDownloads": max, "downloads": n })
        })
        .collect();
    Ok(Json(json!({ "more": list.len() as i64 == PAGE, "shares": list })))
}

pub async fn end_share(State(app): State<App>, who: Who, Path(id): Path<String>) -> Api<Json<Value>> {
    who.is_admin()?;
    who.sure()?;
    let done = sqlx::query("DELETE FROM shares WHERE id = $1")
        .bind(&id)
        .execute(&app.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("That share has already ended."));
    }
    shares::delete_file(&app, &id).await;
    app.audit(&who.username, "share.ended", &id).await;
    Ok(Json(json!({ "ok": true })))
}

fn shown(s: &Settings) -> Value {
    let mut v = serde_json::to_value(s).expect("settings serialise");
    let has = !s.smtp.password_enc.is_empty();
    if let Some(m) = v["smtp"].as_object_mut() {
        m.remove("passwordEnc");
        m.insert("hasPassword".into(), json!(has));
    }
    v
}

pub async fn get_settings(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.is_admin()?;
    Ok(Json(shown(&app.set())))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Save {
    settings: Settings,
    /// Only when it changes; an empty string removes it
    smtp_password: Option<String>,
}

pub async fn save_settings(State(app): State<App>, who: Who, Json(b): Json<Save>) -> Api<Json<Value>> {
    who.is_admin()?;
    who.sure()?;
    let old = app.set().smtp;
    let mut s = b.settings;
    s.smtp.password_enc = match b.smtp_password {
        Some(p) if p.is_empty() => String::new(),
        Some(p) => b64url(&app.seal("smtp", p.as_bytes())),
        // A saved password only ever goes to the server it was entered for.
        None if s.smtp.host != old.host && !old.password_enc.is_empty() && !s.smtp.host.is_empty() => {
            return Err(ApiError::invalid(
                "Enter the SMTP password again for the new server.",
            ))
        }
        None => old.password_enc,
    };
    settings::save(&app, s).await?;
    app.audit(&who.username, "settings.saved", "").await;
    Ok(Json(shown(&app.set())))
}

#[derive(Deserialize)]
pub struct To {
    to: String,
}

pub async fn test_mail(State(app): State<App>, who: Who, Json(b): Json<To>) -> Api<Json<Value>> {
    who.is_admin()?;
    app.limit("testmail", 10, HOUR)?;
    mail::send(
        &app,
        &b.to,
        "PacCrypt test email",
        "Email from your PacCrypt server works.",
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn apps(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.is_admin()?;
    type Row = (String, String, String, Vec<String>, Vec<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT client_id, name, kind, origins, redirect_uris FROM official_apps ORDER BY name",
    )
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, kind, origins, uris)| {
            json!({ "clientId": id, "name": name, "kind": kind, "origins": origins, "redirectUris": uris })
        })
        .collect();
    Ok(Json(json!({ "apps": list })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewApp {
    client_id: String,
    name: String,
    kind: String,
    #[serde(default)]
    origins: Vec<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

fn local(u: &url::Url) -> bool {
    matches!(u.host_str(), Some("localhost" | "127.0.0.1"))
}

pub async fn save_app(State(app): State<App>, who: Who, Json(b): Json<NewApp>) -> Api<Json<Value>> {
    who.is_admin()?;
    who.sure()?;
    let id_ok = (3..=40).contains(&b.client_id.len())
        && b.client_id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    let name = b.name.trim();
    if !id_ok
        || name.is_empty()
        || name.chars().count() > 60
        || !["client", "integration"].contains(&b.kind.as_str())
    {
        return Err(ApiError::invalid(
            "Enter an id (lower-case letters, digits, dashes), a name and a kind.",
        ));
    }
    for o in &b.origins {
        let ext = [
            "chrome-extension://",
            "moz-extension://",
            "safari-web-extension://",
        ]
        .iter()
        .any(|p| {
            o.strip_prefix(p)
                .is_some_and(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        });
        let web = url::Url::parse(o)
            .is_ok_and(|u| u.origin().ascii_serialization() == *o && (u.scheme() == "https" || local(&u)));
        if !ext && !web {
            return Err(ApiError::invalid(format!(
                "{o} isn't an exact https address or extension address."
            )));
        }
    }
    for r in &b.redirect_uris {
        let ok =
            url::Url::parse(r).is_ok_and(|u| (u.scheme() == "https" || local(&u)) && u.fragment().is_none());
        if !ok {
            return Err(ApiError::invalid(format!("{r} must be a full https address.")));
        }
    }
    if b.kind == "integration" && b.redirect_uris.is_empty() {
        return Err(ApiError::invalid(
            "An integration needs the address to return to.",
        ));
    }
    sqlx::query(
        "INSERT INTO official_apps (client_id, name, kind, origins, redirect_uris) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (client_id) DO UPDATE SET name = $2, kind = $3, origins = $4, redirect_uris = $5",
    )
    .bind(&b.client_id)
    .bind(name)
    .bind(&b.kind)
    .bind(&b.origins)
    .bind(&b.redirect_uris)
    .execute(&app.db)
    .await?;
    app.audit(&who.username, "app.saved", &b.client_id).await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_app(State(app): State<App>, who: Who, Path(id): Path<String>) -> Api<Json<Value>> {
    who.is_admin()?;
    who.sure()?;
    let users: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT account_id FROM sessions WHERE client_id = $1")
            .bind(&id)
            .fetch_all(&app.db)
            .await?;
    // Its sessions go with it.
    sqlx::query("DELETE FROM official_apps WHERE client_id = $1")
        .bind(&id)
        .execute(&app.db)
        .await?;
    for u in users {
        app.hub.drop_account(&u);
    }
    app.audit(&who.username, "app.removed", &id).await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn audit_log(State(app): State<App>, who: Who, Query(f): Query<Find>) -> Api<Json<Value>> {
    who.is_admin()?;
    let rows: Vec<(DateTime<Utc>, String, String, String)> = sqlx::query_as(
        "SELECT l.at, coalesce(a.username, l.actor), l.action, l.subject
         FROM audit l LEFT JOIN accounts a ON a.id = l.actor ORDER BY l.id DESC LIMIT $1 OFFSET $2",
    )
    .bind(PAGE)
    .bind(f.page.clamp(0, 100_000) * PAGE)
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(at, actor, action, subject)| json!({ "at": at, "actor": actor, "action": action, "subject": subject }))
        .collect();
    Ok(Json(json!({ "more": list.len() as i64 == PAGE, "events": list })))
}

// ---------------------------------------------------------------- command line

pub async fn cli(app: &App, args: &[String]) -> Result<(), String> {
    let e = |e: ApiError| e.message;
    let db = |e: sqlx::Error| e.to_string();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["admin", verb @ ("grant" | "remove"), name] => {
            let role = if verb == "grant" { "admin" } else { "user" };
            let done = sqlx::query("UPDATE accounts SET role = $2 WHERE username = $1")
                .bind(name)
                .bind(role)
                .execute(&app.db)
                .await
                .map_err(db)?;
            if done.rows_affected() == 0 {
                return Err(format!("There is no account called {name}. Sign up in PacCrypt first."));
            }
            app.audit("command line", &format!("admin.{verb}"), name).await;
            println!("{name} is now: {role}. The admin page also needs two-factor sign-in.");
        }
        ["keys"] => {
            let rows: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT k.id, a.username, k.status, k.name FROM api_keys k JOIN accounts a ON a.id = k.account_id ORDER BY k.requested_at",
            )
            .fetch_all(&app.db)
            .await
            .map_err(db)?;
            for (id, user, status, name) in rows {
                println!("{id}  {status:<8}  @{user}  {name}");
            }
        }
        ["keys", d @ ("approve" | "deny" | "revoke"), id] => {
            let b = Decide { decision: d.into(), note: String::new(), scopes: None };
            decide(app, "command line", id, &b).await.map_err(e)?;
            println!("Done.");
        }
        _ => return Err("Usage: paccrypt-server [serve | secret | admin grant|remove <username> | keys [approve|deny|revoke <id>]]".into()),
    }
    Ok(())
}
