//! Hosted PacShares. Files hold the `PSv2` format, which only the two passwords (and the release
//! code) open. Official apps make it on the device; `api.rs` makes it here for API keys.

use crate::auth::{Ip, Who};
use crate::error::{Api, ApiError};
use crate::mail;
use crate::state::{new_id, App, HOUR, MINUTE};
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use futures_util::StreamExt;
use paccrypt_core::util::{b64url, unb64url};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;

const MB: u64 = 1024 * 1024;

fn path(app: &App, id: &str) -> PathBuf {
    app.cfg.data_dir.join("shares").join(id)
}

/// Ids come from us, but one from a URL also becomes a file name, so check its alphabet.
fn check_id(id: &str) -> Api<()> {
    let ok = id.len() == 22
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    ok.then_some(()).ok_or_else(gone)
}

fn gone() -> ApiError {
    ApiError::not_found("This share has ended, or it never existed.")
}

pub async fn delete_file(app: &App, id: &str) {
    if let Err(e) = tokio::fs::remove_file(path(app, id)).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("error: share file: {e}");
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub hours: Option<u32>,
    pub max_downloads: Option<i32>,
}

impl Limits {
    pub fn check(&self, app: &App) -> Api<(DateTime<Utc>, Option<i32>)> {
        let s = app.set();
        let hours = self.hours.unwrap_or(s.share_default_hours);
        if hours == 0 || hours > s.share_max_hours {
            return Err(ApiError::invalid(format!(
                "A share can stay up for 1 to {} hours here.",
                s.share_max_hours
            )));
        }
        let cap = s.share_max_downloads as i32;
        let max = match self.max_downloads {
            Some(n) if n < 1 => return Err(ApiError::invalid("Allow at least 1 download.")),
            Some(n) if cap > 0 => Some(n.min(cap)),
            Some(n) => Some(n),
            None => (cap > 0).then_some(cap),
        };
        Ok((Utc::now() + Duration::hours(hours as i64), max))
    }
}

/// Records an uploaded file as a share, if it fits the user's storage.
async fn finish(app: &App, who: &Who, tmp: PathBuf, bytes: u64, limits: &Limits) -> Api<Value> {
    let quota = app.set().share_quota_mb as u64 * MB;
    let id = new_id();
    let r: Api<Value> = async {
        let (expires, max) = limits.check(app)?;
        let mut tx = app.db.begin().await?;
        // Locks the account, so two uploads at once can't both take the last of the space.
        sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(&who.id)
            .execute(&mut *tx)
            .await?;
        let used: i64 =
            sqlx::query_scalar("SELECT coalesce(sum(bytes), 0)::bigint FROM shares WHERE account_id = $1 AND expires_at > now()")
                .bind(&who.id)
                .fetch_one(&mut *tx)
                .await?;
        if used as u64 + bytes > quota {
            return Err(ApiError::too_large("Your share storage is full. End a share first."));
        }
        sqlx::query("INSERT INTO shares (id, account_id, bytes, expires_at, max_downloads) VALUES ($1, $2, $3, $4, $5)")
            .bind(&id)
            .bind(&who.id)
            .bind(bytes as i64)
            .bind(expires)
            .bind(max)
            .execute(&mut *tx)
            .await?;
        tokio::fs::rename(&tmp, path(app, &id)).await?;
        if let Err(e) = tx.commit().await {
            delete_file(app, &id).await;
            return Err(e.into());
        }
        Ok(json!({
            "id": id, "url": url(app, &id), "bytes": bytes, "expiresAt": expires, "maxDownloads": max,
        }))
    }
    .await;
    if r.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    r
}

pub fn url(app: &App, id: &str) -> String {
    format!("{}/#ps2.{id}", app.cfg.origin)
}

fn tmp_path(app: &App) -> PathBuf {
    app.cfg.data_dir.join("tmp").join(new_id())
}

/// Stores a share that is already in memory (made by the API).
pub async fn store(app: &App, who: &Who, data: &[u8], limits: &Limits) -> Api<Value> {
    limits.check(app)?;
    if data.len() as u64 > app.set().share_max_mb as u64 * MB {
        return Err(ApiError::too_large("That share is too large for this server."));
    }
    let tmp = tmp_path(app);
    tokio::fs::write(&tmp, data).await?;
    finish(app, who, tmp, data.len() as u64, limits).await
}

/// Uploads a finished `.pacshare`, streamed to disk.
pub async fn upload(
    State(app): State<App>,
    who: Who,
    Query(limits): Query<Limits>,
    req: Request,
) -> Api<Json<Value>> {
    who.scope("pacshare:write")?;
    app.limit(format!("share:{}", who.id), 60, HOUR)?;
    limits.check(&app)?;
    let max = app.set().share_max_mb as u64 * MB;
    let too_large = || ApiError::too_large(format!("Shares are limited to {} MB here.", max / MB));
    let len = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if len.is_some_and(|l| l > max) {
        return Err(too_large());
    }
    let tmp = tmp_path(&app);
    let r: Api<u64> = async {
        let mut f = tokio::fs::File::create(&tmp).await?;
        let mut body = req.into_body().into_data_stream();
        let (mut n, mut head) = (0u64, Vec::new());
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|_| ApiError::invalid("The upload was cut short."))?;
            n += chunk.len() as u64;
            if n > max {
                return Err(too_large());
            }
            // Only the encrypted format is accepted, so a plain file can't be uploaded by mistake.
            if head.len() < 5 {
                head.extend_from_slice(&chunk[..chunk.len().min(5 - head.len())]);
                if head.len() == 5 && (&head[..4] != b"PSv2" || head[4] != 1) {
                    return Err(ApiError::invalid("That isn't an encrypted PacShare."));
                }
            }
            f.write_all(&chunk).await?;
        }
        if n < 128 {
            return Err(ApiError::invalid("That isn't an encrypted PacShare."));
        }
        f.sync_all().await?;
        Ok(n)
    }
    .await;
    match r {
        Ok(n) => Ok(Json(finish(&app, &who, tmp, n, &limits).await?)),
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(e)
        }
    }
}

pub async fn list(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.scope("pacshare:read")?;
    type Row = (String, i64, DateTime<Utc>, DateTime<Utc>, Option<i32>, i32);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, bytes, created_at, expires_at, max_downloads, downloads FROM shares
         WHERE account_id = $1 AND expires_at > now() ORDER BY created_at DESC",
    )
    .bind(&who.id)
    .fetch_all(&app.db)
    .await?;
    let shares: Vec<Value> = rows
        .into_iter()
        .map(|(id, bytes, created, expires, max, n)| {
            json!({ "id": id, "url": url(&app, &id), "bytes": bytes, "createdAt": created,
                    "expiresAt": expires, "maxDownloads": max, "downloads": n })
        })
        .collect();
    Ok(Json(json!({ "shares": shares })))
}

/// Size and expiry, for anyone with the link. Doesn't count as a download.
pub async fn info(State(app): State<App>, Ip(ip): Ip, Path(id): Path<String>) -> Api<Json<Value>> {
    app.limit(format!("share-get:{ip}"), 60, MINUTE)?;
    check_id(&id)?;
    let row: Option<(i64, DateTime<Utc>)> = sqlx::query_as(
        "SELECT bytes, expires_at FROM shares
         WHERE id = $1 AND expires_at > now() AND (max_downloads IS NULL OR downloads < max_downloads)",
    )
    .bind(&id)
    .fetch_optional(&app.db)
    .await?;
    let (bytes, expires) = row.ok_or_else(gone)?;
    Ok(Json(json!({ "bytes": bytes, "expiresAt": expires })))
}

/// Takes one download, so the limit holds even when several people open the link at once.
pub async fn take(app: &App, id: &str) -> Api<(PathBuf, i64)> {
    check_id(id)?;
    let bytes: Option<i64> = sqlx::query_scalar(
        "UPDATE shares SET downloads = downloads + 1
         WHERE id = $1 AND expires_at > now() AND (max_downloads IS NULL OR downloads < max_downloads) RETURNING bytes",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await?;
    Ok((path(app, id), bytes.ok_or_else(gone)?))
}

pub async fn download(State(app): State<App>, Ip(ip): Ip, Path(id): Path<String>) -> Api<Response> {
    app.limit(format!("share-get:{ip}"), 60, MINUTE)?;
    let (path, bytes) = take(&app, &id).await?;
    let f = tokio::fs::File::open(path).await?;
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(f));
    let head = [
        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        (header::CONTENT_LENGTH, bytes.to_string()),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"share.pacshare\"".to_string(),
        ),
    ];
    Ok((head, body).into_response())
}

pub async fn revoke(State(app): State<App>, who: Who, Path(id): Path<String>) -> Api<Json<Value>> {
    who.scope("pacshare:write")?;
    let done = sqlx::query("DELETE FROM shares WHERE id = $1 AND account_id = $2")
        .bind(&id)
        .bind(&who.id)
        .execute(&app.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(gone());
    }
    delete_file(&app, &id).await;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- email

#[derive(Deserialize)]
pub struct Recipients {
    pub to: Vec<String>,
}

fn block_hash(app: &App, addr: &str) -> Vec<u8> {
    app.mac("email-block", addr.to_lowercase().as_bytes())
}

/// Emails the link. The passwords and the release code are not in it (the server never has
/// them for official apps), because then this one email would open the share.
pub async fn email(
    State(app): State<App>,
    who: Who,
    Path(id): Path<String>,
    Json(b): Json<Recipients>,
) -> Api<Json<Value>> {
    who.scope("pacshare:write")?;
    let s = app.set();
    if !s.share_email || !mail::ready(&s.smtp) {
        return Err(ApiError::unavailable(
            "This server doesn't send share links by email.",
        ));
    }
    if b.to.is_empty() || b.to.len() > 10 {
        return Err(ApiError::invalid("Add 1 to 10 email addresses."));
    }
    let mut to =
        b.to.iter()
            .map(|a| Ok(mail::address(a)?.email.to_string()))
            .collect::<Api<Vec<_>>>()?;
    to.sort();
    to.dedup();
    let expires: DateTime<Utc> = sqlx::query_scalar(
        "SELECT expires_at FROM shares WHERE id = $1 AND account_id = $2 AND expires_at > now()",
    )
    .bind(&id)
    .bind(&who.id)
    .fetch_optional(&app.db)
    .await?
    .ok_or_else(gone)?;
    let n = to.len() as i32;
    let ok: Option<i32> = sqlx::query_scalar(
        "INSERT INTO email_sends (account_id, day, n) SELECT $1, current_date, $2 WHERE $2 <= $3
         ON CONFLICT (account_id, day) DO UPDATE SET n = email_sends.n + $2 WHERE email_sends.n + $2 <= $3 RETURNING n",
    )
    .bind(&who.id)
    .bind(n)
    .bind(s.share_emails_per_day as i32)
    .fetch_optional(&app.db)
    .await?;
    if ok.is_none() {
        return Err(ApiError::new(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("You can email {} people a day here.", s.share_emails_per_day),
        ));
    }
    let (mut sent, mut failed) = (0, Vec::new());
    for a in &to {
        let block = block_hash(&app, a);
        let blocked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM email_blocked WHERE hash = $1)")
            .bind(&block)
            .fetch_one(&app.db)
            .await?;
        let text = format!(
            "@{} shared something private with you through PacCrypt.\n\n\
             Open it here:\n{}\n\n\
             It is available until {}.\n\n\
             How to open it:\n\
             1. Open the link. You don't need an account.\n\
             2. Enter the pickup password and the encryption password. @{} gives you those another way,\n\
             \u{20}  such as by phone or text message. They are never sent by email.\n\
             3. If it asks for a release code, ask @{} for it.\n\n\
             If you don't know @{}, ignore this email.\n\
             Don't want emails like this? {}/#noemail.{}\n",
            who.username,
            url(&app, &id),
            expires.format("%-d %B %Y, %H:%M UTC"),
            who.username,
            who.username,
            who.username,
            app.cfg.origin,
            b64url(&block),
        );
        let subject = format!("@{} shared something private with you", who.username);
        if !blocked && mail::send(&app, a, &subject, &text).await.is_ok() {
            sent += 1;
        } else {
            failed.push(a.clone());
        }
    }
    Ok(Json(json!({ "sent": sent, "failed": failed })))
}

#[derive(Deserialize)]
pub struct Block {
    token: String,
}

pub async fn block_email(State(app): State<App>, Ip(ip): Ip, Json(b): Json<Block>) -> Api<Json<Value>> {
    app.limit(format!("block:{ip}"), 10, HOUR)?;
    let h = unb64url(&b.token).ok().filter(|h| h.len() == 32);
    let h = h.ok_or_else(|| ApiError::invalid("That link is damaged."))?;
    sqlx::query("INSERT INTO email_blocked (hash) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(h)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- cleanup

/// Deletes ended shares and their files, unfinished uploads, and old sessions and codes.
pub async fn sweep(app: &App) -> Api<()> {
    let ended: Vec<String> = sqlx::query_scalar("DELETE FROM shares WHERE expires_at < now() RETURNING id")
        .fetch_all(&app.db)
        .await?;
    for id in ended {
        delete_file(app, &id).await;
    }
    for q in [
        "DELETE FROM sessions WHERE expires_at < now()",
        "DELETE FROM oauth_codes WHERE expires_at < now()",
        "DELETE FROM email_codes WHERE expires_at < now()",
        "DELETE FROM email_sends WHERE day < current_date - 2",
        "DELETE FROM audit WHERE at < now() - interval '1 year'",
    ] {
        sqlx::query(q).execute(&app.db).await?;
    }
    let mut dir = tokio::fs::read_dir(app.cfg.data_dir.join("tmp")).await?;
    while let Some(e) = dir.next_entry().await? {
        let old = e.metadata().await?.modified()?.elapsed().is_ok_and(|a| a > HOUR);
        if old {
            let _ = tokio::fs::remove_file(e.path()).await;
        }
    }
    Ok(())
}
