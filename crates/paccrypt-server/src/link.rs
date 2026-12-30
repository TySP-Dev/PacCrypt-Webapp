//! Linking a PacCrypt account to a Patchwork account (PatchworkDOCS/api/external.md, "Connect a
//! player"). Our server runs the connect flow itself, because a web page can't prove to us who is
//! signed in to Patchwork. The Patchwork token is used once, to read the name, and then ended.

use crate::auth::Who;
use crate::error::{Api, ApiError};
use crate::mail;
use crate::state::{App, MINUTE};
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Attempt {
    device_code: String,
    until: Instant,
    next: Instant,
}
pub type Pending = Mutex<HashMap<String, Attempt>>;

fn down(e: impl std::fmt::Display) -> ApiError {
    eprintln!("error: patchwork: {e}");
    ApiError::unavailable("Patchwork didn't answer. Try again in a moment.")
}

fn api(app: &App, path: &str) -> String {
    format!(
        "{}/api/v1/apps/{}/{path}",
        app.cfg.patchwork_url, app.cfg.patchwork_app
    )
}

pub async fn start(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.sure()?;
    app.limit(format!("link:{}", who.id), 5, 10 * MINUTE)?;
    // Patchwork allows 10 new connections a minute per address, and all of ours share one.
    app.limit("link:all", 9, MINUTE)?;
    let r = app
        .http
        .post(api(&app, "connect"))
        .json(&json!({ "platform": "native" }))
        .send()
        .await
        .map_err(down)?;
    if !r.status().is_success() {
        return Err(down(format!("connect answered {}", r.status())));
    }
    let v: Value = r.json().await.map_err(down)?;
    let (Some(device), Some(code), Some(url)) = (
        v["deviceCode"].as_str(),
        v["userCode"].as_str(),
        v["url"].as_str(),
    ) else {
        return Err(down("unexpected connect answer"));
    };
    // The page shows this as a link, so it must really be Patchwork's.
    if !url.starts_with(&format!("{}/", app.cfg.patchwork_url)) {
        return Err(down("the connect link points somewhere else"));
    }
    let secs = v["expiresIn"].as_u64().unwrap_or(600).min(900);
    let now = Instant::now();
    let mut map = app.links.lock().unwrap();
    map.retain(|_, a| a.until > now);
    map.insert(
        who.id,
        Attempt {
            device_code: device.into(),
            until: now + Duration::from_secs(secs),
            next: now,
        },
    );
    Ok(Json(json!({ "userCode": code, "url": url, "expiresIn": secs })))
}

/// The page asks every 2 seconds; we ask Patchwork no faster than that.
pub async fn status(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.user()?;
    let device = {
        let mut map = app.links.lock().unwrap();
        let now = Instant::now();
        let a = map
            .get_mut(&who.id)
            .filter(|a| a.until > now)
            .ok_or_else(|| ApiError::not_found("That code has expired. Start again."))?;
        if a.next > now {
            return Ok(Json(json!({ "pending": true })));
        }
        a.next = now + Duration::from_secs(2);
        a.device_code.clone()
    };
    let r = app
        .http
        .post(api(&app, "connect/token"))
        .json(&json!({ "deviceCode": device }))
        .send()
        .await
        .map_err(down)?;
    let drop_attempt = || app.links.lock().unwrap().remove(&who.id);
    match r.status().as_u16() {
        200 => {}
        403 => {
            drop_attempt();
            return Err(ApiError::refused("The connection was refused on Patchwork."));
        }
        404 => {
            drop_attempt();
            return Err(ApiError::not_found("That code has expired. Start again."));
        }
        s => return Err(down(format!("connect/token answered {s}"))),
    }
    let v: Value = r.json().await.map_err(down)?;
    let Some(token) = v["token"].as_str() else {
        return Ok(Json(json!({ "pending": true })));
    };
    drop_attempt();
    let player = app
        .http
        .post(api(&app, "call"))
        .bearer_auth(token)
        .json(&json!({ "op": "player.get" }))
        .send()
        .await;
    // Ended whatever happened: we never keep access to anyone's Patchwork account.
    let ended = app
        .http
        .delete(api(&app, "session"))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await;
    if let Err(e) = ended {
        eprintln!("error: patchwork session wasn't ended: {e}");
    }
    let v: Value = player.map_err(down)?.json().await.map_err(down)?;
    let p = &v["result"];
    let (Some(username), Some(since)) = (p["username"].as_str(), p["memberSince"].as_str()) else {
        return Err(down("no player in the answer"));
    };
    let done = sqlx::query(
        "INSERT INTO patchwork_links (account_id, username, member_since) VALUES ($1, $2, $3)
         ON CONFLICT (account_id) DO UPDATE SET username = $2, member_since = $3, linked_at = now()",
    )
    .bind(&who.id)
    .bind(username)
    .bind(since)
    .execute(&app.db)
    .await;
    if let Err(sqlx::Error::Database(e)) = &done {
        if e.is_unique_violation() {
            return Err(ApiError::conflict(
                "That Patchwork account is already linked to another PacCrypt account.",
            ));
        }
    }
    done?;
    app.audit(&who.id, "patchwork.linked", "").await;
    mail::notice(
        &app,
        &who.id,
        "Patchwork account linked",
        "A Patchwork account was linked to your PacCrypt account.",
    );
    Ok(Json(
        json!({ "linked": { "username": username, "memberSince": since } }),
    ))
}

pub async fn unlink(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.sure()?;
    sqlx::query("DELETE FROM patchwork_links WHERE account_id = $1")
        .bind(&who.id)
        .execute(&app.db)
        .await?;
    app.audit(&who.id, "patchwork.unlinked", "").await;
    Ok(Json(json!({ "ok": true })))
}
