//! The approval page for official integrations: authorization code + PKCE (S256). The master
//! password is only ever typed on PacCrypt's own page, and the token it gives does PacShare only.

use crate::auth::{start_session, Ip, Who};
use crate::error::{Api, ApiError};
use crate::state::{hash, token, App, MINUTE};
use axum::extract::{Query, State};
use axum::Json;
use paccrypt_core::util::{b64url, ct_eq};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ask {
    client_id: String,
    redirect_uri: String,
}

async fn integration(app: &App, client: &str, uri: &str) -> Api<String> {
    sqlx::query_scalar(
        "SELECT name FROM official_apps WHERE client_id = $1 AND kind = 'integration' AND $2 = ANY (redirect_uris)",
    )
    .bind(client)
    .bind(uri)
    .fetch_optional(&app.db)
    .await?
    .ok_or_else(|| ApiError::refused("This app isn't an official PacCrypt integration."))
}

pub async fn describe(State(app): State<App>, Ip(ip): Ip, Query(q): Query<Ask>) -> Api<Json<Value>> {
    app.limit(format!("oauth:{ip}"), 30, MINUTE)?;
    let name = integration(&app, &q.client_id, &q.redirect_uri).await?;
    Ok(Json(json!({ "name": name })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Approve {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    #[serde(default)]
    state: String,
}

pub async fn approve(State(app): State<App>, who: Who, Json(b): Json<Approve>) -> Api<Json<Value>> {
    who.user()?;
    integration(&app, &b.client_id, &b.redirect_uri).await?;
    if b.code_challenge.len() != 43 || b.state.len() > 512 {
        return Err(ApiError::invalid(
            "The app sent a bad request (PKCE S256 is needed).",
        ));
    }
    let code = token();
    sqlx::query(
        "INSERT INTO oauth_codes (hash, account_id, client_id, redirect_uri, challenge, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '2 minutes')",
    )
    .bind(hash(&code))
    .bind(&who.id)
    .bind(&b.client_id)
    .bind(&b.redirect_uri)
    .bind(&b.code_challenge)
    .execute(&app.db)
    .await?;
    let mut to = url::Url::parse(&b.redirect_uri).map_err(|_| ApiError::invalid("Bad redirect address."))?;
    to.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &b.state);
    app.audit(&who.id, "integration.approved", &b.client_id).await;
    Ok(Json(json!({ "redirect": to.as_str() })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exchange {
    code: String,
    client_id: String,
    redirect_uri: String,
    code_verifier: String,
}

pub async fn exchange(State(app): State<App>, Ip(ip): Ip, Json(b): Json<Exchange>) -> Api<Json<Value>> {
    app.limit(format!("oauth:{ip}"), 30, MINUTE)?;
    // Taken out first, so a code works once even if the rest fails.
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "DELETE FROM oauth_codes c USING official_apps o
         WHERE c.hash = $1 AND c.expires_at > now() AND o.client_id = c.client_id
         RETURNING c.account_id, c.client_id, c.redirect_uri, c.challenge",
    )
    .bind(hash(&b.code))
    .fetch_optional(&app.db)
    .await?;
    let bad = || ApiError::invalid("That code doesn't work. Start again.");
    let (account, client, uri, challenge) = row.ok_or_else(bad)?;
    let proof = b64url(&hash(&b.code_verifier));
    if client != b.client_id || uri != b.redirect_uri || !ct_eq(proof.as_bytes(), challenge.as_bytes()) {
        return Err(bad());
    }
    let (_, tokens) = start_session(&app.db, &account, "integration", Some(&client), "Integration").await?;
    Ok(Json(tokens))
}
