//! Who is calling: a web session cookie, an app token, an integration token or an API key.

use crate::error::{Api, ApiError};
use crate::state::{hash, new_id, token, App, MINUTE};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq)]
pub enum Via {
    Web,
    App,
    /// An official integration: PacShare only.
    Integration,
    Key {
        id: String,
        scopes: Vec<String>,
    },
}

#[derive(Clone, Debug)]
pub struct Who {
    pub id: String,
    pub username: String,
    pub admin: bool,
    pub two_factor: bool,
    pub via: Via,
    pub session: String,
    pub confirmed: bool,
}

impl Who {
    /// The user in an official PacCrypt app, signed in with the master password.
    pub fn user(&self) -> Api<()> {
        match self.via {
            Via::Web | Via::App => Ok(()),
            _ => Err(ApiError::refused("This needs a signed-in PacCrypt app.")),
        }
    }

    /// An official app, or an API key with this scope.
    pub fn scope(&self, want: &str) -> Api<()> {
        match &self.via {
            Via::Web | Via::App => Ok(()),
            Via::Integration if want.starts_with("pacshare:") => Ok(()),
            Via::Key { scopes, .. } if scopes.iter().any(|s| s == want) => Ok(()),
            _ => Err(ApiError::refused(format!(
                "This key or app doesn't have the {want} permission."
            ))),
        }
    }

    /// Server-side encryption is for other services. Official apps do it on the device, and this
    /// refusal keeps a bug in one from ever sending plaintext that gets used.
    pub fn key_only(&self, want: &str) -> Api<()> {
        match self.via {
            Via::Key { .. } => self.scope(want),
            _ => Err(ApiError::refused(
                "This needs an API key. PacCrypt apps encrypt on the device.",
            )),
        }
    }

    /// The master password was proved again in the last few minutes.
    pub fn sure(&self) -> Api<()> {
        self.user()?;
        if self.confirmed {
            return Ok(());
        }
        Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "confirm",
            "Enter your master password to confirm.",
        ))
    }

    pub fn is_admin(&self) -> Api<()> {
        if !self.admin || self.via != Via::Web {
            return Err(ApiError::refused("Admins only."));
        }
        if !self.two_factor {
            return Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "needs_2fa",
                "Turn on two-factor sign-in for your account to use the admin page.",
            ));
        }
        Ok(())
    }
}

/// The caller's address, for rate limits only. Never stored.
pub struct Ip(pub String);

impl FromRequestParts<App> for Ip {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &App) -> Api<Self> {
        if app.cfg.trust_proxy {
            // The last entry is the one our own proxy added; earlier ones can be made up.
            let xff = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
            if let Some(ip) = xff.and_then(|v| v.rsplit(',').next()) {
                return Ok(Ip(ip.trim().to_string()));
            }
        }
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>();
        Ok(Ip(peer.map_or("?".into(), |c| c.0.ip().to_string())))
    }
}

pub fn cookie_name(app: &App) -> &'static str {
    if app.cfg.https() {
        "__Host-paccrypt"
    } else {
        "paccrypt"
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

pub fn set_cookie(app: &App, value: &str, seconds: i64) -> HeaderValue {
    let secure = if app.cfg.https() { "; Secure" } else { "" };
    let c = format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}{secure}",
        cookie_name(app)
    );
    HeaderValue::from_str(&c).expect("tokens are plain ASCII")
}

/// A cookie is sent by the browser on its own, so a changing request must also show it came from
/// our page: a header other sites can't add, and our own Origin.
fn same_site(parts: &Parts, app: &App) -> Api<()> {
    if matches!(parts.method, Method::GET | Method::HEAD) {
        return Ok(());
    }
    let ours = parts
        .headers
        .get(header::ORIGIN)
        .is_none_or(|o| o.as_bytes() == app.cfg.origin.as_bytes());
    if ours && parts.headers.contains_key("x-paccrypt") {
        return Ok(());
    }
    Err(ApiError::refused("This request didn't come from PacCrypt."))
}

type SessionRow = (
    String,
    String,
    String,
    String,
    bool,
    bool,
    Option<DateTime<Utc>>,
    DateTime<Utc>,
);

async fn by_session(app: &App, tok: &str, want_web: bool) -> Api<Who> {
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT s.id, s.kind, a.id, a.username, a.role = 'admin', a.totp_secret IS NOT NULL, s.confirmed_at, s.last_used
         FROM sessions s JOIN accounts a ON a.id = s.account_id
         WHERE s.token_hash = $1 AND s.token_expires > now() AND s.expires_at > now() AND NOT a.suspended",
    )
    .bind(hash(tok))
    .fetch_optional(&app.db)
    .await?;
    let (session, kind, id, username, admin, two_factor, confirmed_at, last) =
        row.ok_or_else(ApiError::signed_out)?;
    if (kind == "web") != want_web {
        return Err(ApiError::signed_out());
    }
    let now = Utc::now();
    if now - last > Duration::minutes(5) {
        sqlx::query("UPDATE sessions SET last_used = now() WHERE id = $1")
            .bind(&session)
            .execute(&app.db)
            .await?;
        sqlx::query("UPDATE accounts SET last_seen = now() WHERE id = $1")
            .bind(&id)
            .execute(&app.db)
            .await?;
    }
    Ok(Who {
        id,
        username,
        admin,
        two_factor,
        via: match kind.as_str() {
            "web" => Via::Web,
            "app" => Via::App,
            _ => Via::Integration,
        },
        session,
        confirmed: confirmed_at.is_some_and(|t| now - t < Duration::minutes(5)),
    })
}

async fn by_key(app: &App, key: &str) -> Api<Who> {
    let id = key
        .strip_prefix("pck_")
        .and_then(|r| r.split_once('.'))
        .map(|(id, _)| id.to_string())
        .ok_or_else(ApiError::signed_out)?;
    let row: Option<(Vec<String>, String, String, bool)> = sqlx::query_as(
        "SELECT k.scopes, a.id, a.username, a.totp_secret IS NOT NULL
         FROM api_keys k JOIN accounts a ON a.id = k.account_id
         WHERE k.id = $1 AND k.hash = $2 AND k.status = 'active' AND k.expires_at > now() AND NOT a.suspended",
    )
    .bind(&id)
    .bind(hash(key))
    .fetch_optional(&app.db)
    .await?;
    let (scopes, account, username, two_factor) = row.ok_or_else(ApiError::signed_out)?;
    app.limit(format!("key:{id}"), app.set().api_per_minute, MINUTE)?;
    sqlx::query("UPDATE api_keys SET uses = uses + 1, last_used = now() WHERE id = $1")
        .bind(&id)
        .execute(&app.db)
        .await?;
    Ok(Who {
        id: account,
        username,
        admin: false,
        two_factor,
        via: Via::Key { id, scopes },
        session: String::new(),
        confirmed: false,
    })
}

impl FromRequestParts<App> for Who {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, app: &App) -> Api<Self> {
        if let Some(h) = parts.headers.get(header::AUTHORIZATION).cloned() {
            let Ip(ip) = Ip::from_request_parts(parts, app).await?;
            let tok = h
                .to_str()
                .ok()
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or_else(ApiError::signed_out)?;
            let r = if tok.starts_with("pck_") {
                by_key(app, tok).await
            } else {
                by_session(app, tok, false).await
            };
            if r.as_ref().is_err_and(|e| e.code == "not_signed_in") {
                app.limit(format!("badtoken:{ip}"), 60, MINUTE)?;
            }
            return r;
        }
        let tok = cookie(&parts.headers, cookie_name(app)).ok_or_else(ApiError::signed_out)?;
        same_site(parts, app)?;
        by_session(app, &tok, true).await
    }
}

pub const WEB_DAYS: i64 = 30;
const APP_DAYS: i64 = 90;
const ACCESS_MINUTES: i64 = 15;

/// Starts a session. Web gets one cookie token; apps get a short access token and a refresh token.
pub async fn start_session(
    db: impl sqlx::PgExecutor<'_>,
    account: &str,
    kind: &str,
    client_id: Option<&str>,
    name: &str,
) -> Api<(String, Value)> {
    let access = token();
    let refresh = (kind != "web").then(token);
    let now = Utc::now();
    let ends = now + Duration::days(if kind == "web" { WEB_DAYS } else { APP_DAYS });
    let access_ends = if kind == "web" {
        ends
    } else {
        now + Duration::minutes(ACCESS_MINUTES)
    };
    sqlx::query(
        "INSERT INTO sessions (id, account_id, kind, client_id, name, token_hash, token_expires, refresh_hash, expires_at, confirmed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $3 = 'integration' THEN NULL ELSE now() END)",
    )
    .bind(new_id())
    .bind(account)
    .bind(kind)
    .bind(client_id)
    .bind(name.chars().take(60).collect::<String>())
    .bind(hash(&access))
    .bind(access_ends)
    .bind(refresh.as_deref().map(hash))
    .bind(ends)
    .execute(db)
    .await?;
    let tokens = json!({ "accessToken": access, "refreshToken": refresh, "expiresIn": ACCESS_MINUTES * 60 });
    Ok((access, tokens))
}

/// Swaps a refresh token for new tokens. A token used twice was copied, so the session ends.
pub async fn refresh(app: &App, old: &str) -> Api<Value> {
    let h = hash(old);
    let (access, next) = (token(), token());
    let done = sqlx::query(
        "UPDATE sessions s SET token_hash = $2, token_expires = $3, refresh_prev = refresh_hash, refresh_hash = $4, last_used = now()
         FROM accounts a WHERE a.id = s.account_id AND NOT a.suspended AND s.refresh_hash = $1 AND s.expires_at > now()",
    )
    .bind(&h)
    .bind(hash(&access))
    .bind(Utc::now() + Duration::minutes(ACCESS_MINUTES))
    .bind(hash(&next))
    .execute(&app.db)
    .await?;
    if done.rows_affected() == 1 {
        return Ok(json!({ "accessToken": access, "refreshToken": next, "expiresIn": ACCESS_MINUTES * 60 }));
    }
    sqlx::query("DELETE FROM sessions WHERE refresh_prev = $1")
        .bind(&h)
        .execute(&app.db)
        .await?;
    Err(ApiError::signed_out())
}
