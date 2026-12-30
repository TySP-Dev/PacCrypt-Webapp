//! PacCrypt accounts. The master password and the recovery code never arrive here: the device
//! sends keys derived from them (`paccrypt_core::account::keys`), and only their hashes are kept.

use crate::auth::{self, set_cookie, start_session, Ip, Who, WEB_DAYS};
use crate::error::{Api, ApiError};
use crate::mail;
use crate::state::{App, HOUR, MINUTE};
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use paccrypt_core::account::keyring::Keyring;
use paccrypt_core::crockford;
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::totp;
use paccrypt_core::util::{b64url, ct_eq, random_bytes, unb64url};
use serde::Deserialize;
use serde_json::{json, Value};

const RESERVED: [&str; 12] = [
    "admin",
    "administrator",
    "root",
    "system",
    "support",
    "security",
    "help",
    "paccrypt",
    "patchwork",
    "guest",
    "me",
    "official",
];

pub fn check_username(u: &str) -> Api<()> {
    let ok = (3..=24).contains(&u.len())
        && u.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !RESERVED.contains(&u);
    if ok {
        return Ok(());
    }
    Err(ApiError::invalid(
        "A username has 3 to 24 lower-case letters, digits or underscores, and some names are reserved.",
    ))
}

fn key32(s: &str) -> Api<Vec<u8>> {
    match unb64url(s) {
        Ok(v) if v.len() == 32 => Ok(v),
        _ => Err(ApiError::invalid("That isn't a PacCrypt sign-in key.")),
    }
}

/// Checks a new keyring's shape and that its key settings are strong enough.
fn check_keyring(s: &str) -> Api<Keyring> {
    if s.len() > 64 * 1024 {
        return Err(ApiError::too_large("The keyring is too large."));
    }
    let k = Keyring::parse(s)?;
    k.kdf.check_floor()?;
    k.ak()?;
    Ok(k)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Name {
    username: Option<String>,
    /// Finds the PacCrypt account linked to this Patchwork player. Only a name, not a proof:
    /// the master password is still needed.
    patchwork_username: Option<String>,
}

impl Name {
    fn key(&self) -> Api<(bool, String)> {
        match (&self.username, &self.patchwork_username) {
            (Some(u), None) if u.len() <= 64 => Ok((false, u.trim().to_lowercase())),
            (None, Some(p)) if p.len() <= 64 => Ok((true, p.trim().to_lowercase())),
            _ => Err(ApiError::invalid("Enter a username.")),
        }
    }
}

/// The salt for a name. A name without an account gets a stable made-up salt, so this doesn't
/// tell anyone which names exist.
pub async fn prelogin(State(app): State<App>, Ip(ip): Ip, Json(n): Json<Name>) -> Api<Json<Value>> {
    app.limit(format!("prelogin:{ip}"), 30, MINUTE)?;
    let (linked, name) = n.key()?;
    let kdf: Option<Value> = sqlx::query_scalar(
        "SELECT kdf FROM accounts a LEFT JOIN patchwork_links l ON l.account_id = a.id
         WHERE CASE WHEN $1 THEN lower(l.username) = $2 ELSE a.username = $2 END",
    )
    .bind(linked)
    .bind(&name)
    .fetch_optional(&app.db)
    .await?;
    let kdf = kdf.unwrap_or_else(|| {
        let p = Argon2Params::PROFILE;
        let fake = app.mac("fake-salt", format!("{linked}|{name}").as_bytes());
        json!({ "alg": "argon2id", "m": p.m_kib, "t": p.t, "p": p.p, "salt": b64url(&fake[..16]) })
    });
    Ok(Json(json!({ "kdf": kdf })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Client {
    /// Absent for the PacCrypt website.
    client_id: Option<String>,
    #[serde(default)]
    device: String,
}

/// Creates the session and answers with a cookie (website) or tokens (extension, app).
async fn signed_in(
    app: &App,
    tx: &mut sqlx::PgConnection,
    account: &str,
    c: &Client,
) -> Api<(Option<String>, Value)> {
    let Some(client) = &c.client_id else {
        let (tok, _) = start_session(&mut *tx, account, "web", None, &c.device).await?;
        return Ok((Some(tok), Value::Null));
    };
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM official_apps WHERE client_id = $1 AND kind = 'client')",
    )
    .bind(client)
    .fetch_one(&app.db)
    .await?;
    if !known {
        return Err(ApiError::refused("This app isn't an official PacCrypt app."));
    }
    let (_, tokens) = start_session(&mut *tx, account, "app", Some(client), &c.device).await?;
    Ok((None, tokens))
}

fn answer(app: &App, cookie: Option<String>, body: Value) -> Response {
    let mut r = Json(body).into_response();
    if let Some(tok) = cookie {
        r.headers_mut()
            .insert(header::SET_COOKIE, set_cookie(app, &tok, WEB_DAYS * 86_400));
    }
    r
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Signup {
    /// Chosen on the device, because the keyring is bound to it before it is sent.
    id: String,
    username: String,
    created_on: String,
    keyring: String,
    auth_key: String,
    recovery_auth: String,
    #[serde(flatten)]
    client: Client,
}

pub async fn signup(State(app): State<App>, Ip(ip): Ip, Json(b): Json<Signup>) -> Api<Response> {
    if !app.set().signups {
        return Err(ApiError::refused("New accounts are closed at the moment."));
    }
    app.limit(format!("signup:{ip}"), 10, HOUR)?;
    check_username(&b.username)?;
    if b.id.len() != 32 || !b.id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ApiError::invalid("Bad account id."));
    }
    let day =
        NaiveDate::parse_from_str(&b.created_on, "%Y-%m-%d").map_err(|_| ApiError::invalid("Bad date."))?;
    if (Utc::now().date_naive() - day).num_days().abs() > 1 {
        return Err(ApiError::invalid(
            "Your device's date looks wrong. Set it and try again.",
        ));
    }
    let kr = check_keyring(&b.keyring)?;
    let (auth, rec) = (key32(&b.auth_key)?, key32(&b.recovery_auth)?);
    let salt = random_bytes::<16>();
    let auth_hash = app.hash_auth(&auth, &salt).await?;
    let mut tx = app.db.begin().await?;
    let done = sqlx::query(
        "INSERT INTO accounts (id, username, display_name, created_on, kdf, auth_salt, auth_hash, recovery_hash, last_seen)
         VALUES ($1, $2, $2, $3, $4, $5, $6, $7, now()) ON CONFLICT DO NOTHING",
    )
    .bind(&b.id)
    .bind(&b.username)
    .bind(day.to_string())
    .bind(serde_json::to_value(&kr.kdf).expect("KDF info serialises"))
    .bind(&salt[..])
    .bind(auth_hash)
    .bind(app.mac("recovery", &rec))
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::conflict("That username is taken."));
    }
    sqlx::query("INSERT INTO slots (account_id, slot, data) VALUES ($1, 'keyring', $2)")
        .bind(&b.id)
        .bind(&b.keyring)
        .execute(&mut *tx)
        .await?;
    let (cookie, tokens) = signed_in(&app, &mut tx, &b.id, &b.client).await?;
    tx.commit().await?;
    let me = profile(&app, &b.id).await?;
    Ok(answer(&app, cookie, json!({ "account": me, "tokens": tokens })))
}

type LoginRow = (String, Vec<u8>, Vec<u8>, Option<Vec<u8>>, bool);
type RecoverRow = (String, String, Vec<u8>, Option<Vec<u8>>, String);

struct Login {
    id: String,
    salt: Vec<u8>,
    hash: Vec<u8>,
    totp: Option<Vec<u8>>,
    suspended: bool,
}

async fn find(app: &App, n: &Name) -> Api<Option<Login>> {
    let (linked, name) = n.key()?;
    let row: Option<LoginRow> = sqlx::query_as(
        "SELECT a.id, a.auth_salt, a.auth_hash, a.totp_secret, a.suspended
         FROM accounts a LEFT JOIN patchwork_links l ON l.account_id = a.id
         WHERE CASE WHEN $1 THEN lower(l.username) = $2 ELSE a.username = $2 END",
    )
    .bind(linked)
    .bind(name)
    .fetch_optional(&app.db)
    .await?;
    Ok(row.map(|(id, salt, hash, totp, suspended)| Login {
        id,
        salt,
        hash,
        totp,
        suspended,
    }))
}

/// Checks a 2FA code or a backup code. Each works once.
async fn second_factor(app: &App, id: &str, sealed: &[u8], code: Option<&str>) -> Api<()> {
    let code = code.unwrap_or("").trim();
    if code.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "needs_code",
            "Enter the 6-digit code from your authenticator app.",
        ));
    }
    app.limit(format!("2fa:{id}"), 6, 5 * MINUTE)?;
    let wrong = || ApiError::new(StatusCode::UNAUTHORIZED, "bad_code", "That code didn't work.");
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 6 && code.len() <= 7 {
        let key = app.open("totp", sealed)?;
        let step = Utc::now().timestamp() as u64 / 30;
        for s in [step - 1, step, step + 1] {
            let want = totp::code_from_key(totp::HashAlg::Sha1, &key, 6, 30, s * 30);
            if ct_eq(want.as_bytes(), digits.as_bytes()) {
                let used = sqlx::query(
                    "UPDATE accounts SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2",
                )
                .bind(id)
                .bind(s as i64)
                .execute(&app.db)
                .await?;
                return if used.rows_affected() == 1 {
                    Ok(())
                } else {
                    Err(wrong())
                };
            }
        }
        return Err(wrong());
    }
    let used = sqlx::query("DELETE FROM backup_codes WHERE account_id = $1 AND hash = $2")
        .bind(id)
        .bind(backup_hash(app, id, code))
        .execute(&app.db)
        .await?;
    if used.rows_affected() == 1 {
        app.audit(id, "2fa.backup_code_used", "").await;
        Ok(())
    } else {
        Err(wrong())
    }
}

fn backup_hash(app: &App, id: &str, code: &str) -> Vec<u8> {
    let clean: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    app.mac("backup", format!("{id}|{clean}").as_bytes())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginBody {
    username: Option<String>,
    patchwork_username: Option<String>,
    auth_key: String,
    code: Option<String>,
    #[serde(flatten)]
    client: Client,
}

pub async fn login(State(app): State<App>, Ip(ip): Ip, Json(b): Json<LoginBody>) -> Api<Response> {
    app.limit(format!("login:{ip}"), 20, 5 * MINUTE)?;
    let auth = key32(&b.auth_key)?;
    let name = Name {
        username: b.username,
        patchwork_username: b.patchwork_username,
    };
    let (_, n) = name.key()?;
    app.limit(format!("login:{ip}:{n}"), 10, 10 * MINUTE)?;
    app.limit(format!("login:{n}"), 100, HOUR)?;
    let found = find(&app, &name).await?;
    // The same work for a name that doesn't exist, so the time taken says nothing.
    let salt = found.as_ref().map_or(vec![0; 16], |l| l.salt.clone());
    let got = app.hash_auth(&auth, &salt).await?;
    let l = found.filter(|l| ct_eq(&l.hash, &got)).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_password",
            "Wrong username or master password.",
        )
    })?;
    if l.suspended {
        return Err(ApiError::refused("This account is suspended."));
    }
    if let Some(t) = &l.totp {
        second_factor(&app, &l.id, t, b.code.as_deref()).await?;
    }
    let mut tx = app.db.begin().await?;
    let (cookie, tokens) = signed_in(&app, &mut tx, &l.id, &b.client).await?;
    let keyring: String =
        sqlx::query_scalar("SELECT data FROM slots WHERE account_id = $1 AND slot = 'keyring'")
            .bind(&l.id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    mail::notice(&app, &l.id, "New sign-in", "Someone signed in to your PacCrypt account with your master password. If this wasn't you, change your master password and end the session under Me.");
    let me = profile(&app, &l.id).await?;
    Ok(answer(
        &app,
        cookie,
        json!({ "account": me, "tokens": tokens, "keyring": keyring }),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshBody {
    refresh_token: String,
}

pub async fn refresh(State(app): State<App>, Ip(ip): Ip, Json(b): Json<RefreshBody>) -> Api<Json<Value>> {
    app.limit(format!("refresh:{ip}"), 60, MINUTE)?;
    Ok(Json(auth::refresh(&app, &b.refresh_token).await?))
}

pub async fn logout(State(app): State<App>, who: Who) -> Api<Response> {
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(&who.session)
        .execute(&app.db)
        .await?;
    app.hub.drop_account(&who.id);
    let mut r = Json(json!({ "ok": true })).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, set_cookie(&app, "", 0));
    Ok(r)
}

pub async fn profile(app: &App, id: &str) -> Api<Value> {
    type Row = (
        String,
        String,
        String,
        Option<String>,
        bool,
        bool,
        Option<String>,
        Option<String>,
        i64,
    );
    let (username, display, created_on, email, two_factor, admin, pw, since, codes): Row = sqlx::query_as(
        "SELECT a.username, a.display_name, a.created_on, a.email, a.totp_secret IS NOT NULL, a.role = 'admin',
                l.username, l.member_since, (SELECT count(*) FROM backup_codes c WHERE c.account_id = a.id)
         FROM accounts a LEFT JOIN patchwork_links l ON l.account_id = a.id WHERE a.id = $1",
    )
    .bind(id)
    .fetch_one(&app.db)
    .await?;
    Ok(json!({
        "id": id, "username": username, "displayName": display, "createdOn": created_on,
        "email": email, "twoFactor": two_factor, "backupCodesLeft": codes, "admin": admin,
        "patchwork": pw.map(|u| json!({ "username": u, "memberSince": since })),
    }))
}

pub async fn me(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.user()?;
    Ok(Json(json!({ "account": profile(&app, &who.id).await? })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    auth_key: String,
    code: Option<String>,
}

async fn check_proof(app: &App, id: &str, auth_key: &str) -> Api<Option<Vec<u8>>> {
    app.limit(format!("proof:{id}"), 10, 10 * MINUTE)?;
    let auth = key32(auth_key)?;
    let (salt, want, totp): (Vec<u8>, Vec<u8>, Option<Vec<u8>>) =
        sqlx::query_as("SELECT auth_salt, auth_hash, totp_secret FROM accounts WHERE id = $1")
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    if !ct_eq(&want, &app.hash_auth(&auth, &salt).await?) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "bad_password",
            "Wrong master password.",
        ));
    }
    Ok(totp)
}

/// Proves the master password again before something risky.
pub async fn confirm(State(app): State<App>, who: Who, Json(b): Json<Proof>) -> Api<Json<Value>> {
    who.user()?;
    if let Some(t) = check_proof(&app, &who.id, &b.auth_key).await? {
        second_factor(&app, &who.id, &t, b.code.as_deref()).await?;
    }
    sqlx::query("UPDATE sessions SET confirmed_at = now() WHERE id = $1")
        .bind(&who.session)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- new keys

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewKeys {
    keyring: String,
    auth_key: String,
    recovery_auth: String,
}

/// New keyring, new sign-in key, new recovery proof and no other sessions: all of it, or nothing.
/// After committing, the caller also ends the live connections, which outlast their session.
async fn replace_keys(
    app: &App,
    tx: &mut sqlx::PgConnection,
    id: &str,
    keep: Option<&str>,
    k: &NewKeys,
) -> Api<i64> {
    let kr = check_keyring(&k.keyring)?;
    let (auth, rec) = (key32(&k.auth_key)?, key32(&k.recovery_auth)?);
    let old: String =
        sqlx::query_scalar("SELECT data FROM slots WHERE account_id = $1 AND slot = 'keyring' FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let old = Keyring::parse(&old)?;
    // The new keyring must continue the stored one. Otherwise another device renewed the keys
    // first, and accepting this would strand what it has saved since.
    if kr.ak != old.ak || kr.rev <= old.rev || !kr.prev_dk.iter().any(|p| p.id == old.dk_id) {
        return Err(ApiError::conflict(
            "Your keys were changed on another device. Unlock again first.",
        ));
    }
    let salt = random_bytes::<16>();
    let auth_hash = app.hash_auth(&auth, &salt).await?;
    sqlx::query(
        "UPDATE accounts SET kdf = $2, auth_salt = $3, auth_hash = $4, recovery_hash = $5 WHERE id = $1",
    )
    .bind(id)
    .bind(serde_json::to_value(&kr.kdf).expect("KDF info serialises"))
    .bind(&salt[..])
    .bind(auth_hash)
    .bind(app.mac("recovery", &rec))
    .execute(&mut *tx)
    .await?;
    let rev: i64 = sqlx::query_scalar(
        "UPDATE slots SET data = $2, rev = rev + 1, updated_at = now() WHERE account_id = $1 AND slot = 'keyring' RETURNING rev",
    )
    .bind(id)
    .bind(&k.keyring)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id IS DISTINCT FROM $2")
        .bind(id)
        .bind(keep)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM oauth_codes WHERE account_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    Ok(rev)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rekey {
    /// The current sign-in key
    proof: String,
    #[serde(flatten)]
    keys: NewKeys,
}

pub async fn rekey(State(app): State<App>, who: Who, Json(b): Json<Rekey>) -> Api<Json<Value>> {
    who.user()?;
    check_proof(&app, &who.id, &b.proof).await?;
    let mut tx = app.db.begin().await?;
    let rev = replace_keys(&app, &mut tx, &who.id, Some(&who.session), &b.keys).await?;
    tx.commit().await?;
    app.hub.drop_account(&who.id);
    app.audit(&who.id, "account.rekey", "").await;
    mail::notice(&app, &who.id, "Your keys were renewed", "The master password, recovery code or trusted devices of your PacCrypt account were changed, and every other session was signed out. If this wasn't you, use your recovery code now.");
    Ok(Json(json!({ "rev": rev })))
}

// ---------------------------------------------------------------- recovery

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverStart {
    username: String,
    recovery_auth: String,
    code: Option<String>,
}

const TICKET_MINUTES: i64 = 15;

/// Binds the ticket to the current recovery proof, which finishing replaces, so it works once.
fn ticket(app: &App, id: &str, until: i64, recovery_hash: &[u8]) -> String {
    let m = app.mac(
        "recover",
        format!("{id}|{until}|{}", b64url(recovery_hash)).as_bytes(),
    );
    format!("{id}.{until}.{}", b64url(&m))
}

/// Step 1: the recovery code's proof releases the keyring.
pub async fn recover_start(
    State(app): State<App>,
    Ip(ip): Ip,
    Json(b): Json<RecoverStart>,
) -> Api<Json<Value>> {
    let name = b.username.trim().to_lowercase();
    app.limit(format!("recover:{ip}"), 10, 10 * MINUTE)?;
    app.limit(format!("recover:{name}"), 30, HOUR)?;
    let got = app.mac("recovery", &key32(&b.recovery_auth)?);
    let row: Option<RecoverRow> = sqlx::query_as(
        "SELECT a.id, a.created_on, a.recovery_hash, a.totp_secret, s.data
         FROM accounts a JOIN slots s ON s.account_id = a.id AND s.slot = 'keyring'
         WHERE a.username = $1 AND NOT a.suspended",
    )
    .bind(&name)
    .fetch_optional(&app.db)
    .await?;
    let (id, created_on, rec, totp, keyring) = row.filter(|r| ct_eq(&r.2, &got)).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_password",
            "Wrong username or recovery code.",
        )
    })?;
    if let Some(t) = totp {
        second_factor(&app, &id, &t, b.code.as_deref()).await?;
    }
    let until = (Utc::now() + Duration::minutes(TICKET_MINUTES)).timestamp();
    Ok(Json(json!({
        "id": id, "createdOn": created_on, "keyring": keyring, "ticket": ticket(&app, &id, until, &rec),
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverFinish {
    ticket: String,
    #[serde(flatten)]
    keys: NewKeys,
    #[serde(flatten)]
    client: Client,
}

/// Step 2: new keys, made on the device with the opened keyring.
pub async fn recover_finish(
    State(app): State<App>,
    Ip(ip): Ip,
    Json(b): Json<RecoverFinish>,
) -> Api<Response> {
    app.limit(format!("recover2:{ip}"), 10, 10 * MINUTE)?;
    let ended = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "expired",
            "That took too long. Start again.",
        )
    };
    let mut parts = b.ticket.split('.');
    let id = parts.next().unwrap_or("").to_string();
    let until: i64 = parts.next().and_then(|v| v.parse().ok()).ok_or_else(ended)?;
    let mut tx = app.db.begin().await?;
    let rec: Vec<u8> =
        sqlx::query_scalar("SELECT recovery_hash FROM accounts WHERE id = $1 AND NOT suspended FOR UPDATE")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(ended)?;
    let good = ct_eq(ticket(&app, &id, until, &rec).as_bytes(), b.ticket.as_bytes());
    if !good || until < Utc::now().timestamp() {
        return Err(ended());
    }
    replace_keys(&app, &mut tx, &id, None, &b.keys).await?;
    let (cookie, tokens) = signed_in(&app, &mut tx, &id, &b.client).await?;
    tx.commit().await?;
    app.hub.drop_account(&id);
    app.audit(&id, "account.recovered", "").await;
    mail::notice(&app, &id, "Your master password was reset", "The recovery code of your PacCrypt account was used to set a new master password, and every session was signed out.");
    let me = profile(&app, &id).await?;
    Ok(answer(&app, cookie, json!({ "account": me, "tokens": tokens })))
}

// ---------------------------------------------------------------- sessions

pub async fn sessions(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.user()?;
    type Row = (
        String,
        String,
        String,
        Option<String>,
        DateTime<Utc>,
        DateTime<Utc>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.kind, s.name, o.name, s.created_at, s.last_used
         FROM sessions s LEFT JOIN official_apps o USING (client_id)
         WHERE s.account_id = $1 AND s.expires_at > now() ORDER BY s.last_used DESC",
    )
    .bind(&who.id)
    .fetch_all(&app.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, name, client, created, used)| {
            json!({ "id": id, "kind": kind, "name": name, "app": client, "created": created,
                    "lastUsed": used, "current": id == who.session })
        })
        .collect();
    Ok(Json(json!({ "sessions": list })))
}

pub async fn end_session(State(app): State<App>, who: Who, Path(id): Path<String>) -> Api<Json<Value>> {
    who.user()?;
    let done = sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id = $2")
        .bind(&who.id)
        .bind(&id)
        .execute(&app.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found("That session has already ended."));
    }
    app.hub.drop_account(&who.id);
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- two-factor

pub async fn totp_start(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.sure()?;
    let acc = totp::Account::generate(&who.username, "PacCrypt account");
    let key = totp::decode_secret(&acc.secret)?;
    let done = sqlx::query("UPDATE accounts SET totp_pending = $2 WHERE id = $1 AND totp_secret IS NULL")
        .bind(&who.id)
        .bind(app.seal("totp", &key))
        .execute(&app.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::conflict("Two-factor sign-in is already on."));
    }
    Ok(Json(
        json!({ "secret": acc.secret.as_str(), "uri": acc.to_uri().as_str() }),
    ))
}

#[derive(Deserialize)]
pub struct Code {
    code: String,
}

pub async fn totp_confirm(State(app): State<App>, who: Who, Json(b): Json<Code>) -> Api<Json<Value>> {
    who.sure()?;
    let pending: Option<Vec<u8>> = sqlx::query_scalar("SELECT totp_pending FROM accounts WHERE id = $1")
        .bind(&who.id)
        .fetch_one(&app.db)
        .await?;
    let pending = pending.ok_or_else(|| ApiError::invalid("Start again."))?;
    if !b.code.trim().bytes().all(|c| c.is_ascii_digit() || c == b' ') {
        return Err(ApiError::invalid("Enter the 6-digit code."));
    }
    second_factor(&app, &who.id, &pending, Some(&b.code)).await?;
    let codes: Vec<String> = (0..10)
        .map(|_| {
            let s = crockford::encode_bits(&random_bytes::<7>(), 50);
            format!("{}-{}", &s[..5], &s[5..])
        })
        .collect();
    let mut tx = app.db.begin().await?;
    sqlx::query("UPDATE accounts SET totp_secret = totp_pending, totp_pending = NULL WHERE id = $1")
        .bind(&who.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM backup_codes WHERE account_id = $1")
        .bind(&who.id)
        .execute(&mut *tx)
        .await?;
    for c in &codes {
        sqlx::query("INSERT INTO backup_codes (account_id, hash) VALUES ($1, $2)")
            .bind(&who.id)
            .bind(backup_hash(&app, &who.id, c))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    app.audit(&who.id, "2fa.on", "").await;
    mail::notice(
        &app,
        &who.id,
        "Two-factor sign-in is on",
        "Your PacCrypt account now asks for a code when you sign in.",
    );
    Ok(Json(json!({ "backupCodes": codes })))
}

pub async fn totp_off(State(app): State<App>, who: Who) -> Api<Json<Value>> {
    who.sure()?;
    sqlx::query("UPDATE accounts SET totp_secret = NULL, totp_pending = NULL WHERE id = $1")
        .bind(&who.id)
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM backup_codes WHERE account_id = $1")
        .bind(&who.id)
        .execute(&app.db)
        .await?;
    app.audit(&who.id, "2fa.off", "").await;
    mail::notice(&app, &who.id, "Two-factor sign-in is off", "Your PacCrypt account no longer asks for a code when you sign in. If this wasn't you, change your master password.");
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- email (optional)

#[derive(Deserialize)]
pub struct Email {
    email: String,
}

/// Sends a code to a new address, or removes the address when it is empty.
pub async fn set_email(State(app): State<App>, who: Who, Json(b): Json<Email>) -> Api<Json<Value>> {
    who.sure()?;
    if b.email.trim().is_empty() {
        sqlx::query("UPDATE accounts SET email = NULL WHERE id = $1")
            .bind(&who.id)
            .execute(&app.db)
            .await?;
        return Ok(Json(json!({ "ok": true })));
    }
    let to = mail::address(&b.email)?.email.to_string();
    app.limit(format!("email:{}", who.id), 5, HOUR)?;
    let code = format!("{:06}", u32::from_be_bytes(random_bytes::<4>()) % 1_000_000);
    sqlx::query(
        "INSERT INTO email_codes (account_id, email, hash, expires_at) VALUES ($1, $2, $3, now() + interval '30 minutes')
         ON CONFLICT (account_id) DO UPDATE SET email = $2, hash = $3, tries = 0, expires_at = excluded.expires_at",
    )
    .bind(&who.id)
    .bind(&to)
    .bind(app.mac("email-code", format!("{}|{to}|{code}", who.id).as_bytes()))
    .execute(&app.db)
    .await?;
    let text = format!("Your PacCrypt code is {code}. It works for 30 minutes.\n\nIf you didn't ask for it, ignore this email.");
    mail::send(&app, &to, "Confirm your email for PacCrypt", &text).await?;
    Ok(Json(json!({ "sent": true })))
}

pub async fn confirm_email(State(app): State<App>, who: Who, Json(b): Json<Code>) -> Api<Json<Value>> {
    who.user()?;
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(
        "UPDATE email_codes SET tries = tries + 1 WHERE account_id = $1 AND tries < 6 AND expires_at > now() RETURNING email, hash",
    )
    .bind(&who.id)
    .fetch_optional(&app.db)
    .await?;
    let (email, want) = row.ok_or_else(|| ApiError::invalid("Ask for a new code."))?;
    let got = app.mac(
        "email-code",
        format!("{}|{email}|{}", who.id, b.code.trim()).as_bytes(),
    );
    if !ct_eq(&want, &got) {
        return Err(ApiError::invalid("That code didn't work."));
    }
    sqlx::query("UPDATE accounts SET email = $2 WHERE id = $1")
        .bind(&who.id)
        .bind(&email)
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM email_codes WHERE account_id = $1")
        .bind(&who.id)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({ "email": email })))
}

// ---------------------------------------------------------------- delete

/// Removes an account and everything it stored, share files included.
pub async fn remove(app: &App, id: &str) -> Api<()> {
    let files: Vec<String> = sqlx::query_scalar("SELECT id FROM shares WHERE account_id = $1")
        .bind(id)
        .fetch_all(&app.db)
        .await?;
    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    for f in files {
        crate::shares::delete_file(app, &f).await;
    }
    app.hub.drop_account(id);
    Ok(())
}

pub async fn delete(State(app): State<App>, who: Who) -> Api<Response> {
    who.sure()?;
    remove(&app, &who.id).await?;
    app.audit(&who.id, "account.deleted", "").await;
    let mut r = Json(json!({ "ok": true })).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, set_cookie(&app, "", 0));
    Ok(r)
}
