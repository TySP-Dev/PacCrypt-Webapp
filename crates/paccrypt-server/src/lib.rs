//! PacCrypt's server. The web app and other official apps encrypt on the device, so for them this
//! only stores and moves ciphertext. See SECURITY.md for what it can and can't see.

pub mod accounts;
pub mod admin;
pub mod api;
pub mod auth;
pub mod chat;
pub mod config;
pub mod error;
pub mod link;
pub mod mail;
pub mod oauth;
pub mod settings;
pub mod shares;
pub mod state;
pub mod vault;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use error::ApiError;
use serde_json::{json, Value};
use state::App;
use tower_http::services::{ServeDir, ServeFile};

pub static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!();

/// What any visitor may know: the limits, and defaults for the app.
async fn public_config(State(app): State<App>) -> Json<Value> {
    let s = app.set();
    Json(json!({
        "version": paccrypt_core::VERSION,
        "signups": s.signups,
        "apiRequests": s.api_requests,
        "support": s.support,
        "email": mail::ready(&s.smtp),
        "patchworkApp": app.cfg.patchwork_app,
        "share": {
            "maxMb": s.share_max_mb, "defaultHours": s.share_default_hours, "maxHours": s.share_max_hours,
            "maxDownloads": s.share_max_downloads, "email": s.share_email && mail::ready(&s.smtp),
        },
        "settings": s.app,
    }))
}

async fn health(State(app): State<App>) -> Result<&'static str, ApiError> {
    sqlx::query("SELECT 1").execute(&app.db).await?;
    Ok("ok")
}

const NOT_SHARED: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Where the web app loads Patchwork's SDK from (web/src/patchwork/boot.ts). Fixed, unlike
/// `PATCHWORK_URL`, which is only where this server sends its own calls.
const PATCHWORK_SDK: &str = " https://patchworklabs.app";

fn csp(path: &str) -> String {
    // Patchwork's script is only allowed on the main page. The admin and approval pages, where a
    // stolen session would do the most harm, run nothing but our own code.
    let pw = match path {
        "/" | "/index.html" => PATCHWORK_SDK,
        _ => "",
    };
    format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'{pw}; style-src 'self' 'unsafe-inline'; \
         img-src 'self' data: blob:; media-src 'self' blob: data:; connect-src 'self'; worker-src 'self'; \
         frame-src 'self'{pw}; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
}

async fn headers(State(app): State<App>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut r = next.run(req).await;
    let api = path.starts_with("/api/");
    let policy = if api { NOT_SHARED.to_string() } else { csp(&path) };
    let h = r.headers_mut();
    let mut set = |k: HeaderName, v: &str| {
        h.insert(k, HeaderValue::from_str(v).expect("plain ASCII"));
    };
    set(header::CONTENT_SECURITY_POLICY, &policy);
    set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(header::X_FRAME_OPTIONS, "DENY");
    set(header::REFERRER_POLICY, "no-referrer");
    set(
        HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=()",
    );
    if app.cfg.https() {
        set(
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        );
    }
    if api {
        set(header::CACHE_CONTROL, "no-store");
    } else if path.starts_with("/assets/") {
        set(header::CACHE_CONTROL, "public, max-age=31536000, immutable");
    } else {
        set(header::CACHE_CONTROL, "no-cache");
    }
    r
}

/// Lets the exact addresses of official apps call the API from a browser. Never with cookies.
async fn cors(State(app): State<App>, req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let Some(origin) = origin.filter(|o| o.as_bytes() != app.cfg.origin.as_bytes()) else {
        return next.run(req).await;
    };
    let known =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM official_apps WHERE $1 = ANY (origins))")
            .bind(origin.to_str().unwrap_or(""))
            .fetch_one(&app.db)
            .await
            .unwrap_or(false);
    let preflight = req.method() == Method::OPTIONS;
    let mut r = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    if known {
        let h = r.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        if preflight {
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, PUT, DELETE"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("authorization, content-type"),
            );
            h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        }
    }
    r
}

/// axum's own refusals (a bad body, a wrong method) are plain text, and can quote the input.
/// Callers get the same JSON shape for every error instead.
async fn json_errors(req: Request, next: Next) -> Response {
    let r = next.run(req).await;
    let st = r.status();
    let json = r
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes().starts_with(b"application/json"));
    if json || !(st.is_client_error() || st.is_server_error()) {
        return r;
    }
    let (code, message) = match st {
        StatusCode::PAYLOAD_TOO_LARGE => ("too_large", "That request is too large."),
        StatusCode::METHOD_NOT_ALLOWED => ("invalid", "That method doesn't work at this address."),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => ("invalid", "Send Content-Type: application/json."),
        _ if st.is_server_error() => ("error", "Something went wrong on the server."),
        _ => (
            "invalid",
            "The request is missing something or has the wrong shape.",
        ),
    };
    ApiError::new(st, code, message).into_response()
}

pub fn router(app: App) -> Router {
    let file = || DefaultBodyLimit::max(110 * 1024 * 1024);
    let api = Router::new()
        .route("/config", get(public_config))
        .route("/health", get(health))
        // accounts
        .route("/auth/prelogin", post(accounts::prelogin))
        .route("/auth/signup", post(accounts::signup))
        .route("/auth/login", post(accounts::login))
        .route("/auth/refresh", post(accounts::refresh))
        .route("/auth/logout", post(accounts::logout))
        .route("/auth/confirm", post(accounts::confirm))
        .route("/auth/recover", post(accounts::recover_start))
        .route("/auth/recover/finish", post(accounts::recover_finish))
        .route("/account", get(accounts::me).delete(accounts::delete))
        .route("/account/rekey", post(accounts::rekey))
        .route("/account/sessions", get(accounts::sessions))
        .route("/account/sessions/{id}", delete(accounts::end_session))
        .route(
            "/account/2fa",
            post(accounts::totp_start).delete(accounts::totp_off),
        )
        .route("/account/2fa/confirm", post(accounts::totp_confirm))
        .route("/account/email", post(accounts::set_email))
        .route("/account/email/confirm", post(accounts::confirm_email))
        .route(
            "/account/patchwork",
            post(link::start).get(link::status).delete(link::unlink),
        )
        // vault: base64 in JSON, so a little above the 50 MB an admin may allow
        .route("/vault", get(vault::list))
        .route(
            "/vault/{slot}",
            get(vault::get)
                .merge(put(vault::put).layer(DefaultBodyLimit::max(52 * 1024 * 1024)))
                .delete(vault::delete),
        )
        // PacShare
        .route("/shares", get(shares::list).post(shares::upload))
        .route("/shares/create", post(api::share_create).layer(file()))
        .route("/shares/{id}", get(shares::info).delete(shares::revoke))
        .route("/shares/{id}/data", get(shares::download))
        .route("/shares/{id}/open", post(api::share_open))
        .route("/shares/{id}/email", post(shares::email))
        .route("/email/block", post(shares::block_email))
        // encrypt and decrypt, for API keys
        .route("/encrypt/text", post(api::encrypt_text))
        .route("/decrypt/text", post(api::decrypt_text))
        .route("/encrypt/file", post(api::encrypt_file).layer(file()))
        .route("/decrypt/file", post(api::decrypt_file).layer(file()))
        .route("/keys", get(api::keys).post(api::request))
        .route("/keys/{id}", delete(api::revoke_key))
        .route("/keys/{id}/claim", post(api::claim))
        // official integrations
        .route("/oauth/app", get(oauth::describe))
        .route("/oauth/approve", post(oauth::approve))
        .route("/oauth/token", post(oauth::exchange))
        // chat
        .route("/chat/friends", get(chat::friends).post(chat::befriend))
        .route("/chat/friends/{name}", delete(chat::unfriend))
        .route("/chat/block", post(chat::block))
        .route("/chat/with/{name}", get(chat::history).post(chat::send))
        .route("/chat/ticket", post(chat::ticket))
        .route("/chat/ws", get(chat::socket))
        // admin
        .route("/admin/overview", get(admin::overview))
        .route("/admin/keys", get(admin::keys))
        .route("/admin/keys/{id}", post(admin::decide_key))
        .route("/admin/users", get(admin::users))
        .route("/admin/users/{id}", post(admin::act))
        .route("/admin/shares", get(admin::list_shares))
        .route("/admin/shares/{id}", delete(admin::end_share))
        .route(
            "/admin/settings",
            get(admin::get_settings).put(admin::save_settings),
        )
        .route("/admin/test-mail", post(admin::test_mail))
        .route("/admin/apps", get(admin::apps).post(admin::save_app))
        .route("/admin/apps/{id}", delete(admin::delete_app))
        .route("/admin/audit", get(admin::audit_log))
        .fallback(|| async { ApiError::not_found("No such API address.") })
        .layer(middleware::from_fn(json_errors))
        .layer(middleware::from_fn_with_state(app.clone(), cors));

    let web = &app.cfg.web_dir;
    let page = |f: &str| ServeFile::new(web.join(f));
    Router::new()
        .nest("/api/v1", api)
        .route_service("/admin", page("admin.html"))
        .route_service("/authorize", page("authorize.html"))
        .route_service("/accessibility", page("accessibility.html"))
        .fallback_service(ServeDir::new(web))
        .layer(middleware::from_fn_with_state(app.clone(), headers))
        .with_state(app)
}

pub async fn connect(cfg: config::Config) -> Result<App, String> {
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&cfg.database_url)
        .await
        .map_err(|e| format!("can't reach the database: {e}"))?;
    MIGRATIONS
        .run(&db)
        .await
        .map_err(|e| format!("migration failed: {e}"))?;
    for d in ["shares", "tmp"] {
        std::fs::create_dir_all(cfg.data_dir.join(d))
            .map_err(|e| format!("can't use the data folder: {e}"))?;
    }
    let s = settings::load(&db)
        .await
        .map_err(|e| format!("can't read settings: {e}"))?;
    Ok(state::State::new(cfg, db, s))
}
