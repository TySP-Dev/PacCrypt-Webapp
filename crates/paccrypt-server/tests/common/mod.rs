//! Runs the real server against a real Postgres, one fresh database per test.
//! Set TEST_DATABASE_URL (default: the container from CLAUDE.md on port 55432).
#![allow(dead_code)]

use paccrypt_core::account::keyring::Keyring;
use paccrypt_core::account::profile::Profile;
use paccrypt_core::account::{envelope, keys, Binding};
use paccrypt_core::kdf::Argon2Params;
use paccrypt_core::util::{b64url, hex, random_bytes};
use paccrypt_server::{config::Config, connect, router, state::App};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use std::net::SocketAddr;

pub const PASS: &str = "orbit pickle lantern velvet 42";

pub struct Server {
    pub app: App,
    pub url: String,
}

pub async fn server() -> Server {
    server_with("http://127.0.0.1:9".into()).await
}

pub async fn server_with(patchwork: String) -> Server {
    let base = std::env::var("TEST_DATABASE_URL")
        .unwrap_or("postgres://postgres:test@127.0.0.1:55432/paccrypt".into());
    let name = format!("t_{}", hex(&random_bytes::<8>()));
    let admin = sqlx::PgPool::connect(&base)
        .await
        .expect("a test Postgres (see CLAUDE.md)");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let dir = std::env::temp_dir().join(format!("paccrypt-{name}"));
    let app = connect(Config {
        database_url: format!("{}/{name}", base.rsplit_once('/').unwrap().0),
        listen: String::new(),
        origin: url.clone(),
        secret: [7; 32],
        data_dir: dir.clone(),
        web_dir: dir,
        trust_proxy: false,
        patchwork_url: patchwork,
        patchwork_app: "paccrypt".into(),
    })
    .await
    .unwrap();
    let r = router(app.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    Server { app, url }
}

/// A PacCrypt user on their own device: a cookie jar and an unlocked profile.
pub struct User {
    pub http: Client,
    pub url: String,
    pub name: String,
    pub id: String,
    pub profile: Profile,
    pub recovery: String,
}

pub type Reply = (StatusCode, Value);

pub fn proofs(p: &Profile, code: &str) -> Value {
    json!({
        "keyring": p.keyring.to_json(),
        "authKey": b64url(p.auth_key().unwrap().as_ref()),
        "recoveryAuth": b64url(keys::recovery_auth(&keys::parse_recovery_code(code).unwrap()).as_ref()),
    })
}

pub fn jar() -> Client {
    Client::builder().cookie_store(true).build().unwrap()
}

pub async fn call(http: &Client, m: Method, url: String, body: Option<Value>) -> Reply {
    let mut r = http.request(m, url).header("x-paccrypt", "1");
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

impl Server {
    pub async fn sign_up(&self, name: &str) -> User {
        let id = hex(&random_bytes::<16>());
        let day = chrono::Utc::now().date_naive().to_string();
        let b = Binding::new(&format!("pc:{id}"), &day);
        let (kr, u, code) = Keyring::create(&b, PASS, Argon2Params::PROFILE, 1).unwrap();
        let profile = Profile::new(b, kr, u, "dev1");
        let mut body = proofs(&profile, &code);
        body["id"] = json!(id);
        body["username"] = json!(name);
        body["createdOn"] = json!(day);
        body["device"] = json!("Test");
        let http = jar();
        let (st, v) = call(
            &http,
            Method::POST,
            format!("{}/api/v1/auth/signup", self.url),
            Some(body),
        )
        .await;
        assert_eq!(st, 200, "{v}");
        User {
            http,
            url: self.url.clone(),
            name: name.into(),
            id,
            profile,
            recovery: code.to_string(),
        }
    }

    pub async fn make_admin(&self, u: &User) {
        sqlx::query("UPDATE accounts SET role = 'admin' WHERE id = $1")
            .bind(&u.id)
            .execute(&self.app.db)
            .await
            .unwrap();
    }

    pub async fn key(&self, u: &User, scopes: &[&str]) -> String {
        let (st, v) = u
            .post(
                "/keys",
                json!({ "name": "k", "reason": "integration tests", "scopes": scopes }),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        paccrypt_server::admin::cli(&self.app, &["keys".into(), "approve".into(), id.clone()])
            .await
            .unwrap();
        let (st, v) = u.post(&format!("/keys/{id}/claim"), json!({})).await;
        assert_eq!(st, 200, "{v}");
        v["key"].as_str().unwrap().to_string()
    }
}

impl User {
    pub async fn get(&self, p: &str) -> Reply {
        call(&self.http, Method::GET, format!("{}/api/v1{p}", self.url), None).await
    }
    pub async fn post(&self, p: &str, b: Value) -> Reply {
        call(
            &self.http,
            Method::POST,
            format!("{}/api/v1{p}", self.url),
            Some(b),
        )
        .await
    }
    pub async fn put(&self, p: &str, b: Value) -> Reply {
        call(
            &self.http,
            Method::PUT,
            format!("{}/api/v1{p}", self.url),
            Some(b),
        )
        .await
    }
    pub async fn delete(&self, p: &str) -> Reply {
        call(
            &self.http,
            Method::DELETE,
            format!("{}/api/v1{p}", self.url),
            None,
        )
        .await
    }
    pub fn auth(&self) -> String {
        b64url(self.profile.auth_key().unwrap().as_ref())
    }
    /// The vault section, sealed on this device.
    pub fn seal(&mut self, name: &str) -> String {
        self.profile
            .put_item("notes", json!({ "name": name }), 5)
            .unwrap();
        let env: envelope::Envelope = self.profile.seal("notes", 5).unwrap();
        serde_json::to_string(&env).unwrap()
    }
    pub async fn login(&self, code: Option<&str>) -> Reply {
        self.login_with(&jar(), &self.auth(), code).await
    }
    pub async fn login_with(&self, http: &Client, auth: &str, code: Option<&str>) -> Reply {
        let b = json!({ "username": self.name, "authKey": auth, "code": code, "device": "Other" });
        call(
            http,
            Method::POST,
            format!("{}/api/v1/auth/login", self.url),
            Some(b),
        )
        .await
    }
}
