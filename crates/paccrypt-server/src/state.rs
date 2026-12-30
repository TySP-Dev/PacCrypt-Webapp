//! Shared state, server-side secrets and rate limits.

use crate::config::Config;
use crate::error::{Api, ApiError};
use crate::settings::Settings;
use hmac::{Hmac, Mac};
use paccrypt_core::account::keys;
use paccrypt_core::kdf::{argon2id, hkdf_sha256, Argon2Params, Key32};
use paccrypt_core::util::{b64url, random_bytes};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub type App = Arc<State>;

pub struct State {
    pub cfg: Config,
    pub db: sqlx::PgPool,
    pub settings: RwLock<Settings>,
    pub http: reqwest::Client,
    pub hub: crate::chat::Hub,
    pub links: crate::link::Pending,
    limits: Mutex<HashMap<String, (f64, Instant)>>,
    /// Memory-hard hashing and API file work, so a burst of requests can't exhaust memory.
    heavy: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
}

impl State {
    pub fn new(cfg: Config, db: sqlx::PgPool, settings: Settings) -> App {
        Arc::new(State {
            cfg,
            db,
            settings: RwLock::new(settings),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client"),
            hub: Default::default(),
            links: Default::default(),
            limits: Default::default(),
            heavy: Arc::new(Semaphore::new(4)),
            uploads: Arc::new(Semaphore::new(6)),
        })
    }

    pub fn set(&self) -> Settings {
        self.settings.read().unwrap().clone()
    }

    fn sub_key(&self, label: &str) -> Key32 {
        hkdf_sha256(&self.cfg.secret, b"paccrypt/server", label.as_bytes())
    }

    /// Keyed hash, for values that must be looked up but never read back.
    pub fn mac(&self, label: &str, data: &[u8]) -> Vec<u8> {
        let mut m =
            <Hmac<Sha256> as Mac>::new_from_slice(self.sub_key(label).as_ref()).expect("any key length");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }

    /// Encrypts something the server has to read back later (a 2FA secret, the SMTP password).
    pub fn seal(&self, label: &str, data: &[u8]) -> Vec<u8> {
        let (mut n, c) = keys::seal(&self.sub_key("seal"), data, label.as_bytes());
        n.extend(c);
        n
    }

    pub fn open(&self, label: &str, sealed: &[u8]) -> Api<zeroize::Zeroizing<Vec<u8>>> {
        let bad = || ApiError::unavailable("PACCRYPT_SECRET doesn't match this database.");
        let (n, c) = sealed.split_at_checked(24).ok_or_else(bad)?;
        keys::open(&self.sub_key("seal"), n, c, label.as_bytes()).map_err(|_| bad())
    }

    /// Runs memory-heavy work off the async threads, a few at a time.
    pub async fn heavy<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> Api<T> {
        let wait = self.heavy.clone().acquire_owned();
        let permit = tokio::time::timeout(Duration::from_secs(20), wait)
            .await
            .map_err(|_| ApiError::unavailable("The server is busy. Try again in a moment."))?
            .expect("never closed");
        Ok(tokio::task::spawn_blocking(move || {
            let r = f();
            drop(permit);
            r
        })
        .await?)
    }

    /// API files are held in memory (plaintext never touches the disk), so only a few at a time.
    pub async fn upload_slot(&self) -> Api<tokio::sync::OwnedSemaphorePermit> {
        let wait = self.uploads.clone().acquire_owned();
        let r = tokio::time::timeout(Duration::from_secs(20), wait).await;
        Ok(
            r.map_err(|_| ApiError::unavailable("The server is busy. Try again in a moment."))?
                .expect("never closed"),
        )
    }

    /// What the database keeps for a sign-in key: Argon2id over its keyed hash. A stolen
    /// database alone (without PACCRYPT_SECRET) can't even be guessed against.
    pub async fn hash_auth(&self, auth: &[u8], salt: &[u8]) -> Api<Vec<u8>> {
        let peppered = self.mac("auth", auth);
        let salt = salt.to_vec();
        const COST: Argon2Params = Argon2Params {
            m_kib: 16 * 1024,
            t: 2,
            p: 1,
        };
        Ok(self
            .heavy(move || argon2id(&peppered, &salt, COST))
            .await??
            .to_vec())
    }

    /// Token bucket: `n` tries per `per`, refilled evenly. One server instance, so memory is enough.
    pub fn limit(&self, key: impl Into<String>, n: u32, per: Duration) -> Api<()> {
        let mut map = self.limits.lock().unwrap();
        let now = Instant::now();
        if map.len() > 50_000 {
            map.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(3600));
        }
        let (left, at) = map.entry(key.into()).or_insert((n as f64, now));
        let refill = now.duration_since(*at).as_secs_f64() * n as f64 / per.as_secs_f64();
        *left = (*left + refill).min(n as f64);
        *at = now;
        if *left < 1.0 {
            return Err(ApiError::rate_limited());
        }
        *left -= 1.0;
        Ok(())
    }

    /// Admin and security events. Ids and usernames only, never content or addresses.
    pub async fn audit(&self, actor: &str, action: &str, subject: &str) {
        let q = sqlx::query("INSERT INTO audit (actor, action, subject) VALUES ($1, $2, $3)");
        if let Err(e) = q.bind(actor).bind(action).bind(subject).execute(&self.db).await {
            eprintln!("error: audit: {e}");
        }
    }
}

pub const MINUTE: Duration = Duration::from_secs(60);
pub const HOUR: Duration = Duration::from_secs(3600);

pub fn token() -> String {
    b64url(&random_bytes::<32>())
}
pub fn new_id() -> String {
    b64url(&random_bytes::<16>())
}
/// Tokens are 256 random bits, so a plain hash is enough to store them.
pub fn hash(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}
