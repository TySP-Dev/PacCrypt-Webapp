//! Settings from the environment. Everything an admin may change while running is in `settings`.

use paccrypt_core::util::unb64url;
use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub listen: String,
    /// The public address, such as `https://paccrypt.example.com`.
    pub origin: String,
    /// 32 random bytes. Peppers sign-in hashes and encrypts what the server must read back.
    pub secret: [u8; 32],
    pub data_dir: PathBuf,
    pub web_dir: PathBuf,
    /// Behind a proxy that sets X-Forwarded-For (Caddy in compose.yaml).
    pub trust_proxy: bool,
    pub patchwork_url: String,
    pub patchwork_app: String,
}

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let need = |k: &str| var(k).ok_or(format!("{k} is not set (see .env.example)"));
        let secret = unb64url(&need("PACCRYPT_SECRET")?)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or(
                "PACCRYPT_SECRET must be 32 random bytes in base64url. Make one with: paccrypt-server secret",
            )?;
        let origin = need("PACCRYPT_ORIGIN")?.trim_end_matches('/').to_string();
        let local = ["http://localhost", "http://127.0.0.1"].iter().any(|p| {
            origin
                .strip_prefix(p)
                .is_some_and(|r| r.is_empty() || r.starts_with(':'))
        });
        if !origin.starts_with("https://") && !local {
            return Err("PACCRYPT_ORIGIN must start with https:// (http only works for localhost)".into());
        }
        Ok(Config {
            database_url: need("DATABASE_URL")?,
            listen: var("PACCRYPT_LISTEN").unwrap_or("127.0.0.1:8080".into()),
            origin,
            secret,
            data_dir: var("PACCRYPT_DATA").unwrap_or("./data".into()).into(),
            web_dir: var("PACCRYPT_WEB").unwrap_or("./web/dist".into()).into(),
            trust_proxy: var("PACCRYPT_TRUST_PROXY").is_some_and(|v| v == "1"),
            patchwork_url: var("PATCHWORK_URL").unwrap_or("https://patchworklabs.app".into()),
            patchwork_app: var("PATCHWORK_APP").unwrap_or("paccrypt".into()),
        })
    }

    pub fn https(&self) -> bool {
        self.origin.starts_with("https://")
    }
}
