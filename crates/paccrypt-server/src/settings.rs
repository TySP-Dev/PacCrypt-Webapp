//! What an admin can change while the server runs. One JSON row, cached in memory.

use crate::error::{Api, ApiError};
use crate::state::App;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub signups: bool,
    pub vault_slot_mb: u32,
    pub share_max_mb: u32,
    pub share_quota_mb: u32,
    pub share_default_hours: u32,
    pub share_max_hours: u32,
    /// 0 = no limit unless the sender sets one
    pub share_max_downloads: u32,
    pub share_email: bool,
    pub share_emails_per_day: u32,
    pub api_requests: bool,
    pub api_file_mb: u32,
    pub api_per_minute: u32,
    pub api_key_days: u32,
    pub support: String,
    pub smtp: Smtp,
    pub app: AppDefaults,
}

/// Defaults for the web app, formerly the settings in patchwork.json.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppDefaults {
    pub default_algorithm: String,
    pub password_default_length: u32,
    pub auto_lock_minutes_default: u32,
    pub history_default_on: bool,
    pub chat_share_enabled: bool,
    pub chat_max_chunks: u32,
    #[serde(rename = "liveTransferMaxMB")]
    pub live_transfer_max_mb: u32,
    pub enable_pacman: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    /// "tls" (465), "starttls" (587) or "none" (a mail catcher on this machine)
    pub security: String,
    pub username: String,
    /// Encrypted with PACCRYPT_SECRET. Never sent to anyone, admins included.
    pub password_enc: String,
    pub from: String,
}

impl Default for AppDefaults {
    fn default() -> Self {
        AppDefaults {
            default_algorithm: "aes_gcm".into(),
            password_default_length: 20,
            auto_lock_minutes_default: 10,
            history_default_on: false,
            chat_share_enabled: true,
            chat_max_chunks: 8,
            live_transfer_max_mb: 100,
            enable_pacman: true,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            signups: true,
            vault_slot_mb: 5,
            share_max_mb: 100,
            share_quota_mb: 500,
            share_default_hours: 7 * 24,
            share_max_hours: 30 * 24,
            share_max_downloads: 0,
            share_email: true,
            share_emails_per_day: 20,
            api_requests: true,
            api_file_mb: 25,
            api_per_minute: 60,
            api_key_days: 365,
            support: String::new(),
            smtp: Smtp::default(),
            app: AppDefaults::default(),
        }
    }
}

impl Settings {
    pub fn check(&self) -> Api<()> {
        let range = |name: &str, v: u32, lo: u32, hi: u32| {
            if (lo..=hi).contains(&v) {
                Ok(())
            } else {
                Err(ApiError::invalid(format!("{name} must be from {lo} to {hi}.")))
            }
        };
        range("Vault section size", self.vault_slot_mb, 1, 50)?;
        range("Largest share", self.share_max_mb, 1, 256)?;
        range(
            "Storage per user",
            self.share_quota_mb,
            self.share_max_mb,
            1_000_000,
        )?;
        range("Longest expiry", self.share_max_hours, 1, 24 * 365)?;
        range(
            "Default expiry",
            self.share_default_hours,
            1,
            self.share_max_hours,
        )?;
        range("Download limit", self.share_max_downloads, 0, 100_000)?;
        range("Emails per day", self.share_emails_per_day, 0, 1000)?;
        range("Largest API file", self.api_file_mb, 1, 100)?;
        range("API calls per minute", self.api_per_minute, 1, 10_000)?;
        range("API key lifetime", self.api_key_days, 1, 3650)?;
        range("Password length", self.app.password_default_length, 8, 128)?;
        range("Auto-lock", self.app.auto_lock_minutes_default, 1, 120)?;
        range("Chat message parts", self.app.chat_max_chunks, 1, 20)?;
        range("Live transfer size", self.app.live_transfer_max_mb, 1, 500)?;
        if !["aes_gcm", "aes_cbc", "xchacha"].contains(&self.app.default_algorithm.as_str()) {
            return Err(ApiError::invalid("Unknown default algorithm."));
        }
        if !self.smtp.host.is_empty() {
            if !["tls", "starttls", "none"].contains(&self.smtp.security.as_str()) {
                return Err(ApiError::invalid("Choose how to secure the SMTP connection."));
            }
            crate::mail::address(&self.smtp.from)?;
        }
        let s = &self.support;
        if !(s.is_empty() || s.starts_with("https://") || s.starts_with("mailto:")) {
            return Err(ApiError::invalid(
                "The support link must start with https:// or mailto:.",
            ));
        }
        Ok(())
    }
}

pub async fn load(db: &sqlx::PgPool) -> Result<Settings, sqlx::Error> {
    let Json(s): Json<Settings> = sqlx::query_scalar("SELECT data FROM settings")
        .fetch_one(db)
        .await?;
    Ok(s)
}

pub async fn save(app: &App, s: Settings) -> Api<()> {
    s.check()?;
    sqlx::query("UPDATE settings SET data = $1")
        .bind(Json(&s))
        .execute(&app.db)
        .await?;
    *app.settings.write().unwrap() = s;
    Ok(())
}
