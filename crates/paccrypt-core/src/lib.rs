//! PacCrypt core. Pure Rust with no web dependencies.
//!
//! - [`engine`]: AES-GCM, AES-CBC + HMAC and XChaCha20-Poly1305 (PBKDF2-SHA256).
//! - [`rsa_hybrid`]: RSA-4096 OAEP hybrid text.
//! - [`stream`]: the chunked file format (PCF2, Argon2id).
//! - [`kdf`], [`password`]: key derivation, password generator and strength estimate.

pub mod account;
pub mod aes_cbc;
pub mod aes_gcm;
pub mod bundle;
pub mod chat;
pub mod crockford;
pub mod engine;
pub mod error;
pub mod import;
pub mod item;
pub mod kdf;
pub mod pacshare;
pub mod password;
pub mod qr;
pub mod rsa_hybrid;
pub mod stream;
pub mod timed;
pub mod totp;
pub mod util;
pub mod wifi;
pub mod xchacha;

pub use engine::Algorithm;
pub use error::{Error, Result};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Smoke-test call used by the scaffold.
pub fn hello(name: &str) -> String {
    format!("PacCrypt core {VERSION} says hi to {name}")
}
