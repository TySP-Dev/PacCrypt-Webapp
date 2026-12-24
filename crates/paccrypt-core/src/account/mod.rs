//! Accounts, the encrypted profile and save slots (PLAN §5).
//!
//! ```text
//! AK (keyring slot) ─┐
//!                    ├─ HKDF(info = "paccrypt/pmk/v1|username|memberSince") ─▶ PMK
//! Argon2id(pass) ────┘
//! MK (random, stable)  wrapped by PMK and by the recovery key (recovery code + AK)
//! DK (random data key) wrapped by MK, and by each trusted device's key (device secret + PIN + AK)
//! DK ─ HKDF ─▶ one sub-key per slot (profile, vault, notes, contacts, history, inbox)
//! ```
//!
//! MK is an extra layer over PLAN §5.2 so that "revoke other devices" can rotate DK without
//! asking for the recovery code: DK is re-wrapped under the unchanged MK, and old device
//! wraps (which hold the old DK) stop working.

pub mod backup;
pub mod doc;
pub mod envelope;
pub mod keyring;
pub mod keys;
pub mod profile;

use serde::{Deserialize, Serialize};

/// The public account fields that bind keys and ciphertext to one Patchwork account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub username: String,
    pub member_since: String,
}

impl Binding {
    pub fn new(username: &str, member_since: &str) -> Self {
        Binding {
            username: username.to_string(),
            member_since: member_since.to_string(),
        }
    }
    pub fn tag(&self) -> String {
        format!("{}|{}", self.username, self.member_since)
    }
}

pub const SLOTS: [&str; 8] = [
    "keyring", "profile", "vault", "notes", "contacts", "history", "inbox", "staging",
];
/// Slots that hold an encrypted document.
pub const DATA_SLOTS: [&str; 6] = ["profile", "vault", "notes", "contacts", "history", "inbox"];

pub fn is_data_slot(slot: &str) -> bool {
    DATA_SLOTS.contains(&slot)
}
