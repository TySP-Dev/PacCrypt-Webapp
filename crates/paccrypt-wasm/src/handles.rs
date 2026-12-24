//! The key registry behind the opaque `u32` handles that JavaScript holds.

use paccrypt_core::{Error, Result};
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::cell::RefCell;
use std::collections::HashMap;
use wasm_bindgen::JsError;

#[allow(dead_code)] // Secret is reserved for later key types.
/// Everything that can sit behind a handle. Each variant zeroizes on drop
/// (RsaPrivateKey implements ZeroizeOnDrop; byte keys use `Zeroizing`).
pub enum Slot {
    RsaPrivate(Box<RsaPrivateKey>),
    RsaPublic(Box<RsaPublicKey>),
    /// A raw 32-byte symmetric key (profile data keys, slot sub-keys, PacShare payload keys…).
    Key32(zeroize::Zeroizing<[u8; 32]>),
    /// Arbitrary secret bytes (identity key seeds, TOTP secrets…).
    Secret(zeroize::Zeroizing<Vec<u8>>),
    /// A pasted authenticator secret, for a code that isn't saved anywhere.
    Totp(Box<paccrypt_core::totp::Account>),
    /// A vault entry someone shared.
    Item(Box<paccrypt_core::item::Shared>),
    /// A PacShare opened with its pickup password, with the share's bytes.
    Share(Box<(paccrypt_core::pacshare::Opened, Vec<u8>)>),
}

thread_local! {
    static KEYS: RefCell<HashMap<u32, Slot>> = RefCell::new(HashMap::new());
    static NEXT: RefCell<u32> = const { RefCell::new(1000) };
}

pub fn insert(s: Slot) -> u32 {
    let id = NEXT.with(|n| {
        let mut n = n.borrow_mut();
        *n = n.wrapping_add(1).max(1000);
        *n
    });
    KEYS.with(|k| k.borrow_mut().insert(id, s));
    id
}

pub fn with<T>(h: u32, f: impl FnOnce(&Slot) -> Result<T>) -> std::result::Result<T, JsError> {
    KEYS.with(|k| match k.borrow().get(&h) {
        Some(s) => f(s).map_err(crate::js_err),
        None => Err(crate::js_err(Error::Locked(
            "that key is no longer unlocked".into(),
        ))),
    })
}

#[allow(dead_code)]
pub fn with_mut<T>(h: u32, f: impl FnOnce(&mut Slot) -> Result<T>) -> std::result::Result<T, JsError> {
    KEYS.with(|k| match k.borrow_mut().get_mut(&h) {
        Some(s) => f(s).map_err(crate::js_err),
        None => Err(crate::js_err(Error::Locked(
            "that key is no longer unlocked".into(),
        ))),
    })
}

pub fn drop_handle(h: u32) {
    KEYS.with(|k| k.borrow_mut().remove(&h));
}

pub fn clear() {
    KEYS.with(|k| k.borrow_mut().clear());
}

pub fn count() -> u32 {
    KEYS.with(|k| k.borrow().len() as u32)
}
