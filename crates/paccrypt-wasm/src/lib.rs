//! wasm-bindgen bindings over `paccrypt-core`.

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn hello(name: &str) -> String {
    paccrypt_core::hello(name)
}

#[wasm_bindgen]
pub fn version() -> String {
    paccrypt_core::VERSION.to_string()
}
