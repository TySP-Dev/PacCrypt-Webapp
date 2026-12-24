//! PacCrypt v2 core. Pure Rust with no web dependencies.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Smoke-test call used by the scaffold.
pub fn hello(name: &str) -> String {
    format!("PacCrypt core {VERSION} says hi to {name}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn hello_works() {
        assert!(super::hello("pixelfox").contains("pixelfox"));
    }
}
