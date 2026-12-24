//! Wi-Fi details as the text of a "scan to join" QR code: `WIFI:T:WPA;S:name;P:password;H:true;;`.

use crate::error::{Error, Result};
use zeroize::Zeroizing;

pub const SECURITIES: &[&str] = &["wpa", "wep", "none"];
/// Network names are at most 32 bytes, and a WPA password is at most 64 characters.
pub const MAX_NAME: usize = 32;
pub const MAX_PASSWORD: usize = 64;

fn escape(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len() + 8));
    for c in s.chars() {
        if matches!(c, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `security` is one of [`SECURITIES`]; WPA, WPA2 and WPA3 share one name in the format.
pub fn uri(name: &str, security: &str, password: &str, hidden: bool) -> Result<Zeroizing<String>> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::invalid("a network name has 1 to 32 characters"));
    }
    let t = match security {
        "wpa" => "WPA",
        "wep" => "WEP",
        "none" => "nopass",
        _ => return Err(Error::invalid("unknown Wi-Fi security")),
    };
    let mut s = Zeroizing::new(format!("WIFI:T:{t};S:{};", escape(name).as_str()));
    if security != "none" {
        if password.is_empty() {
            return Err(Error::invalid("this network has no password saved"));
        }
        s.push_str("P:");
        s.push_str(&escape(password));
        s.push(';');
    }
    if hidden {
        s.push_str("H:true;");
    }
    s.push(';');
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_join_text() {
        assert_eq!(
            uri("Arcade", "wpa", "insert-coin", false).unwrap().as_str(),
            "WIFI:T:WPA;S:Arcade;P:insert-coin;;"
        );
        assert_eq!(
            uri("Old", "wep", "12345", true).unwrap().as_str(),
            "WIFI:T:WEP;S:Old;P:12345;H:true;;"
        );
        // An open network never mentions a password, even a leftover one.
        assert_eq!(
            uri("Cafe", "none", "left over", false).unwrap().as_str(),
            "WIFI:T:nopass;S:Cafe;;"
        );
    }

    #[test]
    fn escapes_special_characters() {
        assert_eq!(
            uri(r#"a;b,c:d"e\f"#, "wpa", r#"p;H:true;"#, false)
                .unwrap()
                .as_str(),
            r#"WIFI:T:WPA;S:a\;b\,c\:d\"e\\f;P:p\;H\:true\;;;"#
        );
    }

    #[test]
    fn refuses_what_cannot_work() {
        assert!(uri("", "wpa", "x", false).is_err());
        assert!(uri(&"x".repeat(33), "wpa", "x", false).is_err());
        assert!(uri("x", "wpa", "", false).is_err());
        assert!(uri("x", "wpa9", "x", false).is_err());
    }
}
