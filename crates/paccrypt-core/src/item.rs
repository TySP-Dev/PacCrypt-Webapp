//! A vault entry on its way to someone else: a login, a Wi-Fi network, or authenticator codes for
//! a limited time. Only the fields the other person needs are copied, and everything received is
//! checked before it is used.

use crate::error::{Error, Result};
use crate::timed::Timed;
use crate::totp::Account;
use crate::wifi;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::{Zeroize, Zeroizing};

/// The most a received entry may weigh.
pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Shared {
    Login {
        name: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        url: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        note: String,
    },
    Wifi {
        name: String,
        security: String,
        #[serde(default)]
        hidden: bool,
        #[serde(default)]
        password: String,
        #[serde(default)]
        note: String,
    },
    Code {
        name: String,
        #[serde(default)]
        label: String,
        timed: Timed,
    },
}

impl Drop for Shared {
    fn drop(&mut self) {
        match self {
            Shared::Login { password, note, .. } | Shared::Wifi { password, note, .. } => {
                password.zeroize();
                note.zeroize();
            }
            Shared::Code { .. } => {}
        }
    }
}

fn text(m: &Map<String, Value>, k: &str) -> String {
    m.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

impl Shared {
    /// Copies a saved login or Wi-Fi network. IDs, dates and anything else stay behind.
    pub fn from_vault(m: &Map<String, Value>) -> Result<Self> {
        let s = match text(m, "type").as_str() {
            "login" => Shared::Login {
                name: text(m, "name"),
                username: text(m, "username"),
                url: text(m, "url"),
                password: text(m, "password"),
                note: text(m, "note"),
            },
            "wifi" => Shared::Wifi {
                name: text(m, "name"),
                security: text(m, "security"),
                hidden: m.get("hidden").and_then(Value::as_bool).unwrap_or(false),
                password: text(m, "password"),
                note: text(m, "note"),
            },
            _ => return Err(Error::invalid("that entry can't be shared")),
        };
        s.check()?;
        Ok(s)
    }

    /// The codes of an authenticator account for the next `minutes`. Never its secret.
    pub fn from_account(a: &Account, now: u64, minutes: u64) -> Result<Self> {
        let named = !a.issuer.is_empty();
        let s = Shared::Code {
            name: if named { a.issuer.clone() } else { a.label.clone() },
            label: if named { a.label.clone() } else { String::new() },
            timed: Timed::new(a, now, minutes)?,
        };
        s.check()?;
        Ok(s)
    }

    /// `item` can be saved by whoever gets it, `code` cannot.
    pub fn kind(&self) -> &'static str {
        match self {
            Shared::Code { .. } => "code",
            _ => "item",
        }
    }

    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let v = Zeroizing::new(serde_json::to_vec(self).map_err(|e| Error::invalid(e.to_string()))?);
        if v.len() > MAX_BYTES {
            return Err(Error::invalid("that entry is too long to share"));
        }
        Ok(v)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_BYTES {
            return Err(Error::invalid("this shared entry is too big"));
        }
        let s: Self = serde_json::from_slice(data)
            .map_err(|_| Error::invalid("this shared entry is damaged or needs a newer PacCrypt"))?;
        s.check()?;
        Ok(s)
    }

    fn check(&self) -> Result<()> {
        let fits = |s: &str, max: usize| {
            if s.chars().count() > max {
                Err(Error::invalid("part of this entry is too long"))
            } else {
                Ok(())
            }
        };
        match self {
            Shared::Login {
                name,
                username,
                url,
                password,
                note,
            } => {
                fits(name, 200)?;
                fits(username, 1000)?;
                fits(url, 2000)?;
                fits(password, 1000)?;
                fits(note, 10_000)
            }
            Shared::Wifi {
                name,
                security,
                password,
                note,
                ..
            } => {
                if name.is_empty()
                    || name.len() > wifi::MAX_NAME
                    || !wifi::SECURITIES.contains(&security.as_str())
                {
                    return Err(Error::invalid("these aren't valid Wi-Fi details"));
                }
                fits(password, wifi::MAX_PASSWORD)?;
                fits(note, 10_000)
            }
            Shared::Code { name, label, timed } => {
                fits(name, 200)?;
                fits(label, 200)?;
                timed.check()
            }
        }
    }

    /// A new vault entry. Timed codes can't be saved.
    pub fn to_vault(&self) -> Result<Value> {
        match self {
            Shared::Login {
                name,
                username,
                url,
                password,
                note,
            } => Ok(json!({
                "type": "login",
                "name": name,
                "username": username,
                "url": url,
                "password": if password.is_empty() { Value::Null } else { json!(password) },
                "note": note,
            })),
            Shared::Wifi {
                name,
                security,
                hidden,
                password,
                note,
            } => Ok(json!({
                "type": "wifi",
                "name": name,
                "security": security,
                "hidden": hidden,
                "password": if password.is_empty() { Value::Null } else { json!(password) },
                "note": note,
            })),
            Shared::Code { .. } => Err(Error::invalid("codes shared for a limited time can't be saved")),
        }
    }

    pub fn password(&self) -> Option<&str> {
        match self {
            Shared::Login { password, .. } | Shared::Wifi { password, .. } if !password.is_empty() => {
                Some(password)
            }
            _ => None,
        }
    }

    /// What the page may show straight away: everything but the password and the codes.
    pub fn view(&self) -> Value {
        match self {
            Shared::Code { name, label, timed } => json!({
                "type": "code",
                "name": name,
                "label": label,
                "end": timed.end * 1000,
            }),
            _ => {
                let mut v = self.to_vault().expect("not a code");
                let has = self.password().is_some();
                v["password"] = json!(has);
                v
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn a_login_travels_without_ids_or_dates() {
        let m = map(json!({
            "type": "login", "id": "abc123", "name": "itch.io", "username": "fox", "url": "itch.io",
            "password": "hunter2!", "note": "hi", "created": 5, "updatedAt": 6, "dev": "dev-9",
            "otpSecret": "JBSWY3DPEHPK3PXP",
        }));
        let bytes = Shared::from_vault(&m).unwrap().to_bytes().unwrap();
        let sent = String::from_utf8(bytes.to_vec()).unwrap();
        for private in ["abc123", "dev-9", "created", "updatedAt", "JBSWY3DPEHPK3PXP"] {
            assert!(!sent.contains(private), "{private} was sent");
        }
        let back = Shared::parse(&bytes).unwrap();
        assert_eq!(back.kind(), "item");
        assert_eq!(back.password(), Some("hunter2!"));
        assert_eq!(back.to_vault().unwrap()["username"], "fox");
        assert!(!back.view().to_string().contains("hunter2!"));
    }

    #[test]
    fn wifi_round_trip() {
        let m = map(
            json!({"type": "wifi", "name": "Arcade", "security": "wpa", "hidden": true,
            "password": "insert-coin", "note": ""}),
        );
        let back = Shared::parse(&Shared::from_vault(&m).unwrap().to_bytes().unwrap()).unwrap();
        let v = back.to_vault().unwrap();
        assert_eq!((&v["name"], &v["hidden"]), (&json!("Arcade"), &json!(true)));
        assert_eq!(v["password"], "insert-coin");
        assert_eq!(back.view()["password"], true);
    }

    #[test]
    fn codes_never_carry_the_secret() {
        let a = Account::parse("JBSWY3DPEHPK3PXP", "fox", "itch.io").unwrap();
        let s = Shared::from_account(&a, 1_766_500_011, 5).unwrap();
        let bytes = s.to_bytes().unwrap();
        let sent = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!sent.contains("JBSWY3DPEHPK3PXP"));
        assert!(!sent.contains("secret"));
        let back = Shared::parse(&bytes).unwrap();
        assert_eq!(back.kind(), "code");
        assert!(back.to_vault().is_err());
        assert!(back.password().is_none());
        assert!(back.view().get("timed").is_none());
    }

    #[test]
    fn other_entries_stay_home() {
        for t in ["totp", "note", "rsa", "identity", "share", ""] {
            assert!(Shared::from_vault(&map(json!({"type": t, "name": "x"}))).is_err());
        }
    }

    #[test]
    fn bad_entries_are_refused() {
        let long = "x".repeat(20_000);
        for v in [
            json!({"type": "script", "name": "x"}),
            json!({"type": "login"}),
            json!({"type": "login", "name": 5}),
            json!({"type": "login", "name": "x", "id": "chosen-by-the-sender"}),
            json!({"type": "login", "name": "x", "note": long}),
            json!({"type": "wifi", "name": "", "security": "wpa"}),
            json!({"type": "wifi", "name": "x", "security": "magic"}),
            json!({"type": "wifi", "name": "x".repeat(33), "security": "wpa"}),
            json!({"type": "code", "name": "x", "timed": {"digits": 6, "period": 0, "start": 0, "end": 9, "codes": ""}}),
            json!([1, 2]),
        ] {
            assert!(Shared::parse(v.to_string().as_bytes()).is_err(), "{v}");
        }
        assert!(Shared::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
        assert!(Shared::parse(b"").is_err());
    }
}
