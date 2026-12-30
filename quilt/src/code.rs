//! One authenticator code from a pasted secret, which is never saved.

use paccrypt_core::totp::Account;
use quilt_site::{Done, Problem, get};

use crate::{fail, plain, say, take, time::Time};

#[derive(Default)]
pub struct QuickCode {
    account: Option<Account>,
}

/// A code is easier to read in two halves.
pub fn spaced(code: &str) -> String {
    let (first, second) = code.split_at(code.len() / 2);
    format!("{first} {second}")
}

impl QuickCode {
    pub fn is_on(&self) -> bool {
        self.account.is_some()
    }

    pub fn open(&mut self, time: &mut Time) -> Done {
        let secret = take("#code-secret")?;
        if secret.trim().is_empty() {
            return fail("#code-error", "Paste a secret or an otpauth:// link first.");
        }
        match Account::parse(&secret, "", "") {
            Ok(account) => {
                say("#code-error", "")?;
                let name = [account.issuer.as_str(), account.label.as_str()];
                let name: Vec<_> = name.into_iter().filter(|part| !part.is_empty()).collect();
                let name = if name.is_empty() {
                    "Your one-off code".to_owned()
                } else {
                    name.join(", ")
                };
                get("#code-name")?.set_text(name)?;
                self.account = Some(account);
                time.may_ask();
                self.show(time)
            }
            Err(error) => fail("#code-error", &plain(&error)),
        }
    }

    pub fn clear(&mut self) -> Done {
        self.account = None;
        get("#code")?.set_text("--- ---")?;
        get("#code-open")?.hide()?;
        get("#code-ask")?.show()
    }

    /// Shows the code of this moment.
    pub fn show(&self, time: &mut Time) -> Done {
        let Some(account) = &self.account else {
            return Ok(());
        };
        get("#code-ask")?.hide()?;
        get("#code-open")?.show()?;
        let Some(now) = time.now() else {
            return get("#code-left")?.set_text("needs the time");
        };
        let code = account.code(now).map_err(|error| Problem::new(plain(&error)))?;
        let shown = get("#code")?;
        let code = spaced(&code);
        if shown.text() != code {
            shown.set_text(code)?;
        }
        get("#code-left")?.set_text(format!("new code in {}s", account.remaining(now)))
    }
}
