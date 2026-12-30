//! Encrypting and decrypting text, with a password or an RSA key.

use paccrypt_core::{Algorithm, Error, engine, kdf::BASE_PBKDF2_ITERATIONS, rsa_hybrid};
use quilt_site::{Done, Problem, get};
use rsa::{RsaPrivateKey, RsaPublicKey, traits::PublicKeyParts};
use zeroize::Zeroizing;

use crate::{fail, plain, say, take};

pub enum Key {
    Pair(Box<RsaPrivateKey>),
    Public(Box<RsaPublicKey>),
}

impl Key {
    pub fn read(pem: &str) -> Result<Self, Error> {
        rsa_hybrid::private_from_pem(pem)
            .map(|key| Self::Pair(Box::new(key)))
            .or_else(|_| rsa_hybrid::public_from_pem(pem).map(|key| Self::Public(Box::new(key))))
    }

    pub fn public(&self) -> RsaPublicKey {
        match self {
            Self::Pair(key) => key.to_public_key(),
            Self::Public(key) => (**key).clone(),
        }
    }

    pub fn bits(&self) -> usize {
        self.public().size() * 8
    }

    /// The private half as text, if it has one.
    pub fn private_pem(&self) -> Result<Option<Zeroizing<String>>, Error> {
        match self {
            Self::Pair(key) => rsa_hybrid::private_to_pem(key).map(Some),
            Self::Public(_) => Ok(None),
        }
    }
}

#[derive(Default)]
pub struct Text {
    key: Option<Key>,
    is_from_vault: bool,
}

fn is_encrypting() -> Result<bool, Problem> {
    Ok(get("#mode")?.value() == "encrypt")
}

impl Text {
    /// Shows what goes with the chosen way.
    pub fn choose(&self) -> Done {
        let encrypts = is_encrypting()?;
        let auto = get("#auto")?;
        if encrypts {
            auto.hide()?;
            if get("#algorithm")?.value() == "auto" {
                get("#algorithm")?.set_value("aes_gcm")?;
            }
        } else {
            auto.show()?;
        }
        let is_rsa = get("#algorithm")?.value() == "rsa_hybrid";
        for (id, is_shown) in [
            ("#rsa", is_rsa),
            ("#rsa-inner", encrypts),
            ("#text-password-row", !is_rsa),
            ("#text-fill", encrypts),
        ] {
            let part = get(id)?;
            if is_shown { part.show()? } else { part.hide()? }
        }
        get("#text-title")?.set_text(if encrypts { "Encrypt text" } else { "Decrypt text" })?;
        get("#text-run")?.set_text(if encrypts { "Encrypt" } else { "Decrypt" })?;
        get("#text-hint")?.set_text(if encrypts {
            "Your message"
        } else {
            "The encrypted text"
        })
    }

    pub fn change_mode(&self) -> Done {
        get("#text-done")?.hide()?;
        say("#text-status", "")?;
        self.choose()
    }

    /// Reads a key and forgets its text.
    pub fn import(&mut self) -> Done {
        let pem = Zeroizing::new(take("#pem")?);
        self.is_from_vault = false;
        match Key::read(&pem) {
            Ok(key) => self.hold(key),
            Err(error) => fail("#text-status", &plain(&error)),
        }
    }

    /// Uses a new key, and shows the half that is for others.
    pub fn made(&mut self, key: RsaPrivateKey) -> Done {
        let public = rsa_hybrid::public_to_pem(&key.to_public_key());
        let public = match public {
            Ok(public) => public,
            Err(error) => return fail("#text-status", &plain(&error)),
        };
        self.is_from_vault = false;
        self.hold(Key::Pair(Box::new(key)))?;
        get("#made-public")?.set_text(public.as_str())?;
        get("#made")?.show()
    }

    fn hold(&mut self, key: Key) -> Done {
        get("#made")?.hide()?;
        let kind = match key {
            Key::Pair(_) => "Key pair",
            Key::Public(_) => "Public key",
        };
        get("#key-line")?.set_text(format!(
            "{kind}, {} bits, {}",
            key.bits(),
            rsa_hybrid::fingerprint(&key.public())
        ))?;
        self.key = Some(key);
        say("#text-status", "Key ready.")
    }

    /// Takes a key from the vault.
    pub fn use_key(&mut self, key: Key) -> Done {
        get("#algorithm")?.set_value("rsa_hybrid")?;
        self.choose()?;
        self.hold(key)?;
        self.is_from_vault = true;
        Ok(())
    }

    /// Forgets a key from the vault, once that is locked.
    pub fn vault_locked(&mut self) -> Done {
        if !std::mem::take(&mut self.is_from_vault) {
            return Ok(());
        }
        self.key = None;
        get("#key-line")?.set_text("The key was forgotten when the vault was locked.")
    }

    pub fn run(&mut self) -> Done {
        let encrypts = is_encrypting()?;
        let algorithm = get("#algorithm")?.value();
        let password = take("#text-password")?;
        let text = get("#text")?.value();
        let problem = if !encrypts && text.trim().is_empty() {
            Some("Paste the encrypted text first.")
        } else if algorithm != "rsa_hybrid" && password.is_empty() {
            Some("Enter a password.")
        } else {
            None
        };
        let done = get("#text-done")?;
        if let Some(problem) = problem {
            done.hide()?;
            return fail("#text-status", problem);
        }
        let result = if encrypts {
            self.encrypt(&algorithm, &text, &password)
        } else {
            self.decrypt(&algorithm, &text, &password)
        };
        match result {
            Ok((text, status)) => {
                // Only ever text, never page markup.
                get("#text-output")?.set_text(text.as_str())?;
                done.show()?;
                say("#text-status", &status)
            }
            Err(error) => {
                done.hide()?;
                fail("#text-status", &plain(&error))
            }
        }
    }

    fn encrypt(&self, algorithm: &str, text: &str, password: &str) -> Result<(String, String), Error> {
        let output = if algorithm == "rsa_hybrid" {
            let inner = get("#inner").map_or(String::new(), |inner| inner.value());
            rsa_hybrid::encrypt_text(text, &self.key()?.public(), Algorithm::parse(&inner)?)?
        } else {
            engine::encrypt_text(
                Algorithm::parse(algorithm)?,
                text,
                password,
                BASE_PBKDF2_ITERATIONS,
            )?
        };
        let status = "Encrypted. Share the text, and send the password another way.";
        let status = if algorithm == "rsa_hybrid" {
            "Encrypted."
        } else {
            status
        };
        Ok((output, status.to_owned()))
    }

    fn decrypt(&self, algorithm: &str, text: &str, password: &str) -> Result<(String, String), Error> {
        let (found, output) = match algorithm {
            "rsa_hybrid" => {
                let Key::Pair(key) = self.key()? else {
                    return Err(Error::BadKey("this needs the private key".into()));
                };
                rsa_hybrid::decrypt_text(text, key)?
            }
            "auto" => engine::decrypt_text_auto(text, password, &[BASE_PBKDF2_ITERATIONS])?,
            one => {
                let one = Algorithm::parse(one)?;
                (
                    one,
                    engine::decrypt_text(one, text, password, BASE_PBKDF2_ITERATIONS)?,
                )
            }
        };
        Ok((output.to_string(), format!("Decrypted ({}).", found.label())))
    }

    fn key(&self) -> Result<&Key, Error> {
        self.key
            .as_ref()
            .ok_or_else(|| Error::BadKey("import or make an RSA key first".into()))
    }
}
