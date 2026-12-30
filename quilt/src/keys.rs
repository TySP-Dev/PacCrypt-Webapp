//! Making RSA keys, which takes long enough that the visitor is asked first.

use paccrypt_core::rsa_hybrid;
use quilt_site::{Done, get, work};

use crate::{fail, plain, say, text::Text};

/// Where a new key goes.
#[derive(Clone, Copy)]
enum Place {
    Tools,
    Vault,
}

impl Place {
    fn status(self) -> &'static str {
        match self {
            Self::Tools => "#text-status",
            Self::Vault => "#keys-status",
        }
    }
}

/// The key that waits for the visitor's answer.
#[derive(Default)]
pub struct Maker(Option<(u32, Place)>);

impl Maker {
    pub fn ask(&mut self, is_for_vault: bool) -> Done {
        let place = if is_for_vault { Place::Vault } else { Place::Tools };
        if self.0.is_some() {
            return fail(place.status(), "A key is being made already.");
        }
        say(
            place.status(),
            "Making a key. This page doesn't answer until it is done.",
        )?;
        self.0 = Some((work::ask(), place));
        Ok(())
    }

    /// `has_room` is whether the vault still waits for a key.
    pub fn answered(&mut self, number: u32, yes: bool, text: &mut Text, has_room: bool) -> Done {
        let Some((_, place)) = self.0.take_if(|(waiting, _)| *waiting == number) else {
            return Ok(());
        };
        if !yes {
            let why = "No key was made, because this page may not work that long.";
            return fail(place.status(), why);
        }
        if matches!(place, Place::Vault) && !has_room {
            return Ok(());
        }
        let made = rsa_hybrid::generate(rsa_hybrid::KEY_BITS);
        let made = made.and_then(|key| rsa_hybrid::private_to_pem(&key).map(|pem| (key, pem)));
        let (key, pem) = match made {
            Ok(made) => made,
            Err(error) => return fail(place.status(), &plain(&error)),
        };
        match place {
            Place::Tools => {
                get("#pem")?.set_value(pem.as_str())?;
                text.made(key)
            }
            Place::Vault => {
                get("#keys-pem")?.set_value(pem.as_str())?;
                say(place.status(), "Made. Give it a name, then save it.")
            }
        }
    }
}
