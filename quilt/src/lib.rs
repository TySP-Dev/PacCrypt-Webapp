//! PacCrypt as a Quilt site. The cryptography is `paccrypt-core`, the same as in the web app.

mod passwords;
mod random;

use paccrypt_core::Error;
use quilt_site::{Done, page};

/// What the page remembers while it is open.
struct PacCrypt;

#[page]
impl PacCrypt {
    fn start() -> Result<Self, quilt_site::Problem> {
        passwords::show_new()?;
        Ok(Self)
    }

    #[on(click, "#new-password")]
    #[on(input, "#length")]
    #[on(input, ".set")]
    fn new_password(&mut self) -> Done {
        passwords::show_new()
    }
}

/// What to tell the visitor about a problem.
fn plain(error: &Error) -> String {
    let text = match error {
        Error::BadPassword => "Wrong password or key, or the data was changed",
        Error::Invalid(why) | Error::BadKey(why) | Error::Unsupported(why) => why,
        Error::Locked(_) => "This is locked",
        Error::Crypto(why) => why,
    };
    let mut letters = text.chars();
    let first = letters.next().map(char::to_uppercase);
    format!(
        "{}{}.",
        first.into_iter().flatten().collect::<String>(),
        letters.as_str()
    )
}
