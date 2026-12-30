//! The password generator.

use paccrypt_core::password::{self, PasswordOptions};
use quilt_site::{Done, Problem, get};

/// The classes of the strength bar, from weak to strong, with the bits that each needs.
const LEVELS: [(&str, f64); 4] = [("one", 0.0), ("two", 45.0), ("three", 70.0), ("four", 100.0)];

/// What the visitor chose.
fn options() -> Result<PasswordOptions, Problem> {
    let is_on = |id| Ok::<_, Problem>(get(id)?.is_checked());
    Ok(PasswordOptions {
        length: get("#length")?.value().parse().unwrap_or(20),
        lower: is_on("#lower")?,
        upper: is_on("#upper")?,
        digits: is_on("#digits")?,
        symbols: is_on("#symbols")?,
        exclude_ambiguous: is_on("#clear")?,
        exclude: String::new(),
    })
}

/// Makes a password and shows it.
pub fn show_new() -> Done {
    let options = options()?;
    let made = password::generate(&options);
    let bits = made.as_ref().map_or(0.0, |_| password::entropy_bits(&options));
    get("#length-shown")?.set_text(options.length)?;
    get("#bits")?.set_text(format!("~ {bits:.0} bits"))?;
    let strength = get("#strength")?;
    let level = LEVELS
        .iter()
        .rev()
        .find(|(_, needed)| bits > 0.0 && bits >= *needed);
    for (class, _) in LEVELS {
        strength.set_class(class, level.is_some_and(|(found, _)| *found == class))?;
    }
    let error = get("#password-error")?;
    match &made {
        Ok(password) => {
            get("#password")?.set_text(password.as_str())?;
            error.hide()
        }
        Err(problem) => {
            get("#password")?.set_text("")?;
            error.set_text(crate::plain(problem))?;
            error.show()
        }
    }
}
