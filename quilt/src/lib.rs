//! PacCrypt as a Quilt site. The cryptography is `paccrypt-core`, the same as in the web app.

mod code;
mod files;
mod names;
mod passwords;
mod random;
mod text;
mod time;

use code::QuickCode;
use files::Files;
use paccrypt_core::Error;
use quilt_site::{Done, Element, Problem, downloads, files as chosen, get, page, system};
use text::Text;
use time::Time;

/// What the page remembers while it is open.
#[derive(Default)]
struct PacCrypt {
    time: Time,
    text: Text,
    code: QuickCode,
    files: Files,
    /// Whether something waits for the next second.
    is_ticking: bool,
}

#[page]
impl PacCrypt {
    fn start() -> Result<Self, Problem> {
        passwords::show_new()?;
        let page = Self::default();
        page.text.choose()?;
        Ok(page)
    }

    #[on(click, "#new-password")]
    #[on(input, "#length")]
    #[on(input, ".set")]
    fn new_password(&mut self) -> Done {
        passwords::show_new()
    }

    #[on(input, "#mode")]
    fn change_mode(&mut self) -> Done {
        self.text.change_mode()
    }

    #[on(input, "#algorithm")]
    fn change_algorithm(&mut self) -> Done {
        self.text.choose()
    }

    #[on(click, "#import-key")]
    fn import_key(&mut self) -> Done {
        self.text.import()
    }

    #[on(click, "#text-fill")]
    fn fill_for_text(&mut self) -> Done {
        fill("#text-password", "#text-status")
    }

    #[on(click, "#text-run")]
    #[on(submit, "#text-password")]
    fn run_text(&mut self) -> Done {
        self.text.run()
    }

    #[on(click, "#code-start")]
    #[on(submit, "#code-secret")]
    fn open_code(&mut self) -> Done {
        self.code.open(&mut self.time)?;
        self.tick();
        Ok(())
    }

    #[on(click, "#code-clear")]
    fn clear_code(&mut self) -> Done {
        self.code.clear()
    }

    #[on(input, "#files-mode")]
    fn change_files_mode(&mut self) -> Done {
        self.files.change_mode()
    }

    #[on(click, "#files-fill")]
    fn fill_for_files(&mut self) -> Done {
        fill("#files-password", "#files-status")
    }

    #[on(click, "#files-run")]
    #[on(submit, "#files-password")]
    fn run_files(&mut self) -> Done {
        self.files.start()
    }

    #[on(click, ".save-file")]
    fn save_file(&mut self, button: Element) -> Done {
        self.files.save(button)
    }

    #[on(loaded)]
    fn loaded(&mut self, number: u32, file: Result<Vec<u8>, chosen::Error>) -> Done {
        self.files.loaded(number, &file)?;
        Ok(())
    }

    #[on(downloaded)]
    fn downloaded(&mut self, number: u32, result: Result<(), downloads::Error>) -> Done {
        self.files.saved(number, &result)?;
        Ok(())
    }

    #[on(time)]
    fn told_time(&mut self, _: u32, seconds: Option<u64>) -> Done {
        self.time.tell(seconds);
        if seconds.is_none() {
            self.code.clear()?;
            return fail(
                "#code-error",
                "Codes change with the time, so this needs to know it.",
            );
        }
        self.code.show(&mut self.time)
    }

    #[on(timer)]
    fn second_passed(&mut self, _: u32) -> Done {
        self.is_ticking = false;
        self.code.show(&mut self.time)?;
        self.tick();
        Ok(())
    }

    /// Asks to be called again in a second, if anything on the page counts them.
    fn tick(&mut self) {
        if self.code.is_on() && !self.is_ticking {
            self.is_ticking = true;
            system::set_timer(1.0);
        }
    }
}

/// Shows a message where one belongs, or hides that place if there is none.
fn say(id: &str, message: &str) -> Done {
    let place = get(id)?;
    place.set_class("bad", false)?;
    place.set_text(message)?;
    if message.is_empty() {
        place.hide()
    } else {
        place.show()
    }
}

/// The same for something that didn't work.
fn fail(id: &str, message: &str) -> Done {
    say(id, message)?;
    get(id)?.set_class("bad", true)
}

/// Puts the generator's password in a control.
fn fill(control: &str, status: &str) -> Done {
    get(control)?.set_value(get("#password")?.text())?;
    say(
        status,
        "This is the password from the generator. Copy it too: without it, nobody can open this again.",
    )
}

/// Empties a control that holds a secret, and returns what was in it.
fn take(id: &str) -> Result<String, Problem> {
    let control = get(id)?;
    let value = control.value();
    control.set_value("")?;
    Ok(value)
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
    let first = letters.next().into_iter().flat_map(char::to_uppercase);
    let first: String = first.collect();
    format!("{first}{}.", letters.as_str())
}
