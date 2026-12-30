//! PacCrypt as a Quilt site. The cryptography is `paccrypt-core`, the same as in the web app.

mod arcade;
mod code;
mod files;
mod keys;
mod names;
mod passwords;
mod random;
mod share;
mod text;
mod time;
mod vault;

use arcade::Arcade;
use code::QuickCode;
use files::Files;
use keys::Maker;
use paccrypt_core::Error;
use quilt_site::{
    Done, Element, Problem, clipboard, downloads, events, files as chosen, get, page, storage, system,
};
use share::{Pickup, Sender};
use text::Text;
use time::Time;
use vault::Vault;

/// What the page remembers while it is open.
#[derive(Default)]
struct PacCrypt {
    time: Time,
    text: Text,
    keys: Maker,
    code: QuickCode,
    files: Files,
    vault: Vault,
    sender: Sender,
    pickup: Pickup,
    arcade: Arcade,
    /// Whether something waits for the next second.
    is_ticking: bool,
}

#[page]
impl PacCrypt {
    fn start() -> Result<Self, Problem> {
        passwords::show_new()?;
        let mut page = Self::default();
        page.text.choose()?;
        page.pickup.look_at_address()?;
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

    #[on(click, "#make-key")]
    fn make_key(&mut self) -> Done {
        self.keys.ask(false)
    }

    #[on(click, "#make-vault-key")]
    fn make_key_for_vault(&mut self) -> Done {
        self.vault.use_now();
        self.keys.ask(true)
    }

    #[on(may_work)]
    fn may_make_key(&mut self, number: u32, yes: bool) -> Done {
        let has_room = self.vault.takes_key();
        self.keys.answered(number, yes, &mut self.text, has_room)?;
        self.vault.use_now();
        Ok(())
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
    fn loaded(&mut self, number: u32, mut file: Result<Vec<u8>, chosen::Error>) -> Done {
        if self.files.loaded(number, &file)? {
            return Ok(());
        }
        if self.pickup.loaded(number, &mut file)?
            || self
                .sender
                .loaded(number, &mut file, &mut self.vault, &mut self.time)?
        {
            return Ok(());
        }
        self.vault.loaded(number, &mut file, &mut self.time)
    }

    #[on(downloaded)]
    fn downloaded(&mut self, number: u32, result: Result<(), downloads::Error>) -> Done {
        if self.files.saved(number, &result)?
            || self.sender.saved(number, &result)?
            || self.pickup.saved(number, &result)?
        {
            return Ok(());
        }
        self.vault.exported(number, &result)
    }

    #[on(time)]
    fn told_time(&mut self, _: u32, seconds: Option<u64>) -> Done {
        self.time.tell(seconds);
        self.pickup.told_time(&mut self.time)?;
        if seconds.is_none() {
            if self.code.is_on() {
                self.code.clear()?;
                fail(
                    "#code-error",
                    "Codes change with the time, so this needs to know it.",
                )?;
            }
            return Ok(());
        }
        self.code.show(&mut self.time)?;
        self.pickup.show_code(&mut self.time)?;
        // Shares show whether they have ended.
        self.vault.show_entries(&mut self.time)
    }

    #[on(timer)]
    fn second_passed(&mut self, _: u32) -> Done {
        self.is_ticking = false;
        self.code.show(&mut self.time)?;
        self.vault.second_passed(&mut self.time)?;
        self.pickup.show_code(&mut self.time)?;
        self.after_lock()?;
        self.tick();
        Ok(())
    }

    // The vault.

    /// Anything that no other handler takes still shows that the visitor is there.
    #[on(click, "#main")]
    #[on(input, "#main")]
    fn use_page(&mut self) {
        self.vault.use_now();
    }

    #[on(click, "#keep-password")]
    fn keep_password(&mut self) -> Done {
        self.vault.keep_password()
    }

    #[on(click, "#vault-look")]
    fn look_for_vault(&mut self) -> Done {
        self.vault.look()
    }

    #[on(click, "#vault-create")]
    #[on(submit, "#new-passphrase-again")]
    fn create_vault(&mut self) -> Done {
        self.vault.create()
    }

    #[on(click, "#vault-unlock")]
    #[on(submit, "#passphrase")]
    fn unlock_vault(&mut self) -> Done {
        self.vault.unlock()
    }

    #[on(click, "#vault-recover")]
    #[on(submit, "#recovered-passphrase-again")]
    fn recover_vault(&mut self) -> Done {
        self.vault.recover()
    }

    #[on(click, "#code-kept")]
    #[on(submit, "#code-end")]
    fn kept_code(&mut self) -> Done {
        self.vault.use_now();
        self.vault.kept_code(&mut self.time)
    }

    #[on(click, "#vault-lock")]
    fn lock_vault(&mut self) -> Done {
        self.vault.lock("Locked. The keys were wiped from memory.")?;
        self.after_lock()
    }

    #[on(stored)]
    fn stored(&mut self, number: u32, values: Result<Vec<(String, Vec<u8>)>, storage::Error>) -> Done {
        self.arcade.stored(number, &values)?;
        self.vault.stored(number, values, &mut self.time)?;
        self.after_lock()?;
        self.tick();
        Ok(())
    }

    #[on(saved)]
    fn saved(&mut self, number: u32, result: Result<(), storage::Error>) -> Done {
        self.arcade.saved(number, &result)?;
        self.vault.saved(number, result, &mut self.time)?;
        self.after_lock()
    }

    #[on(copied)]
    fn copied(&mut self, number: u32, result: Result<(), clipboard::Error>) -> Done {
        self.pickup.copied(number, &result)?;
        self.vault.copied(number, result)
    }

    #[on(input, "#vault-search")]
    fn search(&mut self) -> Done {
        self.vault.use_now();
        self.vault.show_entries(&mut self.time)
    }

    #[on(click, ".add")]
    fn add_entry(&mut self, button: Element) -> Done {
        self.vault.use_now();
        self.vault.add(button)
    }

    #[on(click, ".keep")]
    #[on(submit, ".enters")]
    fn keep_entry(&mut self, button: Element) -> Done {
        self.vault.use_now();
        self.vault.keep(button, &mut self.time)
    }

    #[on(click, ".leave")]
    fn leave_form(&mut self, button: Element) -> Done {
        self.vault.use_now();
        self.vault.close_form(button)
    }

    #[on(click, ".do")]
    fn use_entry(&mut self, button: Element) -> Done {
        self.vault.use_now();
        self.vault
            .act(button, &mut self.text, &mut self.sender, &mut self.time)
    }

    #[on(click, "#logins-fill")]
    fn fill_for_login(&mut self) -> Done {
        self.vault.use_now();
        fill("#logins-password", "#logins-status")
    }

    #[on(click, "#import-read")]
    fn read_import(&mut self) -> Done {
        self.vault.use_now();
        self.vault.read_import()
    }

    #[on(click, "#import-save")]
    fn save_import(&mut self) -> Done {
        self.vault.use_now();
        self.vault.save_import(&mut self.time)
    }

    #[on(click, "#import-cancel")]
    fn cancel_import(&mut self) -> Done {
        self.vault.use_now();
        self.vault.forget_found()
    }

    #[on(click, "#backup-export")]
    #[on(submit, "#backup-password-again")]
    fn export_backup(&mut self) -> Done {
        self.vault.use_now();
        self.vault.export(&mut self.time)
    }

    #[on(click, "#backup-restore")]
    #[on(submit, "#restore-password")]
    fn restore_backup(&mut self) -> Done {
        self.vault.use_now();
        self.vault.read_backup()
    }

    #[on(input, "#locks-after")]
    fn change_locks_after(&mut self) -> Done {
        self.vault.use_now();
        self.vault.change_locks_after(&mut self.time)
    }

    #[on(click, "#change-passphrase")]
    #[on(submit, "#next-passphrase-again")]
    fn change_passphrase(&mut self) -> Done {
        self.vault.use_now();
        self.vault.change_passphrase(&mut self.time)
    }

    // Shares.

    #[on(input, "#share-kind")]
    fn change_share_kind(&mut self) -> Done {
        self.vault.use_now();
        self.sender.change_kind()
    }

    #[on(click, "#share-detach")]
    fn detach_entry(&mut self) -> Done {
        self.vault.use_now();
        self.sender.detach()
    }

    #[on(click, "#share-generate")]
    fn fill_for_share(&mut self) -> Done {
        self.vault.use_now();
        self.sender.fill_passwords()
    }

    #[on(click, "#share-make")]
    #[on(submit, "#share-encryption")]
    fn make_share(&mut self) -> Done {
        self.vault.use_now();
        self.sender.make(&mut self.vault, &mut self.time)
    }

    #[on(click, "#share-save")]
    fn save_share(&mut self) -> Done {
        self.vault.use_now();
        self.sender.save()
    }

    #[on(click, "#share-qr")]
    fn show_share_qr(&mut self) -> Done {
        self.vault.use_now();
        self.sender.show_qr()
    }

    #[on(click, "#share-again")]
    fn make_another_share(&mut self) -> Done {
        self.vault.use_now();
        self.sender.again()
    }

    #[on(click, ".share-do")]
    fn use_share(&mut self, button: Element) -> Done {
        self.vault.use_now();
        self.vault.use_share(button, &mut self.time)
    }

    #[on(click, "#pickup-link-use")]
    #[on(submit, "#pickup-link")]
    fn use_link(&mut self) -> Done {
        self.pickup.use_link()
    }

    #[on(input, "#pickup-file")]
    fn use_share_file(&mut self) -> Done {
        self.pickup.use_file()
    }

    #[on(click, "#pickup-open")]
    #[on(submit, "#pickup-password")]
    fn open_share(&mut self) -> Done {
        self.time.may_ask();
        self.pickup.open(&mut self.time)
    }

    #[on(click, "#pickup-codes-use")]
    #[on(submit, "#pickup-release")]
    #[on(submit, "#pickup-totp")]
    fn use_share_codes(&mut self) -> Done {
        self.pickup.use_codes(&mut self.time)
    }

    #[on(click, "#pickup-decrypt-use")]
    #[on(submit, "#pickup-encryption")]
    fn decrypt_share(&mut self) -> Done {
        self.pickup.decrypt(&self.vault, &mut self.time)?;
        self.tick();
        Ok(())
    }

    #[on(click, "#pickup-show-password")]
    fn show_shared_password(&mut self) -> Done {
        self.pickup.show_password()
    }

    #[on(click, "#pickup-copy-password")]
    fn copy_shared_password(&mut self) -> Done {
        self.pickup.copy_password()
    }

    #[on(click, "#pickup-keep")]
    fn keep_shared_entry(&mut self) -> Done {
        self.vault.use_now();
        self.pickup.keep(&mut self.vault, &mut self.time)
    }

    #[on(click, ".save-shared")]
    fn save_shared_file(&mut self, button: Element) -> Done {
        self.pickup.save(button)
    }

    #[on(click, "#pickup-again")]
    fn open_another_share(&mut self) -> Done {
        self.pickup.again()
    }

    // Bit Heist.

    #[on(click, "#arcade-play")]
    #[on(click, "#arcade-again")]
    fn start_game(&mut self) -> Done {
        self.vault.use_now();
        self.arcade.start()
    }

    #[on(click, "#arcade-pause")]
    fn pause_game(&mut self) -> Done {
        self.vault.use_now();
        self.arcade.pause_or_go()
    }

    #[on(click, "#arcade-end")]
    fn end_game(&mut self) -> Done {
        self.vault.use_now();
        self.arcade.end()
    }

    #[on(click, "#arcade-keep")]
    fn keep_best(&mut self) {
        self.vault.use_now();
        self.arcade.keep_best();
    }

    #[on(click, ".steer")]
    fn steer(&mut self, button: Element) -> Done {
        self.vault.use_now();
        self.arcade.press(button)
    }

    #[on(key, "#maze")]
    fn use_key(&mut self, key: events::Key) -> Done {
        self.vault.use_now();
        self.arcade.key(&key)
    }

    #[on(pointer, "#maze")]
    fn use_pointer(&mut self, pointer: events::Pointer) -> Done {
        self.arcade.pointer(&pointer)
    }

    /// Nobody is at the controls.
    #[on(blur, "#maze")]
    fn leave_game(&mut self) -> Done {
        self.arcade.pause()
    }

    #[on(size, "#maze")]
    fn resize_game(&mut self, width: f32, _: f32) -> Done {
        self.arcade.resize(width)
    }

    #[on(frame)]
    fn next_frame(&mut self, now: f64) -> Done {
        self.arcade.frame(now)
    }

    /// Forgets what other parts of the page had from the vault, if that is locked now.
    fn after_lock(&mut self) -> Done {
        if self.vault.is_open() {
            return Ok(());
        }
        self.text.vault_locked()?;
        self.sender.vault_locked()
    }

    /// Asks to be called again in a second, if anything on the page counts them.
    fn tick(&mut self) {
        let is_counting = self.code.is_on() || self.vault.is_open() || self.pickup.has_codes();
        if is_counting && !self.is_ticking {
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
