//! Opening a share: the link or file, the pickup password, the codes, the encryption password.
//! Nothing of it is stored, unless the visitor saves an entry in their vault.

use paccrypt_core::{
    Error, bundle,
    item::Shared,
    pacshare::{self, Opened},
};
use quilt_site::{Done, Element, Problem, address, clipboard, downloads, files, get};
use zeroize::Zeroizing;

use super::{Secret, about, file_row, lines};
use crate::{
    code::spaced,
    fail,
    files::{MAX_FILE, MAX_MEMORY_KIB},
    names, plain, say, take,
    time::{Time, day},
    vault::Vault,
};

const STATUS: &str = "#pickup-status";
const STEPS: [&str; 5] = [
    "#pickup-source",
    "#pickup-password-step",
    "#pickup-codes",
    "#pickup-decrypt",
    "#pickup-done",
];

/// What the page does once it knows the time.
enum Waiting {
    Open(Secret),
    Codes,
}

struct Shown {
    row: Element,
    name: String,
    data: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
pub struct Pickup {
    reading: Option<u32>,
    data: Vec<u8>,
    opened: Option<Opened>,
    waiting: Option<Waiting>,
    release: Secret,
    files: Vec<Shown>,
    item: Option<Shared>,
    saving: Option<(u32, Element)>,
    copying: Option<u32>,
}

fn show_step(shown: &str) -> Done {
    for step in STEPS {
        let part = get(step)?;
        if step == shown { part.show()? } else { part.hide()? }
    }
    let again = get("#pickup-again")?;
    if shown == STEPS[0] {
        again.hide()
    } else {
        again.show()
    }
}

/// The share in a link, or in what follows its `#`.
fn from_link(link: &str) -> Option<&str> {
    let link = link.trim();
    let text = link.rsplit_once('#').map_or(link, |(_, text)| text);
    text.starts_with(pacshare::LINK_PREFIX).then_some(text)
}

impl Pickup {
    /// Goes straight to the share that the page's own address holds, if there is one.
    pub fn look_at_address(&mut self) -> Done {
        let address = address::read();
        let Some(text) = from_link(&address) else {
            return Ok(());
        };
        get("#share")?.show()?;
        self.take_text(text)?;
        if self.data.is_empty() {
            return Ok(());
        }
        // The page starts further up, with making a share.
        get("#pickup-password")?.focus()
    }

    pub fn use_link(&mut self) -> Done {
        let link = get("#pickup-link")?.value();
        match from_link(&link) {
            Some(text) => self.take_text(text),
            None if link.contains("#ps2.") => fail(
                STATUS,
                "That share is on a PacCrypt server, which this page can't reach. Open the link in a web browser, or ask for the .pacshare file.",
            ),
            None => fail(
                STATUS,
                "Paste the whole link or text (it has ps1. in it), or choose a .pacshare file.",
            ),
        }
    }

    fn take_text(&mut self, text: &str) -> Done {
        match pacshare::from_link_fragment(text) {
            Ok(data) => self.take_data(data),
            Err(_) => fail(STATUS, "The link is damaged, or a part of it is missing."),
        }
    }

    fn take_data(&mut self, data: Vec<u8>) -> Done {
        if !pacshare::is_pacshare(&data) {
            return fail(STATUS, "This isn't a PacShare.");
        }
        self.data = data;
        say(STATUS, "")?;
        show_step("#pickup-password-step")
    }

    pub fn use_file(&mut self) -> Done {
        let Some(file) = get("#pickup-file")?.files().into_iter().next() else {
            return Ok(());
        };
        if file.size > MAX_FILE as u64 {
            return fail(
                STATUS,
                "That share is over 16 MB, which is too large here. The web app can open it.",
            );
        }
        self.reading = Some(files::read(file.id, 0, MAX_FILE as u32));
        Ok(())
    }

    /// Takes a file that was read. Returns false if it isn't for this.
    pub fn loaded(&mut self, number: u32, file: &mut Result<Vec<u8>, files::Error>) -> Result<bool, Problem> {
        if self.reading.take_if(|waits_for| *waits_for == number).is_none() {
            return Ok(false);
        }
        match file {
            Ok(data) => self.take_data(std::mem::take(data))?,
            Err(_) => fail(STATUS, "The file can't be read.")?,
        }
        Ok(true)
    }

    pub fn open(&mut self, time: &mut Time) -> Done {
        let password = Zeroizing::new(take("#pickup-password")?);
        self.open_with(password, time)
    }

    fn open_with(&mut self, password: Secret, time: &mut Time) -> Done {
        // Someone else's share can't ask for all of the page's memory.
        let memory = self.data.get(5..9).and_then(|size| size.try_into().ok());
        if u32::from_be_bytes(memory.unwrap_or_default()) > MAX_MEMORY_KIB {
            return fail(STATUS, "Opening it takes more memory than a page has.");
        }
        let opened = match pacshare::open_meta(&self.data, &password) {
            Ok(opened) => opened,
            Err(Error::BadPassword) => return fail(STATUS, "That pickup password didn't work."),
            Err(error) => return fail(STATUS, &plain(&error)),
        };
        let meta = &opened.meta;
        if meta.kdf.m > MAX_MEMORY_KIB {
            return fail(STATUS, "Opening it takes more memory than a page has.");
        }
        if meta.expires > 0 {
            let Some(now) = time.now() else {
                self.waiting = Some(Waiting::Open(password));
                return say(
                    STATUS,
                    "This share has an end, so the page needs to know the time.",
                );
            };
            if now * 1000 > meta.expires {
                let ended = day(meta.expires / 1000);
                return fail(
                    STATUS,
                    &format!("This share ended on {ended}. Ask the sender for a new one."),
                );
            }
        }
        get("#pickup-about")?.set_text(about(&meta.kind, &meta.name))?;
        let end = match meta.expires {
            0 => String::new(),
            ends => format!(", ends {}", day(ends / 1000)),
        };
        let size = names::size(meta.size as usize);
        get("#pickup-details")?.set_text(format!(
            "{size}, from {}, share {}{end}",
            if meta.sender.is_empty() {
                "someone"
            } else {
                &meta.sender
            },
            meta.share_id,
        ))?;
        say("#pickup-note", &meta.note)?;
        get("#pickup-label")?.show()?;
        for (id, is_shown) in [
            ("#pickup-release-row", meta.release),
            ("#pickup-totp-row", meta.totp),
        ] {
            let part = get(id)?;
            if is_shown { part.show()? } else { part.hide()? }
        }
        let next = if meta.release || meta.totp {
            "#pickup-codes"
        } else {
            "#pickup-decrypt"
        };
        self.opened = Some(opened);
        say(STATUS, "")?;
        show_step(next)
    }

    /// Checks the codes, as far as that can be done before the last password.
    pub fn use_codes(&mut self, time: &mut Time) -> Done {
        let Some(opened) = &self.opened else {
            return Ok(());
        };
        let mut release = Secret::default();
        if opened.meta.release {
            let typed = Zeroizing::new(get("#pickup-release")?.value());
            match pacshare::normalize_release_code(&typed) {
                Ok(code) => release = code,
                Err(_) => return fail(STATUS, "A release code has 10 characters, like K7P2Q-X9MDA."),
            }
        }
        if opened.meta.totp {
            time.may_ask();
            let Some(now) = time.now() else {
                self.waiting = Some(Waiting::Codes);
                return say(STATUS, "Checking the authenticator code needs the time.");
            };
            if !opened.check_totp(&take("#pickup-totp")?, now) {
                return fail(
                    STATUS,
                    "That authenticator code is wrong or too old. Ask for the current one.",
                );
            }
        }
        self.release = release;
        get("#pickup-release")?.set_value("")?;
        say(STATUS, "")?;
        show_step("#pickup-decrypt")
    }

    /// Goes on with what waited for the time. The visitor may have said no to that.
    pub fn told_time(&mut self, time: &mut Time) -> Done {
        let Some(waiting) = self.waiting.take() else {
            return Ok(());
        };
        if time.now().is_none() {
            return fail(
                STATUS,
                "Without the time this page can't tell whether the share has ended, so it stays closed.",
            );
        }
        match waiting {
            Waiting::Open(password) => self.open_with(password, time),
            Waiting::Codes => self.use_codes(time),
        }
    }

    pub fn decrypt(&mut self, vault: &Vault, time: &mut Time) -> Done {
        let Some(opened) = &self.opened else {
            return Ok(());
        };
        let password = Zeroizing::new(take("#pickup-encryption")?);
        let release = opened.meta.release.then_some(self.release.as_str());
        let mut data = match opened.decrypt(&self.data, &password, release) {
            Ok(data) => data,
            Err(Error::BadPassword) => {
                let problem = "That didn't work. Check the encryption password";
                let and = if opened.meta.release {
                    ", and the release code"
                } else {
                    ""
                };
                return fail(STATUS, &format!("{problem}{and}."));
            }
            Err(error) => return fail(STATUS, &plain(&error)),
        };
        let kind = opened.meta.kind.as_str();
        let name = names::safe(&opened.meta.name, "");
        let done = match kind {
            "text" => self.show_text(&data),
            "item" | "code" => match Shared::parse(&data) {
                Ok(item) if item.kind() == kind => self.show_item(item, vault, time),
                Ok(_) => return fail(STATUS, "This shared entry is damaged."),
                Err(error) => return fail(STATUS, &plain(&error)),
            },
            "files" => match bundle::index(&data, data.len() as u64) {
                Ok((mut at, files)) => {
                    let list = get("#pickup-files")?;
                    for file in files {
                        let end = at + file.size as usize;
                        let part = Zeroizing::new(data[at..end].to_vec());
                        at = end;
                        let name = names::safe(&file.name, "");
                        let row = file_row(list, &name, part.len())?;
                        self.files.push(Shown {
                            row,
                            name,
                            data: part,
                        });
                    }
                    Ok(())
                }
                Err(error) => return fail(STATUS, &plain(&error)),
            },
            _ => {
                let row = file_row(get("#pickup-files")?, &name, data.len())?;
                let data = Zeroizing::new(std::mem::take(&mut *data));
                self.files.push(Shown { row, name, data });
                Ok(())
            }
        };
        done?;
        // What is left of it isn't needed any more.
        self.data = Vec::new();
        self.release = Secret::default();
        say(STATUS, "Opened. Nothing of it is stored here.")?;
        show_step("#pickup-done")
    }

    fn show_text(&self, data: &[u8]) -> Done {
        // Only ever text, never page markup.
        let text = String::from_utf8_lossy(data);
        get("#pickup-text")?.set_text(&text)?;
        get("#pickup-message")?.show()
    }

    fn show_item(&mut self, item: Shared, vault: &Vault, time: &mut Time) -> Done {
        get("#pickup-item-text")?.set_text(lines(&item.view()))?;
        for (id, is_shown) in [
            ("#pickup-copy-password", item.password().is_some()),
            ("#pickup-show-password", item.password().is_some()),
            ("#pickup-item-code", item.timed().is_some()),
            ("#pickup-keep", item.kind() == "item"),
        ] {
            let part = get(id)?;
            if is_shown { part.show()? } else { part.hide()? }
        }
        if !vault.is_open() {
            say("#pickup-item-status", "Open your vault to save this there.")?;
        }
        get("#pickup-item")?.show()?;
        self.item = Some(item);
        time.may_ask();
        self.show_code(time)
    }

    pub fn has_codes(&self) -> bool {
        self.item.as_ref().is_some_and(|item| item.timed().is_some())
    }

    /// Shows the shared 2FA code of this moment.
    pub fn show_code(&self, time: &mut Time) -> Done {
        let Some(timed) = self.item.as_ref().and_then(Shared::timed) else {
            return Ok(());
        };
        let place = get("#pickup-code")?;
        let left = get("#pickup-code-left")?;
        let Some(now) = time.now() else {
            return left.set_text("needs the time");
        };
        match timed.code(now).map_err(|error| Problem::new(plain(&error)))? {
            Some(code) => {
                place.set_text(spaced(&code))?;
                let ends = (timed.end - now).div_ceil(60);
                left.set_text(format!(
                    "new code in {}s, ends in {ends} min",
                    timed.period - now % timed.period
                ))
            }
            None => {
                place.set_text("--- ---")?;
                left.set_text("the time for these codes is over")
            }
        }
    }

    pub fn show_password(&self) -> Done {
        let place = get("#pickup-item-password")?;
        let button = get("#pickup-show-password")?;
        if !place.is_on("hidden") {
            place.set_text("")?;
            button.set_text("Show password")?;
            return place.hide();
        }
        let password = self.item.as_ref().and_then(Shared::password);
        place.set_text(password.unwrap_or_default())?;
        button.set_text("Hide password")?;
        place.show()
    }

    pub fn copy_password(&mut self) -> Done {
        if let Some(password) = self.item.as_ref().and_then(Shared::password) {
            self.copying = Some(clipboard::write(password));
        }
        Ok(())
    }

    pub fn copied(&mut self, number: u32, result: &Result<(), clipboard::Error>) -> Done {
        if self.copying.take_if(|waits_for| *waits_for == number).is_none() {
            return Ok(());
        }
        match result {
            Ok(()) => say("#pickup-item-status", "Copied."),
            Err(_) => fail("#pickup-item-status", "It wasn't copied."),
        }
    }

    /// Saves a shared entry in the visitor's own vault.
    pub fn keep(&mut self, vault: &mut Vault, time: &mut Time) -> Done {
        let Some(item) = &self.item else {
            return Ok(());
        };
        if !vault.is_open() {
            return fail(
                "#pickup-item-status",
                "Open your vault first, then come back here.",
            );
        }
        match item.to_vault() {
            Ok(entry) => {
                vault.record_share(entry, None, time)?;
                get("#pickup-keep")?.hide()?;
                say("#pickup-item-status", "It is in your vault now.")
            }
            Err(error) => fail("#pickup-item-status", &plain(&error)),
        }
    }

    pub fn save(&mut self, button: Element) -> Done {
        let row = button.around(".job");
        if let Some(file) = self.files.iter().find(|file| Some(file.row) == row) {
            self.saving = Some((downloads::save(&file.name, &file.data), file.row));
        }
        Ok(())
    }

    /// Hears what came of saving. Returns false if it isn't for this.
    pub fn saved(&mut self, number: u32, result: &Result<(), downloads::Error>) -> Result<bool, Problem> {
        let Some((_, row)) = self.saving.take_if(|(waits_for, _)| *waits_for == number) else {
            return Ok(false);
        };
        let text = if result.is_ok() { "saved" } else { "not saved" };
        row.children()[1].set_text(text)?;
        Ok(true)
    }

    /// Forgets the share.
    pub fn again(&mut self) -> Done {
        *self = Self::default();
        for id in [
            "#pickup-link",
            "#pickup-file",
            "#pickup-password",
            "#pickup-release",
            "#pickup-totp",
            "#pickup-encryption",
        ] {
            get(id)?.set_value("")?;
        }
        for id in [
            "#pickup-text",
            "#pickup-item-text",
            "#pickup-item-password",
            "#pickup-about",
            "#pickup-details",
        ] {
            get(id)?.set_text("")?;
        }
        for id in [
            "#pickup-label",
            "#pickup-message",
            "#pickup-item",
            "#pickup-item-password",
        ] {
            get(id)?.hide()?;
        }
        get("#pickup-show-password")?.set_text("Show password")?;
        get("#pickup-files")?.clear()?;
        for id in ["#pickup-note", "#pickup-item-status", STATUS] {
            say(id, "")?;
        }
        show_step("#pickup-source")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_share_in_a_link() {
        for link in [
            "ps1.abc",
            " https://x.test/#ps1.abc ",
            "quilt://k/#ps1.abc",
            "#ps1.abc",
        ] {
            assert_eq!(from_link(link), Some("ps1.abc"));
        }
        for link in ["", "https://x.test/#ps2.abc", "quilt://k/#texts", "ps1"] {
            assert_eq!(from_link(link), None);
        }
    }
}
