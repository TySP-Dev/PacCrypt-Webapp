//! Bringing things in from other apps, and backups.

use std::collections::HashSet;

use paccrypt_core::{
    Error,
    account::{DATA_SLOTS, backup, doc, envelope},
    import::{self, Parsed},
    kdf::Argon2Params,
    stream,
};
use quilt_site::{Done, Problem, downloads, files, get};
use serde_json::{Value, json};
use zeroize::Zeroize;

use super::{
    ROOM, Secret, Vault,
    entries::{item_of, secret},
};
use crate::{fail, files::MAX_MEMORY_KIB, plain, say, time::Time};

/// Most names of what was found that the page lists.
const MOST_NAMED: usize = 50;

enum Reading {
    Import,
    Backup(Secret),
}

#[derive(Default)]
pub struct Moving {
    reading: Option<(u32, Reading)>,
    /// What was read from another app's file, until the visitor says yes.
    found: Option<Parsed>,
    exporting: Option<u32>,
}

/// Overwrites every text in something decrypted before it is dropped.
fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(several) => several.iter_mut().for_each(wipe),
        Value::Object(fields) => fields.values_mut().for_each(wipe),
        _ => {}
    }
}

fn count(number: usize, one: &str) -> String {
    format!("{number} {one}{}", if number == 1 { "" } else { "s" })
}

/// A day such as 2026-12-30, from seconds since 1970.
fn day(seconds: u64) -> String {
    let days = seconds / 86_400 + 719_468;
    let era = days / 146_097;
    let of_era = days % 146_097;
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = era * 400 + year + u64::from(month <= 2);
    format!("{year}-{month:02}-{day:02}")
}

impl Vault {
    /// Reads the file from another app that the visitor chose.
    pub fn read_import(&mut self) -> Done {
        self.forget_found()?;
        let Some(file) = get("#import-file")?.files().into_iter().next() else {
            return fail("#import-status", "Choose a file first.");
        };
        if file.size > import::MAX_FILE as u64 {
            return fail("#import-status", "That file is too big. The most is 10 MB.");
        }
        let number = files::read(file.id, 0, import::MAX_FILE as u32);
        self.moving.reading = Some((number, Reading::Import));
        say("#import-status", "Reading...")
    }

    pub fn read_backup(&mut self) -> Done {
        let Some(file) = get("#backup-file")?.files().into_iter().next() else {
            return fail("#backup-status", "Choose a .pacbackup file first.");
        };
        let password = secret("#restore-password")?;
        if password.is_empty() {
            return fail("#backup-status", "Enter the backup's password.");
        }
        if file.size > import::MAX_FILE as u64 {
            return fail("#backup-status", "That file is too big for a vault here.");
        }
        let number = files::read(file.id, 0, import::MAX_FILE as u32);
        self.moving.reading = Some((number, Reading::Backup(password)));
        say("#backup-status", "Working...")
    }

    /// Takes a file that was read, if it is for the vault.
    pub fn loaded(&mut self, number: u32, file: &mut Result<Vec<u8>, files::Error>, time: &mut Time) -> Done {
        let Some((_, reading)) = self.moving.reading.take_if(|(waits_for, _)| *waits_for == number) else {
            return Ok(());
        };
        let place = match reading {
            Reading::Import => "#import-status",
            Reading::Backup(_) => "#backup-status",
        };
        let Ok(data) = file else {
            return fail(place, "The file can't be read.");
        };
        let done = match reading {
            Reading::Import => self.look_at_import(data),
            Reading::Backup(password) => self.restore(data, &password, time),
        };
        data.zeroize();
        done?.or_else(|error| fail(place, &plain(&error)))
    }

    fn look_at_import(&mut self, data: &[u8]) -> Result<Result<(), Error>, Problem> {
        let mut found = match import::parse(data) {
            Ok(found) => found,
            Err(error) => return Ok(Err(error)),
        };
        let Some(profile) = &self.profile else {
            return Ok(Ok(()));
        };
        let (mut logins, mut codes) = (HashSet::new(), HashSet::new());
        for item in self.items("vault") {
            let id = item["id"].as_str().unwrap_or_default();
            let Ok(item) = profile.item("vault", id) else {
                continue;
            };
            let text = |field: &str| item.get(field).and_then(Value::as_str).unwrap_or_default();
            match text("type") {
                "login" => {
                    let (name, user, url) = (text("name"), text("username"), text("url"));
                    logins.insert(import::login_key(name, user, url, text("password"), text("note")));
                }
                "totp" => {
                    codes.insert(import::code_key(text("otpSecret")));
                }
                _ => {}
            }
        }
        let before = found.logins.len() + found.codes.len();
        found.logins.retain(|login| logins.insert(login.key()));
        found
            .codes
            .retain(|code| codes.insert(import::code_key(&code.secret)));
        let new = found.logins.len() + found.codes.len();

        let mut lines = vec![if new == 0 {
            "Nothing new was found.".to_owned()
        } else {
            let (logins, codes) = (found.logins.len(), found.codes.len());
            format!(
                "Found {} and {}.",
                count(logins, "login"),
                count(codes, "2FA code")
            )
        }];
        if before > new {
            lines.push(format!("Left out: {} that you already have.", before - new));
        }
        if found.other > 0 {
            lines.push(format!(
                "Left out: {} of other kinds, such as cards.",
                found.other
            ));
        }
        if !found.failed.is_empty() {
            let names = found.failed.join(", ");
            lines.push(format!(
                "Add these 2FA codes yourself, because they can't be read: {names}"
            ));
        }
        if !found.shortened.is_empty() {
            let names = found.shortened.join(", ");
            lines.push(format!("These notes are too long to keep whole: {names}"));
        }
        let logins = found.logins.iter().map(|login| (&login.name, &login.username));
        let codes = found.codes.iter().map(|code| (&code.issuer, &code.label));
        for (name, user) in logins.chain(codes).take(MOST_NAMED) {
            lines.push(format!("  {name}  {user}"));
        }
        if new > MOST_NAMED {
            lines.push(format!("  and {} more", new - MOST_NAMED));
        }
        get("#import-found")?.set_text(lines.join("\n"))?;
        get("#import-review")?.show()?;
        let save = get("#import-save")?;
        if new == 0 {
            save.hide()?
        } else {
            save.show()?
        }
        self.moving.found = Some(found);
        say("#import-status", "")?;
        Ok(Ok(()))
    }

    pub fn save_import(&mut self, time: &mut Time) -> Done {
        let Some(found) = self.moving.found.take() else {
            return Ok(());
        };
        let mut items: Vec<Value> = found.codes.iter().map(item_of).collect();
        for login in &found.logins {
            let mut item = json!({
                "type": "login",
                "name": login.name,
                "username": login.username,
                "url": login.url,
                "note": login.note.as_str(),
                "source": "import",
            });
            if !login.password.is_empty() {
                item["password"] = json!(login.password.as_str());
            }
            items.push(item);
        }
        let number = items.len();
        let others = self.seen.iter().filter(|(name, _)| *name != "vault");
        let others: usize = others.map(|(_, value)| value.len()).sum();
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        let added = profile.add_items("vault", items, now, ROOM.saturating_sub(others));
        self.forget_found()?;
        if let Err(error) = added {
            return fail("#import-status", &plain(&error));
        }
        get("#import-file")?.set_value("")?;
        self.show_entries(time)?;
        self.save()?;
        let done = "Now delete the file: anyone who opens it can read your passwords.";
        say(
            "#import-status",
            &format!("Imported {number}. Once this says it is saved: {done}"),
        )
    }

    /// Forgets what was read from another app's file.
    pub fn forget_found(&mut self) -> Done {
        self.moving.found = None;
        get("#import-found")?.set_text("")?;
        get("#import-review")?.hide()?;
        say("#import-status", "")
    }

    /// Offers everything in the vault as a file, locked with a password of its own.
    pub fn export(&mut self, time: &mut Time) -> Done {
        let Some(profile) = &self.profile else {
            return Ok(());
        };
        let password = secret("#backup-password")?;
        let again = secret("#backup-password-again")?;
        if password.chars().count() < 10 {
            return fail(
                "#backup-status",
                "Use a backup password of 10 or more characters.",
            );
        }
        if password != again {
            return fail("#backup-status", "The two passwords don't match.");
        }
        let now = time.now();
        let mut docs = profile.export_docs();
        let params = Argon2Params::PROFILE;
        let made = backup::export(
            &docs,
            &profile.binding,
            &password,
            params,
            now.unwrap_or(0) * 1000,
        );
        wipe(&mut docs);
        match made {
            Ok(data) => {
                let day = now.map_or(String::new(), |now| format!("-{}", day(now)));
                let number = downloads::save(&format!("paccrypt{day}.pacbackup"), &data);
                self.moving.exporting = Some(number);
                say("#backup-status", "Your browser asks whether to save it.")
            }
            Err(error) => fail("#backup-status", &plain(&error)),
        }
    }

    pub fn exported(&mut self, number: u32, result: &Result<(), downloads::Error>) -> Done {
        if self
            .moving
            .exporting
            .take_if(|waits_for| *waits_for == number)
            .is_none()
        {
            return Ok(());
        }
        match result {
            Ok(()) => say("#backup-status", "Backup saved. Only its password opens it."),
            Err(_) => fail("#backup-status", "The backup wasn't saved."),
        }
    }

    fn restore(
        &mut self,
        data: &[u8],
        password: &str,
        time: &mut Time,
    ) -> Result<Result<(), Error>, Problem> {
        let Some(profile) = &mut self.profile else {
            return Ok(Ok(()));
        };
        let restored = stream::parse_header(data).and_then(|header| {
            if header.params.m_kib > MAX_MEMORY_KIB {
                return Err(Error::invalid("opening it takes more memory than a page has"));
            }
            backup::import(data, password)
        });
        let mut restored = match restored {
            Ok(restored) => restored.docs,
            Err(error) => return Ok(Err(error)),
        };
        // All of it, or nothing if it doesn't fit.
        let mut all = profile.export_docs();
        let mut size = 0;
        for slot in DATA_SLOTS {
            if restored[slot].is_object() {
                doc::merge(&mut all[slot], &restored[slot]);
            }
            size += envelope::sealed_len(&all[slot]);
        }
        wipe(&mut all);
        let merged = if size > ROOM {
            Err(Error::invalid(
                "there is no room for all of that here, so nothing was restored",
            ))
        } else {
            profile.import_docs(&restored)
        };
        wipe(&mut restored);
        let changed = match merged {
            Ok(changed) => changed,
            Err(error) => return Ok(Err(error)),
        };
        get("#backup-file")?.set_value("")?;
        if changed.is_empty() {
            say("#backup-status", "There is nothing in it that you don't have.")?;
            return Ok(Ok(()));
        }
        self.latest = self.latest.max(self.newest());
        self.show_entries(time)?;
        self.save()?;
        say("#backup-status", "Restored. What you had is still here too.")?;
        Ok(Ok(()))
    }

    pub fn clear_moving(&mut self) -> Done {
        self.moving = Moving::default();
        self.forget_found()?;
        for id in [
            "#import-file",
            "#backup-file",
            "#backup-password",
            "#backup-password-again",
            "#restore-password",
        ] {
            get(id)?.set_value("")?;
        }
        say("#backup-status", "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_right() {
        for (seconds, wanted) in [
            (0, "1970-01-01"),
            (951_782_400, "2000-02-29"),
            (1_798_588_800, "2026-12-30"),
            (1_798_761_600, "2027-01-01"),
        ] {
            assert_eq!(day(seconds), wanted);
        }
    }
}
