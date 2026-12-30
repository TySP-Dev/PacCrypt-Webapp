//! PacShare: something encrypted for one person, with two passwords and a release code that is
//! given out last.

mod pickup;

use paccrypt_core::{
    Algorithm, bundle,
    item::Shared,
    kdf::Argon2Params,
    pacshare::{self, MAX_PAYLOAD, Options},
    password::{self, PasswordOptions},
    qr,
};
use quilt_site::{Done, Element, Problem, address, downloads, files, get};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    fail,
    files::MAX_FILE,
    plain, say,
    time::Time,
    vault::{Vault, show_qr},
};
pub use pickup::Pickup;

/// The most that can follow the `#` of a Quilt address.
const MAX_PLACE: usize = 1024;
/// The most that the web app puts in a link. Longer shares are files.
const MAX_LINK: usize = 6 * 1024;
/// The longest link that a QR code is easy to scan for.
const MAX_QR: usize = 1500;
/// What a share can add to what is in it: its label, the names of its files, and tags.
const MAX_ADDED: usize = 400 * 1024;
const DAY: u64 = 86_400;

type Secret = Zeroizing<String>;

/// An entry of the vault that the visitor is sharing.
struct Attached {
    id: String,
    is_code: bool,
}

struct Making {
    /// The files that are still to be read, and those that were.
    waiting: std::vec::IntoIter<files::File>,
    now: Option<(u32, files::File)>,
    read: Vec<(String, Zeroizing<Vec<u8>>)>,
    pickup: Secret,
    encryption: Secret,
}

struct Made {
    name: String,
    data: Vec<u8>,
    link: String,
}

#[derive(Default)]
pub struct Sender {
    attached: Option<Attached>,
    making: Option<Making>,
    made: Option<Made>,
    saving: Option<u32>,
}

fn count(files: usize) -> String {
    format!("{files} file{}", if files == 1 { "" } else { "s" })
}

/// Shows the controls for what is being shared.
pub fn choose_kind(attached: bool) -> Done {
    let is_text = get("#share-kind")?.value() == "text";
    for (id, is_shown) in [
        ("#share-kinds", !attached),
        ("#share-entry", attached),
        ("#share-files", !attached && !is_text),
        ("#share-text-row", !attached && is_text),
    ] {
        let part = get(id)?;
        if is_shown { part.show()? } else { part.hide()? }
    }
    Ok(())
}

impl Sender {
    /// Shares an entry of the vault next.
    pub fn attach(&mut self, id: String, name: &str, is_code: bool) -> Done {
        get("#share-entry-name")?.set_text(name)?;
        let minutes = get("#share-minutes-row")?;
        let expiry = get("#share-expiry-row")?;
        if is_code {
            minutes.show()?;
            // The codes themselves are the end of it.
            expiry.hide()?;
        } else {
            minutes.hide()?;
            expiry.show()?;
        }
        self.attached = Some(Attached { id, is_code });
        choose_kind(true)?;
        self.again()?;
        get("#share")?.show()
    }

    pub fn detach(&mut self) -> Done {
        self.attached = None;
        get("#share-entry-name")?.set_text("")?;
        get("#share-minutes-row")?.hide()?;
        get("#share-expiry-row")?.show()?;
        choose_kind(false)
    }

    pub fn change_kind(&self) -> Done {
        choose_kind(self.attached.is_some())
    }

    /// Makes up both passwords.
    pub fn fill_passwords(&self) -> Done {
        let options = PasswordOptions {
            length: 16,
            lower: true,
            upper: true,
            digits: true,
            symbols: false,
            exclude_ambiguous: true,
            exclude: String::new(),
        };
        for id in ["#share-pickup", "#share-encryption"] {
            let password = password::generate(&options).map_err(|error| Problem::new(plain(&error)))?;
            get(id)?.set_value(password.as_str())?;
        }
        say(
            "#share-status",
            "Both passwords are made up. You can copy them once the share is made.",
        )
    }

    pub fn make(&mut self, vault: &mut Vault, time: &mut Time) -> Done {
        let place = "#share-status";
        if self.making.is_some() {
            return Ok(());
        }
        if !vault.is_open() {
            return fail(
                place,
                "Open your vault first. The release code is kept there, and only there.",
            );
        }
        let pickup = Zeroizing::new(get("#share-pickup")?.value());
        let encryption = Zeroizing::new(get("#share-encryption")?.value());
        if pickup.chars().count() < 6 || encryption.chars().count() < 8 {
            return fail(
                place,
                "Use a pickup password of 6 or more characters and an encryption password of 8 or more.",
            );
        }
        if pickup == encryption {
            return fail(
                place,
                "Use two different passwords: the pickup password only opens the label.",
            );
        }
        let is_files = self.attached.is_none() && get("#share-kind")?.value() == "files";
        let chosen = if is_files {
            get("#share-chosen")?.files()
        } else {
            Vec::new()
        };
        if is_files && chosen.is_empty() {
            return fail(place, "Choose a file to share.");
        }
        if chosen.len() > bundle::MAX_FILES {
            return fail(place, "A share holds up to 100 files.");
        }
        let size = chosen
            .iter()
            .fold(0_u64, |sum, file| sum.saturating_add(file.size));
        if size > (MAX_FILE - MAX_ADDED) as u64 {
            return fail(place, "That is too much: a share holds up to 16 MB here.");
        }
        self.making = Some(Making {
            waiting: chosen.into_iter(),
            now: None,
            read: Vec::new(),
            pickup,
            encryption,
        });
        say(place, "Encrypting...")?;
        self.next(vault, time)
    }

    /// Reads the next file, or makes the share.
    fn next(&mut self, vault: &mut Vault, time: &mut Time) -> Done {
        let Some(making) = &mut self.making else {
            return Ok(());
        };
        if let Some(file) = making.waiting.next() {
            let number = files::read(file.id, 0, MAX_FILE as u32);
            making.now = Some((number, file));
            return Ok(());
        }
        let Some(making) = self.making.take() else {
            return Ok(());
        };
        match self.build(making, vault, time)? {
            Ok(()) => Ok(()),
            Err(problem) => fail("#share-status", &problem),
        }
    }

    /// Takes a file that was read. Returns false if it isn't for this.
    pub fn loaded(
        &mut self,
        number: u32,
        file: &mut Result<Vec<u8>, files::Error>,
        vault: &mut Vault,
        time: &mut Time,
    ) -> Result<bool, Problem> {
        let Some(making) = &mut self.making else {
            return Ok(false);
        };
        let Some((_, wanted)) = making.now.take_if(|(waits_for, _)| *waits_for == number) else {
            return Ok(false);
        };
        match file {
            Ok(data) if data.len() as u64 == wanted.size => {
                making
                    .read
                    .push((wanted.name, Zeroizing::new(std::mem::take(data))));
                self.next(vault, time)?;
            }
            _ => {
                self.making = None;
                fail("#share-status", &format!("{} can't be read.", wanted.name))?;
            }
        }
        Ok(true)
    }

    fn build(
        &mut self,
        making: Making,
        vault: &mut Vault,
        time: &mut Time,
    ) -> Result<Result<(), String>, Problem> {
        let now = time.now();
        let is_code = self.attached.as_ref().is_some_and(|attached| attached.is_code);
        let days: u64 = get("#share-expiry")?.value().parse().unwrap_or(0);
        if (days > 0 || is_code) && now.is_none() {
            return Ok(Err(
                "This page doesn't know the time, which a share that ends needs. Allow that and try again, or choose that it never ends.".to_owned(),
            ));
        }
        let mut expires = if days > 0 {
            now.unwrap_or(0) + days * DAY
        } else {
            0
        };
        let mut entry = None;
        let mut made = Zeroizing::new(Vec::new());
        let (kind, name, mime) = if let Some(attached) = &self.attached {
            let minutes: u64 = get("#share-minutes")?.value().parse().unwrap_or(30);
            let shared = match vault.shared(&attached.id, minutes, now) {
                Ok(shared) => shared,
                Err(error) => return Ok(Err(plain(&error))),
            };
            match shared.to_bytes() {
                Ok(bytes) => made = bytes,
                Err(error) => return Ok(Err(plain(&error))),
            }
            if let Some(timed) = shared.timed() {
                expires = timed.end;
            }
            // The pickup password alone shows this, so it doesn't say whose it is.
            let name = match &shared {
                Shared::Login { .. } => "Login",
                Shared::Wifi { .. } => "Wi-Fi network",
                Shared::Code { .. } => "2FA code",
            };
            entry = Some(get("#share-entry-name")?.text());
            (shared.kind(), name.to_owned(), "application/json")
        } else if let [(name, data)] = making.read.as_slice() {
            made.extend_from_slice(data);
            ("file", name.clone(), "")
        } else if !making.read.is_empty() {
            let entries = making.read.iter().map(|(name, data)| bundle::Entry {
                name: name.clone(),
                mime: String::new(),
                size: data.len() as u64,
            });
            match bundle::head(entries.collect()) {
                Ok(head) => made.extend(head),
                Err(error) => return Ok(Err(plain(&error))),
            }
            for (_, data) in &making.read {
                made.extend_from_slice(data);
            }
            ("files", count(making.read.len()), "")
        } else {
            made.extend(get("#share-text")?.value().into_bytes());
            if made.is_empty() {
                return Ok(Err("Write the message to share.".to_owned()));
            }
            ("text", "message.txt".to_owned(), "text/plain")
        };
        let has_release = get("#share-release")?.is_checked();
        let share = pacshare::create(
            &made,
            &Options {
                kind,
                name: &name,
                mime,
                note: &get("#share-note")?.value(),
                sender: "A PacCrypt user",
                pickup_password: &making.pickup,
                encryption_password: &making.encryption,
                release: has_release,
                totp: get("#share-totp")?.is_checked(),
                expires: expires * 1000,
                alg: Algorithm::Xchacha,
                params: Argon2Params::SHARE,
                now: now.unwrap_or(0) * 1000,
            },
        );
        let share = match share {
            Ok(share) => share,
            Err(error) => return Ok(Err(plain(&error))),
        };
        let text = pacshare::to_link_fragment(&share.bytes);
        let link = if text.len() <= MAX_PLACE {
            let here = address::read();
            let page = here.split(['?', '#']).next().unwrap_or_default();
            format!("{page}#{text}")
        } else if text.len() <= MAX_LINK {
            text
        } else {
            String::new()
        };
        if is_code && link.is_empty() {
            return Ok(Err("That is too long. Choose less time.".to_owned()));
        }
        let typed = get("#share-label")?.value();
        let label = match (typed.trim(), entry) {
            ("", Some(entry)) => entry,
            ("", None) if kind == "text" => "Message".to_owned(),
            ("", None) => name.clone(),
            (typed, _) => typed.to_owned(),
        };
        let label: String = label.chars().take(80).collect();
        let id = &share.share_id;
        let record = json!({
            "type": "share",
            "shareId": id,
            "label": label,
            "kind": kind,
            "name": name.chars().take(200).collect::<String>(),
            "size": made.len(),
            "bytes": share.bytes.len(),
            "expires": expires * 1000,
            "status": if has_release { "waiting" } else { "open" },
            "release": has_release,
            "totp": share.totp_secret.is_some(),
            "delivery": if link.is_empty() { "file" } else { "link" },
            "releaseCode": share.release_code.as_deref().map(String::as_str),
            "otpSecret": share.totp_secret.as_deref().map(String::as_str),
        });
        let passwords = get("#share-keep")?.is_checked().then(|| {
            let name: String = format!("PacShare {id} · {label}").chars().take(80).collect();
            json!({
                "type": "login",
                "source": "pacshare",
                "shareId": id,
                "name": name,
                "username": "",
                "url": "",
                "note": "",
                "expires": expires * 1000,
                "pickupPassword": making.pickup.as_str(),
                "password": making.encryption.as_str(),
            })
        });
        vault.record_share(record, passwords, time)?;
        self.show(
            Made {
                name: format!("{id}.pacshare"),
                data: share.bytes,
                link,
            },
            id,
            &making,
        )?;
        Ok(Ok(()))
    }

    fn show(&mut self, made: Made, id: &str, making: &Making) -> Done {
        get("#share-made-title")?.set_text(format!("Share {id} is ready"))?;
        let has_link = !made.link.is_empty();
        get("#share-link")?.set_text(&made.link)?;
        for id in ["#share-link", "#share-link-buttons"] {
            let part = get(id)?;
            if has_link { part.show()? } else { part.hide()? }
        }
        let qr = get("#share-qr")?;
        if has_link && made.link.len() <= MAX_QR {
            qr.show()?
        } else {
            qr.hide()?
        }
        get("#share-how")?.set_text(if made.link.starts_with("ps1.") {
            "Send this text or the file. Whoever gets it pastes it under Open a share, here or in the web app."
        } else if has_link {
            "Send this link or the file. The link has everything in it, encrypted, and no password. It opens this page in Quilt, and it can be pasted under Open a share in the web app."
        } else {
            "It is too long for a link, so save the file and send that."
        })?;
        get("#share-made-pickup")?.set_text(making.pickup.as_str())?;
        get("#share-made-encryption")?.set_text(making.encryption.as_str())?;
        self.made = Some(made);
        self.detach()?;
        for id in [
            "#share-text",
            "#share-pickup",
            "#share-encryption",
            "#share-note",
            "#share-label",
        ] {
            get(id)?.set_value("")?;
        }
        get("#share-chosen")?.set_value("")?;
        say("#share-status", "")?;
        say("#share-made-status", "")?;
        get("#share-form")?.hide()?;
        get("#share-made")?.show()
    }

    pub fn save(&mut self) -> Done {
        if let Some(made) = &self.made {
            self.saving = Some(downloads::save(&made.name, &made.data));
        }
        Ok(())
    }

    /// Hears what came of saving. Returns false if it isn't for this.
    pub fn saved(&mut self, number: u32, result: &Result<(), downloads::Error>) -> Result<bool, Problem> {
        if self.saving.take_if(|waits_for| *waits_for == number).is_none() {
            return Ok(false);
        }
        match result {
            Ok(()) => say("#share-made-status", "Saved. Send the file any way you like.")?,
            Err(_) => fail("#share-made-status", "The file wasn't saved.")?,
        }
        Ok(true)
    }

    pub fn show_qr(&self) -> Done {
        let Some(made) = &self.made else {
            return Ok(());
        };
        match qr::matrix(&made.link) {
            Ok(matrix) => show_qr(
                &matrix,
                "Your share",
                "It holds the encrypted share and no password.",
            ),
            Err(error) => fail("#share-made-status", &plain(&error)),
        }
    }

    /// Goes back to the form, and forgets the passwords of the last share.
    pub fn again(&mut self) -> Done {
        self.made = None;
        for id in ["#share-link", "#share-made-pickup", "#share-made-encryption"] {
            get(id)?.set_text("")?;
        }
        get("#share-made")?.hide()?;
        get("#share-form")?.show()
    }

    /// Forgets what came from the vault, once that is locked.
    pub fn vault_locked(&mut self) -> Done {
        if self.attached.is_some() {
            self.detach()?;
        }
        if self.made.is_some() {
            self.again()?;
        }
        self.making = None;
        Ok(())
    }
}

/// A row for a file that can be saved.
fn file_row(list: Element, name: &str, size: usize) -> Result<Element, Problem> {
    let row =
        list.append("<row .job><span .grow></> <span .pill .good></> <button .save-shared>Save</></>")?;
    let parts = row.children();
    parts[0].set_text(name)?;
    parts[1].set_text(crate::names::size(size))?;
    parts[2].set("label", format!("Save {name}"))?;
    Ok(row)
}

/// What is in a share, as the web app says it.
fn about(kind: &str, name: &str) -> String {
    match kind {
        "text" => "A message".to_owned(),
        "file" => format!("A file: {name}"),
        "files" => format!("Several files: {name}"),
        _ => name.to_owned(),
    }
}

/// The fields of a shared entry that can be shown at once.
fn lines(view: &Value) -> String {
    let field = |name: &str| view[name].as_str().unwrap_or_default();
    let named = [
        ("Name", "name"),
        ("Username", "username"),
        ("Website", "url"),
        ("Security", "security"),
        ("Account", "label"),
        ("Note", "note"),
    ];
    let lines = named.into_iter().filter(|(_, name)| !field(name).is_empty());
    let lines: Vec<_> = lines
        .map(|(title, name)| format!("{title}: {}", field(name)))
        .collect();
    lines.join("\n")
}

const _: () = assert!(MAX_FILE < MAX_PAYLOAD);
