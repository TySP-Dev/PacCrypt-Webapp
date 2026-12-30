//! The vault: PacCrypt's encrypted profile, kept on this device only.
//!
//! It is the guest profile of the web app, so backups work both ways. What is stored is always
//! encrypted. The keys are only in the page's memory, until the vault is locked.

mod entries;
mod moving;
mod qr;
mod shares;

use std::collections::{BTreeMap, BTreeSet};

use paccrypt_core::{
    Error,
    account::{
        Binding, DATA_SLOTS,
        envelope::{self, Envelope},
        keyring::Keyring,
        profile::Profile,
    },
    kdf::Argon2Params,
    password,
    util::{hex, random_bytes},
};
use quilt_site::{Done, Element, Problem, get, storage, system};
use zeroize::Zeroizing;

use crate::{fail, plain, say, take, time::Time};
use entries::Entries;
use moving::Moving;
pub use qr::show as show_qr;
use shares::Shares;

/// The names that things are stored under, next to one for each slot.
const KEYRING: &str = "keyring";
const GUEST: &str = "guest";
/// What a site can store, with some room for names.
const ROOM: usize = 1024 * 1024 - 4096;
/// Minutes without use until the vault locks, unless the visitor chose others.
const LOCKS_AFTER: u64 = 10;
/// How long before that the page says so, in seconds.
const WARNING: f64 = 30.0;

/// The parts of the vault's tab. One is shown at a time.
const PARTS: [&str; 5] = [
    "#vault-closed",
    "#vault-new",
    "#vault-locked",
    "#vault-recovery",
    "#vault-inside",
];

type Secret = Zeroizing<String>;

/// What the page does once it has read the storage.
enum Step {
    Look,
    Unlock(Secret),
    Create(Secret),
    Recover { code: Secret, passphrase: Secret },
    Save,
}

#[derive(Default)]
pub struct Vault {
    profile: Option<Profile>,
    /// What is stored, as this page last read or wrote it.
    seen: BTreeMap<String, String>,
    /// The number of the answer that the page waits for, and what is next.
    step: Option<(u32, Step)>,
    /// What is on its way to the disk, by the number of its answer.
    writing: Vec<(u32, String, String)>,
    /// Slots that have to be written although the profile doesn't say so.
    unsaved: BTreeSet<String>,
    has_failed: bool,
    /// The slots follow once the new keyring is on the disk.
    slots_follow: bool,
    /// Something changed while the last change was being saved.
    saves_again: bool,
    locks_when_saved: Option<String>,
    /// The latest time that anything in the vault was changed, in milliseconds.
    latest: u64,
    /// When the visitor last did something, on the page's own clock.
    used: f64,
    entries: Entries,
    moving: Moving,
    shares: Shares,
}

fn show_part(shown: &str) -> Done {
    for part in PARTS {
        let part_ = get(part)?;
        if part == shown {
            part_.show()?
        } else {
            part_.hide()?
        }
    }
    Ok(())
}

/// Says whether the vault is saved, in both tabs that change it.
fn tell(message: &str, is_bad: bool) -> Done {
    for id in ["#vault-status", "#shares-status"] {
        if is_bad {
            fail(id, message)?
        } else {
            say(id, message)?
        }
    }
    Ok(())
}

/// The two passphrases, if they are the same and strong enough.
fn new_passphrase(first: &str, second: &str) -> Result<Result<Secret, &'static str>, Problem> {
    let passphrase = Zeroizing::new(get(first)?.value());
    if *passphrase != *Zeroizing::new(get(second)?.value()) {
        return Ok(Err("The two passphrases don't match."));
    }
    if password::strength(&passphrase).score < 3 {
        return Ok(Err(
            "Pick a stronger passphrase, such as 4 or more random words. It is the only thing that protects your data.",
        ));
    }
    get(first)?.set_value("")?;
    get(second)?.set_value("")?;
    Ok(Ok(passphrase))
}

fn why(error: storage::Error) -> &'static str {
    match error {
        storage::Error::Refused => "Your browser doesn't let this page keep anything on this device.",
        storage::Error::TooMuch => {
            "There is no room for it: a site can keep 1 MB here. Delete something, or export a backup."
        }
        storage::Error::Failed => "This device's storage didn't work.",
    }
}

/// Every slot of a profile, from what is stored.
fn load(profile: &mut Profile, stored: &BTreeMap<String, String>) -> Result<(), Error> {
    for slot in DATA_SLOTS {
        let envelope: Option<Envelope> = stored.get(slot).map(|text| envelope::parse(text)).transpose()?;
        profile
            .load(slot, envelope.as_ref())
            .map_err(|_| Error::invalid("what is stored here is damaged"))?;
    }
    Ok(())
}

impl Vault {
    pub fn is_open(&self) -> bool {
        self.profile.is_some() && self.locks_when_saved.is_none()
    }

    /// Notes that the visitor is there.
    pub fn use_now(&mut self) {
        self.used = system::now();
    }

    fn read(&mut self, step: Step) {
        self.step = Some((storage::read(), step));
    }

    /// Finds out whether there is a vault. The browser asks the visitor for this.
    pub fn look(&mut self) -> Done {
        self.read(Step::Look);
        say(
            "#vault-closed-status",
            "Your browser asks whether this page may keep things here.",
        )
    }

    pub fn create(&mut self) -> Done {
        match new_passphrase("#new-passphrase", "#new-passphrase-again")? {
            Ok(passphrase) => {
                self.read(Step::Create(passphrase));
                say("#vault-new-status", "Working...")
            }
            Err(problem) => fail("#vault-new-status", problem),
        }
    }

    pub fn unlock(&mut self) -> Done {
        let passphrase = Zeroizing::new(take("#passphrase")?);
        if passphrase.is_empty() {
            return fail("#vault-locked-status", "Enter your passphrase.");
        }
        self.read(Step::Unlock(passphrase));
        say("#vault-locked-status", "Working...")
    }

    pub fn recover(&mut self) -> Done {
        match new_passphrase("#recovered-passphrase", "#recovered-passphrase-again")? {
            Ok(passphrase) => {
                let code = Zeroizing::new(take("#recovery-code")?);
                self.read(Step::Recover { code, passphrase });
                say("#vault-locked-status", "Working...")
            }
            Err(problem) => fail("#vault-locked-status", problem),
        }
    }

    /// Hears what is stored.
    pub fn stored(
        &mut self,
        number: u32,
        values: Result<Vec<(String, Vec<u8>)>, storage::Error>,
        time: &mut Time,
    ) -> Done {
        let Some((_, step)) = self.step.take_if(|(waits_for, _)| *waits_for == number) else {
            return Ok(());
        };
        let place = match &step {
            Step::Look => "#vault-closed-status",
            Step::Create(_) => "#vault-new-status",
            Step::Unlock(_) | Step::Recover { .. } => "#vault-locked-status",
            Step::Save => "#vault-status",
        };
        let values = match values {
            Ok(values) => values,
            Err(error) => {
                if matches!(step, Step::Save) {
                    return self.not_saved(why(error));
                }
                return fail(place, why(error));
            }
        };
        let text = |(name, value)| Some((name, String::from_utf8(value).ok()?));
        let values: BTreeMap<_, _> = values.into_iter().filter_map(text).collect();
        if matches!(step, Step::Save) {
            return self.save_over(values, time);
        }
        self.seen = values;
        match self.enter(step, time) {
            Ok(()) => Ok(()),
            Err(Error::BadPassword) => fail(place, "That didn't open it. Check what you typed."),
            Err(error) => fail(place, &plain(&error)),
        }
    }

    /// Does what the visitor asked for while the vault was closed.
    fn enter(&mut self, step: Step, time: &mut Time) -> Result<(), Error> {
        let page = |error: Problem| Error::invalid(error.to_string());
        let keyring = self.seen.get(KEYRING);
        let guest = self.seen.get(GUEST).cloned();
        let now = time.now().unwrap_or(0) * 1000;
        let device = format!("q{}", hex(&random_bytes::<8>()));
        let code = match (step, keyring) {
            (Step::Create(passphrase), None) => {
                let binding = Binding::new("guest", &hex(&random_bytes::<6>()));
                let (keyring, keys, code) =
                    Keyring::create(&binding, &passphrase, Argon2Params::PROFILE, now)?;
                self.profile = Some(Profile::new(binding, keyring, keys, &device));
                Some(code)
            }
            (_, None) => return show_part("#vault-new").map_err(page),
            (Step::Unlock(passphrase), Some(keyring)) => {
                let keyring = Keyring::parse(keyring)?;
                let binding = Binding::new("guest", &guest.unwrap_or_default());
                let keys = keyring.unlock_passphrase(&binding, &passphrase)?;
                let mut profile = Profile::new(binding, keyring, keys, &device);
                load(&mut profile, &self.seen)?;
                self.profile = Some(profile);
                None
            }
            (Step::Recover { code, passphrase }, Some(keyring)) => {
                let keyring = Keyring::parse(keyring)?;
                let binding = Binding::new("guest", &guest.unwrap_or_default());
                let keys = keyring.unlock_recovery(&binding, &code)?;
                let mut profile = Profile::new(binding, keyring, keys, &device);
                load(&mut profile, &self.seen)?;
                // The old code may have been seen, so everything gets new keys and a new code.
                let code = profile.set_passphrase(&passphrase, Argon2Params::PROFILE, now)?;
                self.profile = Some(profile);
                Some(code)
            }
            (_, Some(_)) => {
                show_part("#vault-locked").map_err(page)?;
                return say("#vault-locked-status", "").map_err(page);
            }
        };
        self.latest = self.newest();
        self.use_now();
        for place in ["#vault-new-status", "#vault-locked-status", "#vault-status"] {
            say(place, "").map_err(page)?;
        }
        if let Some(code) = code {
            self.show_code(&code).map_err(page)?;
            self.save().map_err(page)
        } else {
            self.show_inside(time).map_err(page)
        }
    }

    /// The latest change to anything in the vault.
    fn newest(&self) -> u64 {
        let items = ["vault", "notes"]
            .into_iter()
            .flat_map(|slot| self.items(slot))
            .filter_map(|item| item["updatedAt"].as_u64());
        items.max().unwrap_or(0)
    }

    /// The entries of a slot, without their secrets.
    fn items(&self, slot: &str) -> Vec<serde_json::Value> {
        let view = self.profile.as_ref().and_then(|profile| profile.view(slot).ok());
        match view {
            Some(serde_json::Value::Array(items)) => items,
            _ => Vec::new(),
        }
    }

    /// When something changes now, in milliseconds. Always later than the last change, also if
    /// the visitor doesn't tell the page the time.
    fn stamp(&mut self, time: &mut Time) -> u64 {
        let now = time.now().unwrap_or(0) * 1000;
        self.latest = now.max(self.latest + 1);
        self.latest
    }

    fn show_code(&mut self, code: &str) -> Done {
        get("#code-to-keep")?.set_text(code)?;
        say("#vault-recovery-status", "")?;
        show_part("#vault-recovery")
    }

    /// Goes on once the visitor typed the end of the recovery code.
    pub fn kept_code(&mut self, time: &mut Time) -> Done {
        let code = Zeroizing::new(get("#code-to-keep")?.text());
        let typed = get("#code-end")?.value();
        let end = code.rsplit('-').next().unwrap_or_default();
        if !typed.trim().eq_ignore_ascii_case(end) {
            return fail(
                "#vault-recovery-status",
                "Type the last group exactly as it is shown, so that you know you have it.",
            );
        }
        get("#code-end")?.set_value("")?;
        get("#code-to-keep")?.set_text("")?;
        self.show_inside(time)
    }

    fn show_inside(&mut self, time: &mut Time) -> Done {
        let minutes = self.locks_after().to_string();
        get("#locks-after")?.set_value(minutes)?;
        show_part("#vault-inside")?;
        self.show_entries(time)?;
        self.show_kept_password()
    }

    fn locks_after(&self) -> u64 {
        let profile = self.profile.as_ref();
        let fields = profile.and_then(|profile| profile.view("profile").ok());
        let chosen = fields.and_then(|fields| fields["autoLockMinutes"].as_u64());
        chosen.unwrap_or(LOCKS_AFTER).max(1)
    }

    pub fn change_locks_after(&mut self, time: &mut Time) -> Done {
        let minutes: u64 = get("#locks-after")?.value().parse().unwrap_or(LOCKS_AFTER);
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        profile
            .set_field("autoLockMinutes", minutes.into(), now)
            .map_err(|error| Problem::new(plain(&error)))?;
        self.save()
    }

    pub fn change_passphrase(&mut self, time: &mut Time) -> Done {
        let place = "#passphrase-status";
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        // Whoever finds the vault open must not be able to take it over.
        let old = Zeroizing::new(take("#old-passphrase")?);
        if let Err(error) = profile.keyring.unlock_passphrase(&profile.binding, &old) {
            let problem = match error {
                Error::BadPassword => "That isn't your passphrase now.".to_owned(),
                error => plain(&error),
            };
            return fail(place, &problem);
        }
        let passphrase = match new_passphrase("#next-passphrase", "#next-passphrase-again")? {
            Ok(passphrase) => passphrase,
            Err(problem) => return fail(place, problem),
        };
        match profile.set_passphrase(&passphrase, Argon2Params::PROFILE, now) {
            Ok(code) => {
                say(place, "")?;
                self.show_code(&code)?;
                self.save()
            }
            Err(error) => fail(place, &plain(&error)),
        }
    }

    // Saving. Another tab may have changed the vault, so this reads what is stored, adds what is
    // newer there, and only then writes.

    fn save(&mut self) -> Done {
        if self.step.is_some() || !self.writing.is_empty() {
            self.saves_again = true;
        } else {
            self.has_failed = false;
            self.read(Step::Save);
        }
        tell("Saving...", false)
    }

    fn save_over(&mut self, stored: BTreeMap<String, String>, time: &mut Time) -> Done {
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        let keyring = stored.get(KEYRING);
        if keyring.is_none() {
            // It is new, or the visitor deleted what the site keeps and then saved something here.
            self.unsaved.extend(DATA_SLOTS.map(str::to_owned));
        } else if keyring != self.seen.get(KEYRING) {
            return self
                .lock_now("The passphrase was changed in another tab. The last change here wasn't kept.");
        }
        let mut has_news = false;
        for slot in DATA_SLOTS {
            let Some(text) = stored.get(slot) else { continue };
            if self.seen.get(slot) != Some(text) {
                let merged = envelope::parse(text).and_then(|other| profile.merge_remote(slot, &other));
                match merged {
                    Ok(is_changed) => has_news |= is_changed,
                    Err(_) => return self.not_saved("What is stored here is damaged."),
                }
            }
        }
        self.seen = stored;
        let keyring = profile.keyring.to_json();
        if self.seen.get(KEYRING) == Some(&keyring) {
            self.write_slots(time)?;
        } else {
            // Slots with new keys are lost without this, so it has to be on the disk first.
            let guest = profile.binding.member_since.clone();
            self.slots_follow = true;
            self.write(GUEST, guest);
            self.write(KEYRING, keyring);
        }
        if has_news {
            self.latest = self.latest.max(self.newest());
            self.show_entries(time)?;
        }
        Ok(())
    }

    fn write(&mut self, name: &str, value: String) {
        let number = storage::write(name, Some(value.as_bytes()));
        self.writing.push((number, name.to_owned(), value));
    }

    fn write_slots(&mut self, time: &mut Time) -> Done {
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        let mut slots = std::mem::take(&mut self.unsaved);
        slots.extend(profile.dirty());
        let mut sealed = Vec::new();
        for slot in slots {
            let envelope = profile
                .seal(&slot, now)
                .map_err(|error| Problem::new(plain(&error)))?;
            sealed.push((slot, serde_json::to_string(&envelope).map_err(Problem::new)?));
        }
        for (slot, envelope) in sealed {
            self.write(&slot, envelope);
        }
        Ok(())
    }

    /// Hears what came of writing something.
    pub fn saved(&mut self, number: u32, result: Result<(), storage::Error>, time: &mut Time) -> Done {
        let Some(at) = self
            .writing
            .iter()
            .position(|(waits_for, ..)| *waits_for == number)
        else {
            return Ok(());
        };
        let (_, name, value) = self.writing.swap_remove(at);
        match result {
            Ok(()) => {
                self.seen.insert(name, value);
            }
            Err(error) => {
                if DATA_SLOTS.contains(&name.as_str()) {
                    self.unsaved.insert(name);
                }
                self.has_failed = true;
                self.slots_follow = false;
                self.not_saved(why(error))?;
            }
        }
        if !self.writing.is_empty() || self.has_failed {
            return Ok(());
        }
        if std::mem::take(&mut self.slots_follow) {
            self.write_slots(time)?;
            if !self.writing.is_empty() {
                return Ok(());
            }
        }
        if std::mem::take(&mut self.saves_again) {
            return self.save();
        }
        match self.locks_when_saved.take() {
            Some(reason) => self.lock_now(&reason),
            None => tell("Saved, encrypted, on this device.", false),
        }
    }

    fn not_saved(&mut self, why: &str) -> Done {
        self.saves_again = false;
        if let Some(reason) = self.locks_when_saved.take() {
            return self.lock_now(&format!("{reason} The last change wasn't saved. {why}"));
        }
        tell(&format!("Not saved. {why}"), true)
    }

    // Locking.

    /// Locks the vault, after what is on its way to the disk. A second call doesn't wait for that.
    pub fn lock(&mut self, reason: &str) -> Done {
        let is_saving = self.step.is_some() || !self.writing.is_empty();
        if is_saving && self.locks_when_saved.is_none() {
            self.locks_when_saved = Some(reason.to_owned());
            self.hide_inside()?;
            return say("#vault-locked-status", "Saving, then locking...");
        }
        self.lock_now(reason)
    }

    fn lock_now(&mut self, reason: &str) -> Done {
        // The keys and everything decrypted are wiped with this.
        *self = Self::default();
        self.hide_inside()?;
        say("#vault-locked-status", reason)
    }

    /// Leaves nothing from the vault on the page.
    fn hide_inside(&mut self) -> Done {
        self.clear_entries()?;
        self.clear_moving()?;
        for id in [
            "#old-passphrase",
            "#next-passphrase",
            "#next-passphrase-again",
            "#code-end",
        ] {
            get(id)?.set_value("")?;
        }
        get("#code-to-keep")?.set_text("")?;
        for id in [
            "#passphrase-status",
            "#vault-status",
            "#shares-status",
            "#locks-soon",
        ] {
            say(id, "")?;
        }
        self.show_shares(&mut Time::default())?;
        show_part("#vault-locked")
    }

    /// Goes on every second while the vault is open.
    pub fn second_passed(&mut self, time: &mut Time) -> Done {
        if self.profile.is_none() {
            return Ok(());
        }
        let minutes = self.locks_after();
        let left = minutes as f64 * 60.0 - (system::now() - self.used);
        if left <= 0.0 || self.locks_when_saved.is_some() {
            return self.lock(&format!("Locked after {minutes} min without use."));
        }
        let warning = if left <= WARNING {
            "This locks soon. Click or type anything to keep it open."
        } else {
            ""
        };
        if get("#locks-soon")?.text() != warning {
            say("#locks-soon", warning)?;
        }
        self.show_codes(time)?;
        self.show_share_codes(time)?;
        self.tidy_shares(time)
    }
}

/// The first of the elements inside this one that has a class.
fn part(around: Element, class: &str) -> Result<Element, Problem> {
    fn find(around: Element, class: &str) -> Option<Element> {
        let inside = around.children();
        let is_it = inside.iter().copied().find(|element| element.is(class));
        is_it.or_else(|| inside.into_iter().find_map(|element| find(element, class)))
    }
    find(around, class).ok_or_else(|| Problem::new(format!("there is no {class}")))
}
