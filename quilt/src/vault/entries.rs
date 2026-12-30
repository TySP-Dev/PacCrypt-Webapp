//! What is in the vault: showing, finding, adding, changing and deleting it.

use paccrypt_core::{
    Error, qr, rsa_hybrid,
    totp::{Account, HashAlg},
    wifi,
};
use quilt_site::{Done, Element, Problem, clipboard, get};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{Secret, Vault, part, qr as drawing};
use crate::{
    code::spaced,
    fail, plain, say,
    share::Sender,
    take,
    text::{Key, Text},
    time::Time,
};

/// Most entries of one kind on the page at once.
const MOST_SHOWN: usize = 100;

/// One of the vault's cards.
pub struct Kind {
    /// The class of the card.
    card: &'static str,
    slot: &'static str,
    /// The `type` of its entries. Notes have a slot of their own instead.
    name: &'static str,
    list: &'static str,
    form: &'static str,
    /// Where the keyboard goes when the form opens.
    first: &'static str,
    /// Fields and their controls, and how many characters each can have.
    fields: &'static [(&'static str, &'static str, usize)],
    /// Controls that secrets are typed in. They always start empty.
    secrets: &'static [&'static str],
    status: &'static str,
    /// What can be done with an entry, next to changing and deleting it.
    actions: &'static str,
    empty: &'static str,
}

const KINDS: [Kind; 5] = [
    Kind {
        card: ".codes",
        slot: "vault",
        name: "totp",
        list: "#codes-list",
        form: "#codes-form",
        first: "#codes-issuer",
        fields: &[("issuer", "#codes-issuer", 64), ("label", "#codes-label", 64)],
        secrets: &["#codes-secret"],
        status: "#codes-status",
        actions: "<button .do .copy-code>Copy</><button .do .code-qr .quiet>QR code</><button .do .share .quiet>Share</>",
        empty: "No 2FA codes yet.",
    },
    Kind {
        card: ".logins",
        slot: "vault",
        name: "login",
        list: "#logins-list",
        form: "#logins-form",
        first: "#logins-name",
        fields: &[
            ("name", "#logins-name", 80),
            ("url", "#logins-url", 300),
            ("username", "#logins-username", 200),
            ("note", "#logins-note", 10_000),
        ],
        secrets: &["#logins-password"],
        status: "#logins-status",
        actions: "<button .do .copy-password>Copy password</><button .do .copy-username .quiet>Copy username</><button .do .show .quiet>Show</><button .do .share .quiet>Share</>",
        empty: "No logins yet.",
    },
    Kind {
        card: ".wifi",
        slot: "vault",
        name: "wifi",
        list: "#wifi-list",
        form: "#wifi-form",
        first: "#wifi-name",
        fields: &[("name", "#wifi-name", 64), ("note", "#wifi-note", 10_000)],
        secrets: &["#wifi-password"],
        status: "#wifi-status",
        actions: "<button .do .wifi-qr>QR code</><button .do .copy-password .quiet>Copy password</><button .do .show .quiet>Show</><button .do .share .quiet>Share</>",
        empty: "No Wi-Fi networks yet.",
    },
    Kind {
        card: ".notes",
        slot: "notes",
        name: "",
        list: "#notes-list",
        form: "#notes-form",
        first: "#notes-title",
        fields: &[
            ("title", "#notes-title", 120),
            ("body", "#notes-body", 50_000),
            ("tags", "#notes-tags", 200),
        ],
        secrets: &[],
        status: "#notes-status",
        actions: "<button .do .show>Read</>",
        empty: "No notes yet.",
    },
    Kind {
        card: ".keys",
        slot: "vault",
        name: "rsa",
        list: "#keys-list",
        form: "#keys-form",
        first: "#keys-name",
        fields: &[("name", "#keys-name", 64)],
        secrets: &["#keys-pem"],
        status: "#keys-status",
        actions: "<button .do .use>Use</><button .do .copy-public .quiet>Copy public key</>",
        empty: "No keys yet.",
    },
];

/// An entry on the page.
struct Row {
    element: Element,
    kind: &'static Kind,
    id: String,
    name: String,
    /// For a 2FA code.
    account: Option<Account>,
}

#[derive(Default)]
pub struct Entries {
    rows: Vec<Row>,
    /// The entry that each open form changes, or nothing for a new one.
    editing: Vec<(&'static str, Option<String>)>,
    /// The button that has to be pressed again to delete something.
    sure: Option<Element>,
    /// The number of what goes on the clipboard, and where to say what came of it.
    copying: Option<(u32, Element)>,
    /// A password from the generator that waits for the vault to open.
    password: Option<Secret>,
}

fn text(item: &Map<String, Value>, field: &str) -> String {
    match item.get(field) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(several)) => {
            let several: Vec<_> = several.iter().filter_map(Value::as_str).collect();
            several.join(", ")
        }
        _ => String::new(),
    }
}

/// What a 2FA code is made from.
pub fn account(item: &Map<String, Value>) -> Result<Account, Error> {
    let secret = Zeroizing::new(text(item, "otpSecret"));
    if secret.is_empty() {
        return Err(Error::invalid("this has no 2FA secret"));
    }
    let number = |field, usual| item.get(field).and_then(Value::as_u64).unwrap_or(usual);
    let account = Account {
        issuer: text(item, "issuer"),
        label: text(item, "label"),
        alg: HashAlg::parse(&text(item, "alg")).unwrap_or(HashAlg::Sha1),
        digits: number("digits", 6) as u32,
        period: number("period", 30),
        secret,
    };
    // It may come from a backup that someone else made.
    if !(6..=8).contains(&account.digits) || !(1..=300).contains(&account.period) {
        return Err(Error::invalid("this 2FA code can't be used here"));
    }
    Ok(account)
}

/// A 2FA code as the vault keeps it.
pub fn item_of(account: &Account) -> Value {
    json!({
        "type": "totp",
        "issuer": account.issuer,
        "label": account.label,
        "alg": account.alg.name(),
        "digits": account.digits,
        "period": account.period,
        "otpSecret": account.secret.as_str(),
    })
}

impl Kind {
    /// The kind of card that something is in.
    fn around(element: Element) -> Result<&'static Self, Problem> {
        KINDS
            .iter()
            .find(|kind| element.around(kind.card).is_some())
            .ok_or_else(|| Problem::new("this isn't in one of the vault's cards"))
    }

    fn has(&self, item: &Value) -> bool {
        self.name.is_empty() || item["type"] == self.name
    }

    /// The name of an entry, and a line about it.
    fn describe(&self, item: &Map<String, Value>) -> (String, String) {
        let first = |fields: &[&str], or: &str| {
            let mut found = fields.iter().map(|field| text(item, field));
            let found = found.find(|text| !text.trim().is_empty());
            found.unwrap_or_else(|| or.to_owned())
        };
        let about = match self.name {
            "totp" => return (first(&["issuer", "label"], "Account"), text(item, "label")),
            "login" if item.contains_key("pickupPassword") => "passwords of a share".to_owned(),
            "login" => {
                let url = text(item, "url");
                let host = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
                let host = host.split(['/', '?', '#']).next().unwrap_or_default();
                let host = host.strip_prefix("www.").unwrap_or(host).to_owned();
                let note = if text(item, "note").is_empty() {
                    ""
                } else {
                    "has a note"
                };
                let parts = [text(item, "username"), host, note.to_owned()];
                let parts: Vec<_> = parts.into_iter().filter(|part| !part.is_empty()).collect();
                parts.join(", ")
            }
            "wifi" => match text(item, "security").as_str() {
                "none" => "open network".to_owned(),
                security => security.to_uppercase(),
            },
            "rsa" => {
                let whole = if item.get("hasPrivate") == Some(&Value::Bool(true)) {
                    ""
                } else {
                    ", public only"
                };
                let bits = item.get("bits").and_then(Value::as_u64).unwrap_or(0);
                format!("{bits} bits{whole}")
            }
            _ => return (first(&["title"], "Untitled"), text(item, "tags")),
        };
        (first(&["name"], "Untitled"), about)
    }

    /// Whether an entry has every word that the visitor looks for. Secrets aren't looked at.
    fn matches(&self, item: &Map<String, Value>, words: &[String]) -> bool {
        let fields = self.fields.iter().map(|(field, ..)| text(item, field));
        let all = fields.collect::<Vec<_>>().join("\n").to_lowercase();
        words.iter().all(|word| all.contains(word.as_str()))
    }
}

impl Vault {
    /// Shows everything in the vault, or what the visitor looks for.
    pub fn show_entries(&mut self, time: &mut Time) -> Done {
        if !self.is_open() {
            return Ok(());
        }
        let looked_for = get("#vault-search")?.value().to_lowercase();
        let words: Vec<_> = looked_for.split_whitespace().map(str::to_owned).collect();
        self.entries.rows.clear();
        self.entries.sure = None;
        self.entries.copying = None;
        for kind in &KINDS {
            let list = get(kind.list)?;
            let mut items: Vec<_> = self
                .items(kind.slot)
                .into_iter()
                .filter(|item| kind.has(item))
                .filter_map(|item| match item {
                    Value::Object(item) if kind.matches(&item, &words) => Some((kind.describe(&item), item)),
                    _ => None,
                })
                .collect();
            items.sort_by_cached_key(|((name, about), _)| (name.to_lowercase(), about.to_lowercase()));
            let shown = items.len().min(MOST_SHOWN);
            let code = if kind.name == "totp" {
                "<row .line><strong .code>--- ---</><span .left></></>"
            } else {
                ""
            };
            let row = format!(
                "<column .entry><row><column .grow><strong .entry-name></><span .about></></><button .do .change .quiet>Edit</><button .do .delete .quiet>Delete</></>{code}<row>{}</><pre .output .shown hidden></pre><p .status .told announce hidden></></>",
                kind.actions,
            );
            list.set_content(&row.repeat(shown))?;
            for (element, ((name, about), item)) in list.children().into_iter().zip(&items) {
                part(element, ".entry-name")?.set_text(name)?;
                let line = part(element, ".about")?;
                if about.is_empty() {
                    line.hide()?
                } else {
                    line.set_text(about)?
                }
                // The buttons of every entry look the same, so assistive tools hear which it is.
                part(element, ".change")?.set("label", format!("Edit {name}"))?;
                part(element, ".delete")?.set("label", format!("Delete {name}"))?;
                if ["totp", "login", "wifi"].contains(&kind.name) {
                    let share = part(element, ".share")?;
                    share.set("label", format!("Share {name}"))?;
                    if item.contains_key("pickupPassword") {
                        share.hide()?;
                    }
                }
                let id = text(item, "id");
                let account = match &self.profile {
                    Some(profile) if kind.name == "totp" => {
                        profile.item(kind.slot, &id).and_then(account).ok()
                    }
                    _ => None,
                };
                self.entries.rows.push(Row {
                    element,
                    kind,
                    id,
                    name: name.clone(),
                    account,
                });
            }
            let hint = match (items.len() - shown, shown) {
                (0, 0) if words.is_empty() => kind.empty.to_owned(),
                (0, 0) => "Nothing found.".to_owned(),
                (0, _) => continue,
                (more, _) => format!("And {more} more. Search to find them."),
            };
            list.append("<p .hint></>")?.set_text(hint)?;
        }
        self.show_codes(time)?;
        self.show_shares(time)
    }

    /// Shows the codes of this moment.
    pub fn show_codes(&self, time: &mut Time) -> Done {
        for row in &self.entries.rows {
            let Some(account) = &row.account else { continue };
            let left = part(row.element, ".left")?;
            let Some(now) = time.now() else {
                left.set_text("needs the time")?;
                continue;
            };
            let code = account.code(now).map_err(|error| Problem::new(plain(&error)))?;
            let shown = part(row.element, ".code")?;
            let code = spaced(&code);
            if shown.text() != code {
                shown.set_text(code)?;
            }
            left.set_text(format!("{}s", account.remaining(now)))?;
        }
        Ok(())
    }

    // Forms.

    /// Opens the form of a card for something new.
    /// Whether a new key can go into the form. Not once that was left or the vault was locked.
    pub fn takes_key(&self) -> bool {
        let mut open = self.entries.editing.iter();
        self.is_open() && open.any(|(form, id)| *form == "#keys-form" && id.is_none())
    }

    pub fn add(&mut self, button: Element) -> Done {
        self.open_form(Kind::around(button)?, None)
    }

    fn open_form(&mut self, kind: &'static Kind, id: Option<String>) -> Done {
        let Some(profile) = &self.profile else {
            return Ok(());
        };
        let empty = Map::new();
        let item = match &id {
            Some(id) => profile
                .item(kind.slot, id)
                .map_err(|error| Problem::new(plain(&error)))?,
            None => &empty,
        };
        for (field, control, _) in kind.fields {
            get(control)?.set_value(text(item, field))?;
        }
        for control in kind.secrets {
            get(control)?.set_value("")?;
        }
        match kind.name {
            "wifi" => {
                let security = text(item, "security");
                let security = if security.is_empty() { "wpa" } else { &security };
                get("#wifi-security")?.set_value(security)?;
                let is_hidden = item.get("hidden") == Some(&Value::Bool(true));
                get("#wifi-hidden")?.set("checked", is_hidden)?;
            }
            // A saved code or key can be renamed, and its secret stays.
            "totp" | "rsa" => {
                let secret = get(kind.secrets[0])?;
                let make = get("#make-vault-key")?;
                for part in [secret, make] {
                    if id.is_some() { part.hide()? } else { part.show()? }
                }
            }
            _ => {}
        }
        self.entries.editing.retain(|(form, _)| *form != kind.form);
        self.entries.editing.push((kind.form, id));
        say(kind.status, "")?;
        get(kind.form)?.show()?;
        get(kind.first)?.focus()
    }

    pub fn close_form(&mut self, button: Element) -> Done {
        self.close(Kind::around(button)?)
    }

    fn close(&mut self, kind: &Kind) -> Done {
        self.entries.editing.retain(|(form, _)| *form != kind.form);
        for (_, control, _) in kind.fields {
            get(control)?.set_value("")?;
        }
        for control in kind.secrets {
            get(control)?.set_value("")?;
        }
        say(kind.status, "")?;
        get(kind.form)?.hide()
    }

    pub fn keep(&mut self, button: Element, time: &mut Time) -> Done {
        let kind = Kind::around(button)?;
        let Some(at) = self
            .entries
            .editing
            .iter()
            .position(|(form, _)| *form == kind.form)
        else {
            return Ok(());
        };
        let id = self.entries.editing[at].1.clone();
        let made = self.made(kind, id.as_deref())?;
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        match made.and_then(|item| profile.put_item(kind.slot, item, now)) {
            Ok(_) => {
                self.close(kind)?;
                self.show_entries(time)?;
                self.save()
            }
            Err(error) => fail(kind.status, &plain(&error)),
        }
    }

    /// The entry that a form describes.
    fn made(&self, kind: &Kind, id: Option<&str>) -> Result<Result<Value, Error>, Problem> {
        let Some(profile) = &self.profile else {
            return Ok(Err(Error::Locked(String::new())));
        };
        let before = id.map(|id| profile.item(kind.slot, id)).transpose();
        let before = match before {
            Ok(before) => before.cloned(),
            Err(error) => return Ok(Err(error)),
        };
        let is_new = before.is_none();
        let mut item = before.unwrap_or_default();
        for (field, control, most) in kind.fields {
            let value = get(control)?.value();
            // Spaces count in the name of a network.
            let value = if kind.name == "wifi" { &value } else { value.trim() };
            if value.chars().count() > *most {
                return Ok(Err(Error::invalid(format!("the {field} is too long"))));
            }
            item.insert((*field).to_owned(), json!(value));
        }
        let secret = match kind.secrets.first() {
            Some(control) => Zeroizing::new(get(control)?.value()),
            None => Secret::default(),
        };
        let made = match kind.name {
            "totp" if is_new => Account::parse(&secret, &text(&item, "label"), &text(&item, "issuer"))
                .map(|account| item_of(&account)),
            "login" => login(item, &secret, *secret == get("#password")?.text()),
            "wifi" => {
                let security = get("#wifi-security")?.value();
                item.insert("hidden".to_owned(), json!(get("#wifi-hidden")?.is_checked()));
                network(item, &security, &secret)
            }
            "rsa" if is_new => key(item, &secret),
            "" => {
                let tags = text(&item, "tags").to_lowercase();
                let tags: Vec<_> = tags
                    .split(',')
                    .map(str::trim)
                    .filter(|tag| !tag.is_empty())
                    .take(8)
                    .collect();
                item.insert("snippet".to_owned(), json!(tags.contains(&"snippet")));
                item.insert("tags".to_owned(), json!(tags));
                if text(&item, "title").is_empty() {
                    item.insert("title".to_owned(), json!("Untitled"));
                }
                Ok(Value::Object(item))
            }
            _ => Ok(Value::Object(item)),
        };
        Ok(made)
    }

    /// Keeps the generator's password as a new login, now or once the vault is open.
    pub fn keep_password(&mut self) -> Done {
        self.entries.password = Some(Zeroizing::new(get("#password")?.text()));
        get("#vault")?.show()?;
        self.show_kept_password()
    }

    pub fn show_kept_password(&mut self) -> Done {
        if !self.is_open() {
            return Ok(());
        }
        let Some(password) = self.entries.password.take() else {
            return Ok(());
        };
        let [_, logins, ..] = &KINDS;
        self.open_form(logins, None)?;
        get("#logins-password")?.set_value(password.as_str())?;
        say("#logins-status", "The password from the generator is filled in.")
    }

    // What can be done with an entry.

    pub fn act(&mut self, button: Element, text: &mut Text, sender: &mut Sender, time: &mut Time) -> Done {
        let Some(at) = button.around(".entry") else {
            return Ok(());
        };
        let Some(row) = self.entries.rows.iter().find(|row| row.element == at) else {
            return Ok(());
        };
        let (kind, id, name) = (row.kind, row.id.clone(), row.name.clone());
        let sure = self.entries.sure.take();
        if let Some(other) = sure.filter(|other| *other != button) {
            other.set_text("Delete")?;
            other.set_class("danger", false)?;
        }
        if button.is(".delete") {
            if sure != Some(button) {
                button.set_text("Really delete?")?;
                button.set("label", format!("Really delete {name}?"))?;
                self.entries.sure = Some(button);
                return button.set_class("danger", true);
            }
            let now = self.stamp(time);
            if let Some(profile) = &mut self.profile {
                let deleted = profile.delete_item(kind.slot, &id, now);
                deleted.map_err(|error| Problem::new(plain(&error)))?;
            }
            self.close(kind)?;
            self.show_entries(time)?;
            return self.save();
        }
        if button.is(".change") {
            return self.open_form(kind, Some(id));
        }
        if button.is(".share") {
            return sender.attach(id, &name, kind.name == "totp");
        }
        if button.is(".show") {
            return self.show_secret(at, button, kind, &id);
        }
        let copied = [
            (".copy-password", "password"),
            (".copy-username", "username"),
            (".copy-public", "publicPem"),
        ];
        if let Some((_, field)) = copied.iter().find(|(class, _)| button.is(class)) {
            let value = self.reveal(kind, &id, field);
            return self.copy(at, &value);
        }
        if button.is(".copy-code") {
            let code = part(at, ".code")?.text().replace(' ', "");
            let code = if code.starts_with('-') { "" } else { &code };
            return self.copy(at, code);
        }
        let done = if button.is(".use") {
            self.use_key(&id, text)
        } else {
            self.show_qr(kind, &id, &name)
        };
        match done {
            Ok(done) => done,
            Err(error) => tell(at, &plain(&error), true),
        }
    }

    /// One field of an entry, or nothing if it has none.
    fn reveal(&self, kind: &Kind, id: &str, field: &str) -> Secret {
        let profile = self.profile.as_ref();
        let item = profile.and_then(|profile| profile.item(kind.slot, id).ok());
        Zeroizing::new(item.map(|item| text(item, field)).unwrap_or_default())
    }

    fn show_secret(&self, at: Element, button: Element, kind: &Kind, id: &str) -> Done {
        let shown = part(at, ".shown")?;
        let is_open = !shown.is_on("hidden");
        let is_note = kind.slot == "notes";
        button.set_text(match (is_open, is_note) {
            (false, _) => "Hide",
            (true, true) => "Read",
            (true, false) => "Show",
        })?;
        if is_open {
            shown.set_text("")?;
            return shown.hide();
        }
        let fields: &[(&str, &str)] = if is_note {
            &[("body", "")]
        } else {
            &[
                ("pickupPassword", "Pickup password: "),
                ("password", "Password: "),
                ("note", "Note: "),
            ]
        };
        let mut lines = Zeroizing::new(String::new());
        for (field, name) in fields {
            let value = self.reveal(kind, id, field);
            if !value.is_empty() {
                if !lines.is_empty() {
                    lines.push('\n');
                }
                lines.push_str(name);
                lines.push_str(&value);
            }
        }
        // Only ever text, never page markup.
        shown.set_text(if lines.is_empty() {
            "Nothing is saved here."
        } else {
            &lines
        })?;
        shown.show()
    }

    fn copy(&mut self, at: Element, value: &str) -> Done {
        if value.is_empty() {
            return tell(at, "There is nothing to copy.", true);
        }
        self.entries.copying = Some((clipboard::write(value), at));
        Ok(())
    }

    pub fn copied(&mut self, number: u32, result: Result<(), clipboard::Error>) -> Done {
        let Some((_, at)) = self
            .entries
            .copying
            .take_if(|(waits_for, _)| *waits_for == number)
        else {
            return Ok(());
        };
        match result {
            Ok(()) => tell(at, "Copied.", false),
            Err(_) => tell(at, "It wasn't copied.", true),
        }
    }

    fn use_key(&self, id: &str, tool: &mut Text) -> Result<Done, Error> {
        let Some(profile) = &self.profile else {
            return Ok(Ok(()));
        };
        let item = profile.item("vault", id)?;
        let private = Zeroizing::new(text(item, "privatePem"));
        let key = if private.is_empty() {
            Key::read(&text(item, "publicPem"))?
        } else {
            Key::read(&private)?
        };
        Ok(tool.use_key(key).and_then(|()| get("#tools")?.show()))
    }

    fn show_qr(&self, kind: &Kind, id: &str, name: &str) -> Result<Done, Error> {
        let Some(profile) = &self.profile else {
            return Ok(Ok(()));
        };
        let item = profile.item(kind.slot, id)?;
        let (link, note) = if kind.name == "wifi" {
            let password = Zeroizing::new(text(item, "password"));
            let is_hidden = item.get("hidden") == Some(&Value::Bool(true));
            let link = wifi::uri(&text(item, "name"), &text(item, "security"), &password, is_hidden)?;
            (link, "Scan this with a phone's camera to join the network.")
        } else {
            let link = account(item)?.to_uri();
            (
                link,
                "Scan this with another authenticator app. It holds the secret, so show it to nobody.",
            )
        };
        Ok(drawing::show(&qr::matrix(&link)?, name, note))
    }

    pub fn clear_entries(&mut self) -> Done {
        self.entries.rows.clear();
        for kind in &KINDS {
            get(kind.list)?.clear()?;
            self.close(kind)?;
        }
        get("#vault-search")?.set_value("")?;
        drawing::clear()
    }
}

/// Says something under an entry.
fn tell(entry: Element, message: &str, is_bad: bool) -> Done {
    let place = part(entry, ".told")?;
    place.set_class("bad", is_bad)?;
    place.set_text(message)?;
    place.show()
}

fn login(mut item: Map<String, Value>, password: &str, is_generated: bool) -> Result<Value, Error> {
    if text(&item, "name").is_empty() {
        return Err(Error::invalid("give the login a name"));
    }
    if !password.is_empty() {
        if item.contains_key("pickupPassword") {
            return Err(Error::invalid("the passwords of a share can't be changed"));
        }
        item.insert("password".to_owned(), json!(password));
        let source = if is_generated { "generator" } else { "manual" };
        item.insert("source".to_owned(), json!(source));
    }
    item.entry("source").or_insert(json!("manual"));
    item.insert("type".to_owned(), json!("login"));
    Ok(Value::Object(item))
}

fn network(mut item: Map<String, Value>, security: &str, password: &str) -> Result<Value, Error> {
    if security == "none" {
        item.insert("password".to_owned(), Value::Null);
    } else if !password.is_empty() {
        if password.chars().count() > wifi::MAX_PASSWORD {
            return Err(Error::invalid("a Wi-Fi password has at most 64 characters"));
        }
        item.insert("password".to_owned(), json!(password));
    }
    // The same rules as for its QR code, so that every saved network has one.
    let saved = Zeroizing::new(text(&item, "password"));
    wifi::uri(&text(&item, "name"), security, &saved, false)?;
    item.insert("security".to_owned(), json!(security));
    item.insert("type".to_owned(), json!("wifi"));
    Ok(Value::Object(item))
}

fn key(mut item: Map<String, Value>, pem: &str) -> Result<Value, Error> {
    let key = Key::read(pem)?;
    let public = key.public();
    if text(&item, "name").is_empty() {
        item.insert("name".to_owned(), json!("Imported key"));
    }
    item.insert("type".to_owned(), json!("rsa"));
    item.insert("bits".to_owned(), json!(key.bits()));
    item.insert("fingerprint".to_owned(), json!(rsa_hybrid::fingerprint(&public)));
    item.insert("publicPem".to_owned(), json!(rsa_hybrid::public_to_pem(&public)?));
    let private = key.private_pem()?;
    item.insert("hasPrivate".to_owned(), json!(private.is_some()));
    if let Some(private) = private {
        item.insert("privatePem".to_owned(), json!(private.as_str()));
    }
    Ok(Value::Object(item))
}

/// Takes what is typed in a control for a secret.
pub fn secret(id: &str) -> Result<Secret, Problem> {
    Ok(Zeroizing::new(take(id)?))
}
