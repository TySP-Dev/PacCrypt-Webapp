//! What the vault keeps about shares: their release codes, and their passwords if wanted.

use paccrypt_core::{
    Error,
    item::Shared,
    totp::{Account, HashAlg},
};
use quilt_site::{Done, Element, Problem, get};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{Secret, Vault, entries::account, part};
use crate::{code::spaced, names, plain, time::Time};

/// Longest that a share can hold codes, in minutes.
const MOST_MINUTES: u64 = 8 * 60;
/// How often ended shares are looked for, in seconds.
const TIDY_EVERY: f64 = 60.0;

/// A share that the visitor made, on the page.
struct Row {
    element: Element,
    id: String,
    account: Option<Account>,
}

#[derive(Default)]
pub struct Shares {
    rows: Vec<Row>,
    sure: Option<Element>,
    /// When the ended ones were last looked for, on the page's own clock.
    tidied: Option<f64>,
}

fn text<'a>(item: &'a Map<String, Value>, field: &str) -> &'a str {
    item.get(field).and_then(Value::as_str).unwrap_or_default()
}

fn number(item: &Map<String, Value>, field: &str) -> u64 {
    item.get(field).and_then(Value::as_u64).unwrap_or(0)
}

/// The authenticator that opens a share, if it asks for one.
fn gate(item: &Map<String, Value>) -> Option<Account> {
    let secret = Zeroizing::new(text(item, "otpSecret").to_owned());
    (!secret.is_empty()).then(|| Account {
        issuer: "PacShare".to_owned(),
        label: text(item, "shareId").to_owned(),
        alg: HashAlg::Sha1,
        digits: 6,
        period: 30,
        secret,
    })
}

impl Vault {
    /// An entry as it is sent to someone else. A 2FA code only goes along as codes for some
    /// minutes, never as its secret.
    pub fn shared(&self, id: &str, minutes: u64, now: Option<u64>) -> Result<Shared, Error> {
        let profile = self
            .profile
            .as_ref()
            .ok_or_else(|| Error::Locked(String::new()))?;
        let item = profile.item("vault", id)?;
        if text(item, "type") != "totp" {
            return Shared::from_vault(item);
        }
        let now = now.ok_or_else(|| Error::invalid("sharing codes needs the time"))?;
        Shared::from_account(&account(item)?, now, minutes.min(MOST_MINUTES))
    }

    /// Keeps a share that was just made, and its passwords if there are any. Both or neither.
    pub fn record_share(
        &mut self,
        share: Value,
        passwords: Option<Value>,
        time: &mut Time,
    ) -> Result<(), Problem> {
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Err(Problem::new("the vault is locked"));
        };
        for item in [Some(share), passwords].into_iter().flatten() {
            let put = profile.put_item("vault", item, now);
            put.map_err(|error| Problem::new(plain(&error)))?;
        }
        self.show_entries(time)?;
        self.save()
    }

    /// Shows the shares that the visitor made.
    pub fn show_shares(&mut self, time: &mut Time) -> Done {
        self.shares.rows.clear();
        self.shares.sure = None;
        let now = time.now().unwrap_or(0) * 1000;
        // A vault that is locking still has its keys until the last change is on the disk.
        let items = if self.is_open() {
            self.items("vault")
        } else {
            Vec::new()
        };
        let mut items: Vec<_> = items
            .into_iter()
            .filter_map(|item| match item {
                Value::Object(item) if item.get("type") == Some(&json!("share")) => Some(item),
                _ => None,
            })
            .collect();
        items.sort_by_key(|item| std::cmp::Reverse(number(item, "created")));
        let list = get("#shares-list")?;
        let row = "<column .entry><row><column .grow><strong .entry-name></><span .about></></><span .pill .state></></><row .line .gate hidden><span>Authenticator code <strong .share-code></></><span .left></></><p .secret .release hidden></><row><button .share-do .reveal .yellow>Show release code</><button .share-do .released .quiet>Mark released</><button .share-do .revoke .quiet>Revoke</></></>";
        list.set_content(&row.repeat(items.len()))?;
        for (element, item) in list.children().into_iter().zip(&items) {
            let ends = number(item, "expires");
            let (state, class) = match text(item, "status") {
                "revoked" => ("revoked", "bad"),
                _ if ends > 0 && now >= ends => ("ended", "bad"),
                "waiting" => ("waiting for its code", ""),
                "released" => ("released", "good"),
                _ => ("open", "good"),
            };
            let id = text(item, "shareId");
            part(element, ".entry-name")?.set_text(format!("{id}  {}", text(item, "label")))?;
            let size = names::size(number(item, "size") as usize);
            let end = match ends {
                0 => "never ends".to_owned(),
                ends => format!("ends {}", crate::time::day(ends / 1000)),
            };
            part(element, ".about")?.set_text(format!("{size}, {end}"))?;
            let pill = part(element, ".state")?;
            pill.set_text(state)?;
            if !class.is_empty() {
                pill.set_class(class, true)?;
            }
            let is_over = class == "bad";
            let has_code = item.get("release") == Some(&Value::Bool(true)) && !is_over;
            let is_waiting = has_code && text(item, "status") == "waiting";
            for (class, is_shown) in [
                (".reveal", has_code),
                (".released", is_waiting),
                // Once the code is out, taking it back would promise too much.
                (".revoke", is_waiting),
            ] {
                let button = part(element, class)?;
                button.set("label", format!("{} for {id}", button.text()))?;
                if !is_shown {
                    button.hide()?;
                }
            }
            let entry = text(item, "id").to_owned();
            let profile = self.profile.as_ref();
            let kept = profile.and_then(|profile| profile.item("vault", &entry).ok());
            let account = kept.filter(|_| !is_over).and_then(gate);
            if account.is_some() {
                part(element, ".gate")?.show()?;
            }
            self.shares.rows.push(Row {
                element,
                id: entry,
                account,
            });
        }
        if items.is_empty() {
            let hint = if self.is_open() {
                "Shares that you make show here, with their release codes."
            } else {
                "Open your vault to see the shares that you made."
            };
            list.append("<p .hint></>")?.set_text(hint)?;
        }
        self.show_share_codes(time)
    }

    pub fn show_share_codes(&self, time: &mut Time) -> Done {
        for row in &self.shares.rows {
            let Some(account) = &row.account else { continue };
            let left = part(row.element, ".left")?;
            let Some(now) = time.now() else {
                left.set_text("needs the time")?;
                continue;
            };
            let code = account.code(now).map_err(|error| Problem::new(plain(&error)))?;
            part(row.element, ".share-code")?.set_text(spaced(&code))?;
            left.set_text(format!("{}s", account.remaining(now)))?;
        }
        Ok(())
    }

    pub fn use_share(&mut self, button: Element, time: &mut Time) -> Done {
        let Some(at) = button.around(".entry") else {
            return Ok(());
        };
        let Some(row) = self.shares.rows.iter().find(|row| row.element == at) else {
            return Ok(());
        };
        let id = row.id.clone();
        let sure = self.shares.sure.take();
        if button.is(".reveal") {
            let place = part(at, ".release")?;
            if !place.is_on("hidden") {
                place.set_text("")?;
                button.set_text("Show release code")?;
                return place.hide();
            }
            place.set_text(self.release_code(&id).as_str())?;
            button.set_text("Hide release code")?;
            return place.show();
        }
        if button.is(".revoke") && sure != Some(button) {
            self.shares.sure = Some(button);
            button.set_text("Really revoke?")?;
            return button.set_class("danger", true);
        }
        let is_revoked = button.is(".revoke");
        let now = self.stamp(time);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        let changed = profile.item("vault", &id).cloned().and_then(|mut item| {
            if is_revoked {
                item.insert("status".to_owned(), json!("revoked"));
                item.insert("releaseCode".to_owned(), Value::Null);
                item.insert("otpSecret".to_owned(), Value::Null);
            } else {
                item.insert("status".to_owned(), json!("released"));
            }
            profile.put_item("vault", Value::Object(item), now)?;
            // Its passwords open nothing any more.
            profile.drop_ended_passwords(now)
        });
        changed.map_err(|error| Problem::new(plain(&error)))?;
        self.show_entries(time)?;
        self.save()
    }

    fn release_code(&self, id: &str) -> Secret {
        let profile = self.profile.as_ref();
        let code = profile.and_then(|profile| profile.reveal("vault", id, "releaseCode").ok());
        code.unwrap_or_default()
    }

    /// Deletes the passwords of shares that ended.
    pub fn tidy_shares(&mut self, time: &mut Time) -> Done {
        let clock = quilt_site::system::now();
        if self.shares.tidied.is_some_and(|at| clock - at < TIDY_EVERY) {
            return Ok(());
        }
        let Some(now) = time.now() else {
            return Ok(());
        };
        self.shares.tidied = Some(clock);
        let Some(profile) = &mut self.profile else {
            return Ok(());
        };
        let ended = profile.drop_ended_passwords(now * 1000);
        if ended.map_err(|error| Problem::new(plain(&error)))? > 0 {
            self.show_entries(time)?;
            return self.save();
        }
        Ok(())
    }
}
