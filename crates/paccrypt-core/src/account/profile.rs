//! The unlocked profile, held inside WASM: keys plus every decrypted slot document.
//! JavaScript gets **redacted views**; secret fields are revealed one at a time on request.

use super::doc;
use super::envelope::{self, Envelope};
use super::keyring::{Keyring, Unlocked};
use super::keys;
use super::{is_data_slot, Binding, DATA_SLOTS};
use crate::error::{Error, Result};
use crate::kdf::Argon2Params;
use crate::util::{hex, random_bytes};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// Item fields that never appear in views. They are revealed only through `reveal`.
pub const SECRET_FIELDS: &[&str] = &[
    "secret",
    "password",
    "pickupPassword",
    "privatePem",
    "seed",
    "releaseCode",
    "otpSecret",
    "identitySecret",
    "cardKey",
];

pub fn redact(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| {
                    if SECRET_FIELDS.contains(&k.as_str()) && !x.is_null() {
                        (k.clone(), json!({"$secret": true}))
                    } else {
                        (k.clone(), redact(x))
                    }
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
        other => other.clone(),
    }
}

pub struct Profile {
    pub binding: Binding,
    pub keyring: Keyring,
    keys: Unlocked,
    pub device_id: String,
    docs: BTreeMap<String, Value>,
    revs: BTreeMap<String, u64>,
    dirty: BTreeSet<String>,
}

impl Drop for Profile {
    fn drop(&mut self) {
        // Keys zeroize themselves (Zeroizing). Wipe decrypted string contents too.
        for d in self.docs.values_mut() {
            wipe(d);
        }
    }
}

pub(crate) fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => zeroize::Zeroize::zeroize(s),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(m) => m.values_mut().for_each(wipe),
        _ => {}
    }
}

pub fn new_id() -> String {
    hex(&random_bytes::<8>())
}

impl Profile {
    pub fn new(binding: Binding, keyring: Keyring, keys: Unlocked, device_id: &str) -> Self {
        let mut docs = BTreeMap::new();
        for s in DATA_SLOTS {
            docs.insert(s.to_string(), doc::empty(s));
        }
        Profile {
            binding,
            keyring,
            keys,
            device_id: device_id.into(),
            docs,
            revs: BTreeMap::new(),
            dirty: BTreeSet::new(),
        }
    }

    pub fn can_manage_keys(&self) -> bool {
        self.keys.mk.is_some()
    }

    /// The PacCrypt server sign-in key, when the passphrase was used to unlock.
    pub fn auth_key(&self) -> Option<&crate::kdf::Key32> {
        self.keys.auth.as_ref()
    }

    fn check_slot(slot: &str) -> Result<()> {
        if is_data_slot(slot) {
            Ok(())
        } else {
            Err(Error::invalid(format!("unknown slot {slot}")))
        }
    }

    fn key(&self, slot: &str) -> crate::kdf::Key32 {
        keys::slot_key(&self.keys.dk, slot)
    }

    /// Opens an envelope with the current DK, or an earlier one after a re-key that hasn't
    /// re-sealed every slot yet. The bool says an earlier key was needed (re-seal it).
    fn open_any(&self, slot: &str, e: &Envelope) -> Result<(Value, bool)> {
        match envelope::open(&self.key(slot), slot, &self.binding, e) {
            Ok(d) => Ok((d, false)),
            Err(first) => {
                for (_, dk) in &self.keys.prev {
                    if let Ok(d) = envelope::open(&keys::slot_key(dk, slot), slot, &self.binding, e) {
                        return Ok((d, true));
                    }
                }
                Err(first)
            }
        }
    }

    /// Loads a slot from its stored envelope (or starts it empty).
    pub fn load(&mut self, slot: &str, env: Option<&Envelope>) -> Result<()> {
        Self::check_slot(slot)?;
        match env {
            None => {
                self.docs.insert(slot.into(), doc::empty(slot));
                self.revs.insert(slot.into(), 0);
            }
            Some(e) => {
                let (d, old_key) = self.open_any(slot, e)?;
                self.docs.insert(slot.into(), d);
                self.revs.insert(slot.into(), e.rev);
                if old_key {
                    self.dirty.insert(slot.into());
                    return Ok(());
                }
            }
        }
        self.dirty.remove(slot);
        Ok(())
    }

    /// Merges another device's envelope. Returns true if anything changed locally.
    pub fn merge_remote(&mut self, slot: &str, env: &Envelope) -> Result<bool> {
        Self::check_slot(slot)?;
        let (remote, old_key) = self.open_any(slot, env)?;
        if old_key {
            self.dirty.insert(slot.into());
        }
        let local = self.docs.entry(slot.into()).or_insert_with(|| doc::empty(slot));
        let changed = doc::merge(local, &remote);
        let rev = self.revs.entry(slot.into()).or_insert(0);
        // If we now hold something the remote doesn't, it needs writing back.
        let mut probe = remote.clone();
        if doc::merge(&mut probe, local) {
            self.dirty.insert(slot.into());
        }
        *rev = (*rev).max(env.rev);
        Ok(changed)
    }

    pub fn seal(&mut self, slot: &str, now: u64) -> Result<Envelope> {
        Self::check_slot(slot)?;
        let rev = self.revs.get(slot).copied().unwrap_or(0) + 1;
        let key = self.key(slot);
        let d = self.docs.get_mut(slot).expect("slot loaded");
        doc::compact(slot, d, now);
        let env = envelope::seal(&key, slot, &self.binding, rev, d);
        self.revs.insert(slot.into(), rev);
        self.dirty.remove(slot);
        Ok(env)
    }

    pub fn dirty(&self) -> Vec<String> {
        self.dirty.iter().cloned().collect()
    }

    pub fn rev(&self, slot: &str) -> u64 {
        self.revs.get(slot).copied().unwrap_or(0)
    }

    /// Redacted view of a slot, with tombstones removed.
    pub fn view(&self, slot: &str) -> Result<Value> {
        Self::check_slot(slot)?;
        let d = &self.docs[slot];
        if slot == "profile" {
            let fields = d["fields"].as_object().cloned().unwrap_or_default();
            return Ok(Value::Object(
                fields.into_iter().map(|(k, v)| (k, redact(&v["v"]))).collect(),
            ));
        }
        let items: Vec<Value> = d["items"]
            .as_object()
            .map(|m| {
                m.values()
                    .filter(|v| !v.get("deleted").and_then(Value::as_bool).unwrap_or(false))
                    .map(redact)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Value::Array(items))
    }

    /// Creates or updates an item. Fields set to `{"$keep": true}` keep their stored value
    /// (so the UI can edit a login without ever seeing its password). Returns the id.
    pub fn put_item(&mut self, slot: &str, mut item: Value, now: u64) -> Result<String> {
        Self::check_slot(slot)?;
        if slot == "profile" {
            return Err(Error::invalid("use set_field for the profile"));
        }
        let obj = item
            .as_object_mut()
            .ok_or_else(|| Error::invalid("an item must be an object"))?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(new_id);
        let items = self.docs.get_mut(slot).unwrap()["items"].as_object_mut().unwrap();
        if let Some(Value::Object(prev)) = items.get(&id) {
            for (k, v) in obj.iter_mut() {
                // `$keep`, or a redacted marker echoed back from a view, keeps the stored value.
                if v.get("$keep").is_some() || v.get("$secret").is_some() {
                    *v = prev.get(k).cloned().unwrap_or(Value::Null);
                }
            }
            if obj.get("created").is_none() {
                if let Some(c) = prev.get("created") {
                    obj.insert("created".into(), c.clone());
                }
            }
        } else {
            obj.retain(|_, v| v.get("$keep").is_none() && v.get("$secret").is_none());
            obj.entry("created").or_insert(json!(now));
        }
        obj.insert("id".into(), json!(id));
        obj.insert("updatedAt".into(), json!(now));
        obj.insert("dev".into(), json!(self.device_id));
        obj.remove("deleted");
        items.insert(id.clone(), item);
        self.dirty.insert(slot.into());
        Ok(id)
    }

    /// Adds many items at once, or none if the slot would then be too big to save.
    pub fn add_items(&mut self, slot: &str, items: Vec<Value>, now: u64, max_bytes: usize) -> Result<()> {
        let was_dirty = self.dirty.contains(slot);
        let mut ids = vec![];
        for it in items {
            ids.push(self.put_item(slot, it, now)?);
        }
        if envelope::sealed_len(&self.docs[slot]) <= max_bytes {
            return Ok(());
        }
        let map = self.docs.get_mut(slot).unwrap()["items"].as_object_mut().unwrap();
        for id in ids {
            if let Some(mut v) = map.remove(&id) {
                wipe(&mut v);
            }
        }
        if !was_dirty {
            self.dirty.remove(slot);
        }
        Err(Error::invalid(
            "there isn't enough room in your vault for all of that, so nothing was imported",
        ))
    }

    pub fn delete_item(&mut self, slot: &str, id: &str, now: u64) -> Result<()> {
        Self::check_slot(slot)?;
        let items = self.docs.get_mut(slot).unwrap()["items"].as_object_mut().unwrap();
        if let Some(Value::Object(m)) = items.get_mut(id) {
            for v in m.values_mut() {
                wipe(v);
            }
        }
        items.insert(
            id.into(),
            json!({"id": id, "deleted": true, "updatedAt": now, "dev": self.device_id}),
        );
        self.dirty.insert(slot.into());
        Ok(())
    }

    /// Deletes the saved passwords of every PacShare that has ended: past its expiry date, or
    /// revoked. They open nothing any more. Returns how many entries went.
    pub fn drop_ended_passwords(&mut self, now: u64) -> Result<usize> {
        let items = self.docs["vault"]["items"].as_object().unwrap();
        let live = |v: &Value| !v.get("deleted").and_then(Value::as_bool).unwrap_or(false);
        let past = |v: &Value| (1..=now).contains(&v["expires"].as_u64().unwrap_or(0));
        let ended: Vec<String> = items
            .iter()
            .filter(|(_, v)| live(v) && v["type"] == "login" && v["pickupPassword"].is_string())
            .filter(|(_, v)| {
                // The share decides too: it is what gets revoked, and entries made before 1.0
                // have no date of their own.
                let share = v["shareId"].as_str().and_then(|id| {
                    items
                        .values()
                        .find(|s| live(s) && s["type"] == "share" && s["shareId"] == id)
                });
                past(v) || share.is_some_and(|s| s["status"] == "revoked" || past(s))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ended {
            self.delete_item("vault", id, now)?;
        }
        Ok(ended.len())
    }

    pub fn set_field(&mut self, key: &str, value: Value, now: u64) -> Result<()> {
        if key.is_empty() || key.len() > 64 {
            return Err(Error::invalid("bad field name"));
        }
        let fields = self.docs.get_mut("profile").unwrap()["fields"]
            .as_object_mut()
            .unwrap();
        fields.insert(key.into(), json!({"v": value, "t": now, "dev": self.device_id}));
        self.dirty.insert("profile".into());
        Ok(())
    }

    pub fn item(&self, slot: &str, id: &str) -> Result<&Map<String, Value>> {
        Self::check_slot(slot)?;
        self.docs[slot]["items"]
            .get(id)
            .and_then(Value::as_object)
            .filter(|m| !m.get("deleted").and_then(Value::as_bool).unwrap_or(false))
            .ok_or_else(|| Error::invalid("no such item"))
    }

    /// The one way a secret field leaves the profile: an explicit reveal or copy.
    pub fn reveal(&self, slot: &str, id: &str, field: &str) -> Result<Zeroizing<String>> {
        let v = self
            .item(slot, id)?
            .get(field)
            .ok_or_else(|| Error::invalid("no such field"))?;
        Ok(Zeroizing::new(match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }))
    }

    /// Every slot document, for backups and for moving a guest profile into an account.
    pub fn export_docs(&self) -> Value {
        Value::Object(self.docs.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    /// Merges documents from a backup or a guest profile into this one.
    pub fn import_docs(&mut self, docs: &Value) -> Result<Vec<String>> {
        let m = docs
            .as_object()
            .ok_or_else(|| Error::invalid("backup has no documents"))?;
        let mut changed = vec![];
        for (slot, d) in m {
            if !is_data_slot(slot) {
                continue;
            }
            let local = self.docs.entry(slot.clone()).or_insert_with(|| doc::empty(slot));
            if doc::merge(local, d) {
                self.dirty.insert(slot.clone());
                changed.push(slot.clone());
            }
        }
        Ok(changed)
    }

    fn after_rekey(&mut self, keys: Unlocked) {
        self.keys = keys;
        for s in DATA_SLOTS {
            self.dirty.insert(s.into());
        }
    }

    /// New passphrase: re-keys everything and returns the new recovery code.
    pub fn set_passphrase(
        &mut self,
        new_pass: &str,
        params: Argon2Params,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        let (keys, code) = self
            .keyring
            .set_passphrase(&self.keys, &self.binding, new_pass, params, now)?;
        self.after_rekey(keys);
        Ok(code)
    }

    /// New recovery code, or "revoke all devices": re-keys everything (new MK, DK and
    /// recovery code), drops every device wrap and marks every slot for re-sealing.
    pub fn rekey(&mut self, now: u64) -> Result<Zeroizing<String>> {
        let (keys, code) = self.keyring.rekey_all(&self.keys, &self.binding, now)?;
        self.after_rekey(keys);
        Ok(code)
    }

    pub fn enroll_device(
        &mut self,
        name: &str,
        pin: &str,
        params: Argon2Params,
        now: u64,
        days: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, super::keyring::DeviceWrap)> {
        let id = self.device_id.clone();
        self.keyring
            .enroll_device(&self.keys, &self.binding, &id, name, pin, params, now, days)
    }

    pub fn identity_secret_key(&self, purpose: &str) -> crate::kdf::Key32 {
        crate::kdf::hkdf_sha256(
            self.keys.dk.as_ref(),
            b"paccrypt/purpose",
            format!("paccrypt/{purpose}/v1|{}", self.binding.tag()).as_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: Argon2Params = Argon2Params::TEST;

    fn new_profile(dev: &str) -> (Profile, String) {
        let b = Binding::new("pixelfox", "2025-06-02");
        let (kr, keys, code) = Keyring::create(&b, "pass", P, 1).unwrap();
        (Profile::new(b, kr, keys, dev), code.to_string())
    }

    #[test]
    fn both_share_passwords_are_secret() {
        let (mut p, _) = new_profile("A");
        let e =
            json!({"type": "login", "name": "PacShare", "password": "enc-pw", "pickupPassword": "pick-pw"});
        let id = p.put_item("vault", e, 10).unwrap();
        let v = p.view("vault").unwrap().to_string();
        assert!(!v.contains("enc-pw") && !v.contains("pick-pw"));
        assert_eq!(
            p.reveal("vault", &id, "pickupPassword").unwrap().as_str(),
            "pick-pw"
        );
    }

    #[test]
    fn a_shares_passwords_go_when_it_ends_and_nothing_else_does() {
        let (mut p, _) = new_profile("A");
        let mut put = |v: Value| p.put_item("vault", v, 10).unwrap();
        let share = |id: &str, status: &str, expires: u64| json!({"type": "share", "shareId": id, "status": status, "expires": expires});
        let pair = |id: &str, expires: Value| json!({"type": "login", "shareId": id, "expires": expires, "password": "enc-pw", "pickupPassword": "pick-pw"});
        put(share("PS-LIVE", "waiting", 100));
        put(share("PS-GONE", "revoked", 0));
        put(share("PS-OLD", "released", 50));
        let live = put(pair("PS-LIVE", json!(100)));
        let forever = put(pair("PS-NONE", json!(0)));
        let revoked = put(pair("PS-GONE", json!(0)));
        // Saved before entries had a date: the share's own date counts.
        let undated = put(pair("PS-OLD", Value::Null));
        // An ordinary login is never touched, whatever its fields say.
        let login = put(json!({"type": "login", "shareId": "PS-GONE", "expires": 1, "password": "mine"}));

        assert_eq!(p.drop_ended_passwords(49).unwrap(), 1);
        assert!(p.item("vault", &revoked).is_err());
        assert_eq!(p.drop_ended_passwords(50).unwrap(), 1);
        assert!(p.item("vault", &undated).is_err());
        assert_eq!(p.drop_ended_passwords(99).unwrap(), 0);
        assert!(p.item("vault", &live).is_ok());
        assert_eq!(p.drop_ended_passwords(100).unwrap(), 1);
        for id in [&forever, &login] {
            assert!(p.item("vault", id).is_ok());
        }
        let left = p.export_docs().to_string();
        assert_eq!(left.matches("pick-pw").count(), 1);
    }

    #[test]
    fn items_redaction_reveal_and_keep() {
        let (mut p, _) = new_profile("A");
        let id = p
            .put_item(
                "vault",
                json!({"type": "login", "site": "itch.io", "password": "hunter2"}),
                10,
            )
            .unwrap();
        let v = p.view("vault").unwrap();
        assert_eq!(v[0]["site"], "itch.io");
        assert_eq!(v[0]["password"], json!({"$secret": true}));
        assert!(!v.to_string().contains("hunter2"));
        assert_eq!(p.reveal("vault", &id, "password").unwrap().as_str(), "hunter2");
        p.put_item(
            "vault",
            json!({"id": id, "type": "login", "site": "itch.io!", "password": {"$keep": true}}),
            11,
        )
        .unwrap();
        assert_eq!(p.reveal("vault", &id, "password").unwrap().as_str(), "hunter2");
        p.delete_item("vault", &id, 12).unwrap();
        assert_eq!(p.view("vault").unwrap().as_array().unwrap().len(), 0);
        assert!(p.reveal("vault", &id, "password").is_err());
    }

    #[test]
    fn add_items_is_all_or_nothing() {
        let (mut p, _) = new_profile("A");
        let many = || -> Vec<Value> {
            (0..50)
                .map(|i| json!({"type": "login", "name": format!("n{i}"), "password": new_id()}))
                .collect()
        };
        assert!(p.add_items("vault", many(), 1, 500).is_err());
        assert_eq!(p.view("vault").unwrap().as_array().unwrap().len(), 0);
        assert!(p.dirty().is_empty());
        p.add_items("vault", many(), 1, 100_000).unwrap();
        assert_eq!(p.view("vault").unwrap().as_array().unwrap().len(), 50);
        let real = serde_json::to_string(&p.seal("vault", 1).unwrap()).unwrap().len();
        assert!(envelope::sealed_len(&p.docs["vault"]) >= real);
    }

    #[test]
    fn two_devices_edit_and_merge() {
        let (mut a, _) = new_profile("A");
        let kr = a.keyring.clone();
        let keys_b = kr.unlock_passphrase(&a.binding, "pass").unwrap();
        let mut b = Profile::new(a.binding.clone(), kr, keys_b, "B");
        let x = a.put_item("notes", json!({"title": "from A"}), 100).unwrap();
        let env_a = a.seal("notes", 100).unwrap();
        b.load("notes", Some(&env_a)).unwrap();
        b.put_item("notes", json!({"title": "from B"}), 200).unwrap();
        b.put_item("notes", json!({"id": x, "title": "A's note, edited on B"}), 201)
            .unwrap();
        a.put_item("notes", json!({"title": "second from A"}), 150)
            .unwrap();
        a.set_field("nickname", json!("Fox"), 150).unwrap();
        let env_b = b.seal("notes", 202).unwrap();
        assert!(a.merge_remote("notes", &env_b).unwrap());
        let titles: BTreeSet<String> = a
            .view("notes")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["title"].as_str().unwrap().into())
            .collect();
        assert_eq!(
            titles,
            ["A's note, edited on B", "from B", "second from A"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        );
        // A holds an item B doesn't, so A must write back.
        assert!(a.dirty().contains(&"notes".to_string()));
        assert_eq!(a.view("profile").unwrap()["nickname"], "Fox");
    }

    #[test]
    fn rotation_reseals_and_backup_docs_round_trip() {
        let (mut p, _) = new_profile("A");
        p.put_item("vault", json!({"secret": "JBSWY3DPEHPK3PXP", "type": "totp"}), 1)
            .unwrap();
        let old = p.seal("vault", 1).unwrap();
        p.rekey(2).unwrap();
        assert!(p.dirty().len() == DATA_SLOTS.len());
        let new = p.seal("vault", 3).unwrap();
        // A slot still sealed under the old DK (re-key stopped partway) opens and is queued
        // for re-sealing rather than lost.
        p.load("vault", Some(&old)).unwrap();
        assert!(p.dirty().contains(&"vault".to_string()));
        assert_eq!(p.view("vault").unwrap().as_array().unwrap().len(), 1);
        // A profile that only holds the new keys (PIN unlock) can't open the old one.
        let (secret, w) = p.enroll_device("Mac", "123456", P, 4, 30).unwrap();
        let q = p
            .keyring
            .unlock_device(&p.binding, &w, &secret, "123456", 5)
            .unwrap();
        let mut pq = Profile::new(p.binding.clone(), p.keyring.clone(), q, "A");
        assert!(pq.load("vault", Some(&old)).is_err());
        pq.load("vault", Some(&new)).unwrap();
        p.load("vault", Some(&new)).unwrap();
        let docs = p.export_docs();
        let (mut q, _) = new_profile("Q");
        assert_eq!(q.import_docs(&docs).unwrap(), vec!["vault".to_string()]);
        assert_eq!(q.view("vault").unwrap().as_array().unwrap().len(), 1);
    }

    #[test]
    fn pin_unlock_cannot_manage_keys() {
        let (mut p, _) = new_profile("A");
        let (secret, w) = p.enroll_device("Mac", "123456", P, 1, 30).unwrap();
        let q = p
            .keyring
            .unlock_device(&p.binding, &w, &secret, "123456", 2)
            .unwrap();
        let mut pq = Profile::new(p.binding.clone(), p.keyring.clone(), q, "A");
        assert!(!pq.can_manage_keys());
        assert_eq!(pq.set_passphrase("x", P, 3).unwrap_err().code(), "locked");
        assert_eq!(pq.rekey(3).unwrap_err().code(), "locked");
    }
}
