//! The `keyring` save slot: KDF parameters, AK, and the wrapped keys. It is "header only":
//! AK sits in it unencrypted, protected by the slot being readable only through the account.

use super::keys::{self, Wrapped};
use super::Binding;
use crate::error::{Error, Result};
use crate::kdf::{Argon2Params, Key32};
use crate::util::{b64url, random_bytes, unb64url};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfInfo {
    pub alg: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
}

impl KdfInfo {
    /// Stretches a passphrase with these costs and this salt.
    pub fn pass_key(&self, passphrase: &str) -> Result<Key32> {
        keys::pass_key(passphrase, &unb64url(&self.salt)?, self.params()?)
    }

    /// The least a PacCrypt account accepts. The costs come from a server at sign-in, so without
    /// this floor a hostile one could ask for a cheap hash of the master password.
    pub fn check_floor(&self) -> Result<()> {
        let min = Argon2Params::PROFILE;
        if self.alg != "argon2id" || self.m < min.m_kib || self.t < min.t || unb64url(&self.salt)?.len() != 16
        {
            return Err(Error::invalid(
                "the server asked for weak key settings; sign-in was stopped",
            ));
        }
        self.params().map(|_| ())
    }

    fn params(&self) -> Result<Argon2Params> {
        if self.alg != "argon2id" {
            return Err(Error::Unsupported(format!("KDF {}", self.alg)));
        }
        Ok(Argon2Params {
            m_kib: self.m,
            t: self.t,
            p: self.p,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub added: u64,
    pub last_unlock: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Keyring {
    pub v: u32,
    pub kind: String,
    pub rev: u64,
    pub ak: String,
    pub kdf: KdfInfo,
    /// MK under PMK.
    pub wrap_pmk: Wrapped,
    /// MK under the recovery key.
    pub wrap_rec: Wrapped,
    /// DK under MK.
    pub wrap_dk: Wrapped,
    pub dk_id: String,
    /// Earlier DKs, wrapped under the current MK, so slots still sealed under them can be
    /// opened and re-sealed after a re-key that stopped partway (at most `MAX_PREV`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prev_dk: Vec<PrevDk>,
    pub devices: Vec<DeviceRecord>,
    /// Chat identity public keys (PLAN §6.2), filled in by the chat feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<serde_json::Value>,
    pub created: u64,
    pub updated: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PrevDk {
    pub id: String,
    pub wrap: Wrapped,
}

pub const MAX_PREV: usize = 3;

/// Keys held in memory while unlocked. `mk` is only present after a passphrase or recovery
/// unlock; a PIN unlock yields DK alone, so it can't change the passphrase or rotate keys.
/// `pmk` is only present after a passphrase unlock (or a new passphrase): re-keying needs it.
pub struct Unlocked {
    pub ak: Key32,
    pub mk: Option<Key32>,
    pub pmk: Option<Key32>,
    /// Sign-in key for a PacCrypt server (`keys::auth_key`). Present whenever `pmk` is.
    pub auth: Option<Key32>,
    pub dk: Key32,
    /// Earlier DKs (id, key), newest first.
    pub prev: Vec<(String, Key32)>,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unlocked { .. }")
    }
}

/// What JS stores in IndexedDB for quick unlock. Not secret on its own.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceWrap {
    pub device_id: String,
    pub dk_id: String,
    pub kdf: KdfInfo,
    pub wrap: Wrapped,
    pub expires: u64,
}

fn aad(kind: &str, b: &Binding) -> String {
    format!("paccrypt/{kind}|{}", b.tag())
}

impl Keyring {
    /// New profile. Returns the keyring, the unlocked keys and the recovery code (show it once).
    pub fn create(
        b: &Binding,
        passphrase: &str,
        params: Argon2Params,
        now: u64,
    ) -> Result<(Keyring, Unlocked, Zeroizing<String>)> {
        let ak = keys::random_key();
        let mk = keys::random_key();
        let dk = keys::random_key();
        let salt = random_bytes::<16>();
        let pk = keys::pass_key(passphrase, &salt, params)?;
        let pmk = keys::pmk(&ak, &pk, b);
        let (code_bytes, code_text) = keys::new_recovery_code();
        let rk = keys::recovery_key(&code_bytes, &ak, b);
        let kr = Keyring {
            v: 1,
            kind: "keyring".into(),
            rev: 1,
            ak: b64url(ak.as_ref()),
            kdf: KdfInfo {
                alg: "argon2id".into(),
                m: params.m_kib,
                t: params.t,
                p: params.p,
                salt: b64url(&salt),
            },
            wrap_pmk: keys::wrap(&pmk, mk.as_ref(), &aad("mk/pmk", b)),
            wrap_rec: keys::wrap(&rk, mk.as_ref(), &aad("mk/rec", b)),
            wrap_dk: keys::wrap(&mk, dk.as_ref(), &aad("dk/mk", b)),
            dk_id: keys::key_id(&dk),
            prev_dk: vec![],
            devices: vec![],
            identity: None,
            created: now,
            updated: now,
        };
        Ok((
            kr,
            Unlocked {
                ak,
                mk: Some(mk),
                pmk: Some(pmk),
                auth: Some(keys::auth_key(&pk)),
                dk,
                prev: vec![],
            },
            code_text,
        ))
    }

    pub fn parse(json: &str) -> Result<Keyring> {
        let k: Keyring = serde_json::from_str(json).map_err(|e| Error::invalid(format!("keyring: {e}")))?;
        if k.v != 1 || k.kind != "keyring" {
            return Err(Error::Unsupported("keyring version".into()));
        }
        Ok(k)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("keyring serialises")
    }

    pub fn ak(&self) -> Result<Key32> {
        let v = unb64url(&self.ak)?;
        let arr: [u8; 32] = v
            .as_slice()
            .try_into()
            .map_err(|_| Error::invalid("account key has the wrong length"))?;
        Ok(Zeroizing::new(arr))
    }

    fn open_dk(&self, mk: &Key32, b: &Binding) -> Result<Key32> {
        keys::unwrap32(mk, &self.wrap_dk, &aad("dk/mk", b))
            .map_err(|_| Error::invalid("the keyring is damaged"))
    }

    fn open_prev(&self, mk: &Key32, b: &Binding) -> Vec<(String, Key32)> {
        self.prev_dk
            .iter()
            .filter_map(|p| {
                keys::unwrap32(mk, &p.wrap, &aad(&format!("dk-prev/{}/mk", p.id), b))
                    .ok()
                    .map(|k| (p.id.clone(), k))
            })
            .collect()
    }

    pub fn unlock_passphrase(&self, b: &Binding, passphrase: &str) -> Result<Unlocked> {
        self.unlock_pass_key(b, &self.kdf.pass_key(passphrase)?)
    }

    /// Unlocks with an already stretched passphrase, so signing in and unlocking cost one Argon2id run.
    pub fn unlock_pass_key(&self, b: &Binding, pk: &Key32) -> Result<Unlocked> {
        let ak = self.ak()?;
        let pmk = keys::pmk(&ak, pk, b);
        let mk = keys::unwrap32(&pmk, &self.wrap_pmk, &aad("mk/pmk", b))?;
        let dk = self.open_dk(&mk, b)?;
        let prev = self.open_prev(&mk, b);
        Ok(Unlocked {
            ak,
            mk: Some(mk),
            pmk: Some(pmk),
            auth: Some(keys::auth_key(pk)),
            dk,
            prev,
        })
    }

    pub fn unlock_recovery(&self, b: &Binding, code: &str) -> Result<Unlocked> {
        let ak = self.ak()?;
        let rk = keys::recovery_key(&keys::parse_recovery_code(code)?, &ak, b);
        let mk = keys::unwrap32(&rk, &self.wrap_rec, &aad("mk/rec", b))?;
        let dk = self.open_dk(&mk, b)?;
        let prev = self.open_prev(&mk, b);
        Ok(Unlocked {
            ak,
            mk: Some(mk),
            pmk: None,
            auth: None,
            dk,
            prev,
        })
    }

    fn need_mk(u: &Unlocked) -> Result<&Key32> {
        u.mk.as_ref()
            .ok_or_else(|| Error::Locked("enter your passphrase to do this".into()))
    }

    /// Re-keys the whole account: new MK, new DK and a new recovery code, with MK wrapped
    /// under `pmk`. Anyone holding an older keyring plus an old passphrase, recovery code or
    /// device secret can no longer read anything sealed afterwards. Every device wrap is
    /// dropped (they all hold the old DK) and every slot must be re-sealed. The old DK is kept,
    /// wrapped under the new MK, so slots not yet re-sealed still open.
    fn rekey(
        &mut self,
        u: &Unlocked,
        b: &Binding,
        pmk: Key32,
        auth: Option<Key32>,
        now: u64,
    ) -> Result<(Unlocked, Zeroizing<String>)> {
        Self::need_mk(u)?;
        let mk = keys::random_key();
        let dk = keys::random_key();
        let (code_bytes, code_text) = keys::new_recovery_code();
        let rk = keys::recovery_key(&code_bytes, &u.ak, b);
        let mut prev = vec![(self.dk_id.clone(), u.dk.clone())];
        for p in &u.prev {
            if prev.len() < MAX_PREV && !prev.iter().any(|(id, _)| *id == p.0) {
                prev.push(p.clone());
            }
        }
        self.wrap_pmk = keys::wrap(&pmk, mk.as_ref(), &aad("mk/pmk", b));
        self.wrap_rec = keys::wrap(&rk, mk.as_ref(), &aad("mk/rec", b));
        self.wrap_dk = keys::wrap(&mk, dk.as_ref(), &aad("dk/mk", b));
        self.dk_id = keys::key_id(&dk);
        self.prev_dk = prev
            .iter()
            .map(|(id, k)| PrevDk {
                id: id.clone(),
                wrap: keys::wrap(&mk, k.as_ref(), &aad(&format!("dk-prev/{id}/mk"), b)),
            })
            .collect();
        self.devices.clear();
        self.touch(now);
        Ok((
            Unlocked {
                ak: u.ak.clone(),
                mk: Some(mk),
                pmk: Some(pmk),
                auth,
                dk,
                prev,
            },
            code_text,
        ))
    }

    fn need_pmk(u: &Unlocked) -> Result<Key32> {
        u.pmk
            .clone()
            .ok_or_else(|| Error::Locked("lock and unlock with your passphrase to do this".into()))
    }

    /// New passphrase. Re-keys everything (see `rekey`) and returns a new recovery code.
    pub fn set_passphrase(
        &mut self,
        u: &Unlocked,
        b: &Binding,
        new_pass: &str,
        params: Argon2Params,
        now: u64,
    ) -> Result<(Unlocked, Zeroizing<String>)> {
        Self::need_mk(u)?;
        let salt = random_bytes::<16>();
        let pk = keys::pass_key(new_pass, &salt, params)?;
        let pmk = keys::pmk(&u.ak, &pk, b);
        self.kdf = KdfInfo {
            alg: "argon2id".into(),
            m: params.m_kib,
            t: params.t,
            p: params.p,
            salt: b64url(&salt),
        };
        self.rekey(u, b, pmk, Some(keys::auth_key(&pk)), now)
    }

    /// New recovery code, and "revoke every device": both re-key everything (see `rekey`).
    pub fn rekey_all(
        &mut self,
        u: &Unlocked,
        b: &Binding,
        now: u64,
    ) -> Result<(Unlocked, Zeroizing<String>)> {
        let pmk = Self::need_pmk(u)?;
        self.rekey(u, b, pmk, u.auth.clone(), now)
    }

    /// Trusts this device for quick unlock with a PIN. Returns the device secret (to be held by
    /// a non-extractable WebCrypto key) and the wrap to store in IndexedDB.
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_device(
        &mut self,
        u: &Unlocked,
        b: &Binding,
        device_id: &str,
        name: &str,
        pin: &str,
        params: Argon2Params,
        now: u64,
        days: u64,
    ) -> Result<(Zeroizing<Vec<u8>>, DeviceWrap)> {
        if !(pin.len() == 6 && pin.chars().all(|c| c.is_ascii_digit())) {
            return Err(Error::invalid("the PIN must be 6 digits"));
        }
        let secret = Zeroizing::new(random_bytes::<32>().to_vec());
        let salt = random_bytes::<16>();
        let pin_key = keys::pass_key(pin, &salt, params)?;
        let dkey = keys::device_key(&secret, &pin_key, &u.ak, b, device_id);
        let wrap = DeviceWrap {
            device_id: device_id.into(),
            dk_id: self.dk_id.clone(),
            kdf: KdfInfo {
                alg: "argon2id".into(),
                m: params.m_kib,
                t: params.t,
                p: params.p,
                salt: b64url(&salt),
            },
            wrap: keys::wrap(&dkey, u.dk.as_ref(), &aad(&format!("dk/dev/{device_id}"), b)),
            expires: now + days * 86_400_000,
        };
        self.devices.retain(|d| d.id != device_id);
        self.devices.push(DeviceRecord {
            id: device_id.into(),
            name: name.chars().take(40).collect(),
            added: now,
            last_unlock: now,
        });
        self.touch(now);
        Ok((secret, wrap))
    }

    pub fn unlock_device(
        &self,
        b: &Binding,
        w: &DeviceWrap,
        secret: &[u8],
        pin: &str,
        now: u64,
    ) -> Result<Unlocked> {
        if now > w.expires {
            return Err(Error::Locked(
                "quick unlock expired on this device; use your passphrase".into(),
            ));
        }
        if w.dk_id != self.dk_id || !self.devices.iter().any(|d| d.id == w.device_id) {
            return Err(Error::Locked(
                "this device is no longer trusted; use your passphrase".into(),
            ));
        }
        let ak = self.ak()?;
        let pin_key = keys::pass_key(pin, &unb64url(&w.kdf.salt)?, w.kdf.params()?)?;
        let dkey = keys::device_key(secret, &pin_key, &ak, b, &w.device_id);
        let dk = keys::unwrap32(&dkey, &w.wrap, &aad(&format!("dk/dev/{}", w.device_id), b))?;
        Ok(Unlocked {
            ak,
            mk: None,
            pmk: None,
            auth: None,
            dk,
            prev: vec![],
        })
    }

    /// Removes a device from the trusted list. This is bookkeeping, not cryptography: a device
    /// that kept its secret and PIN could still derive DK. "Revoke all" (`rekey_all`) is the
    /// cryptographic version.
    pub fn forget_device(&mut self, device_id: &str, now: u64) {
        self.devices.retain(|d| d.id != device_id);
        self.touch(now);
    }

    pub fn mark_unlock(&mut self, device_id: &str, now: u64) {
        if let Some(d) = self.devices.iter_mut().find(|d| d.id == device_id) {
            d.last_unlock = now;
        }
    }

    fn touch(&mut self, now: u64) {
        self.rev += 1;
        self.updated = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: Argon2Params = Argon2Params::TEST;

    fn b() -> Binding {
        Binding::new("pixelfox", "2025-06-02")
    }

    #[test]
    fn create_unlock_and_wrong_pass() {
        let (kr, u, code) = Keyring::create(&b(), "correct horse", P, 1).unwrap();
        let kr = Keyring::parse(&kr.to_json()).unwrap();
        let u2 = kr.unlock_passphrase(&b(), "correct horse").unwrap();
        assert_eq!(*u.dk, *u2.dk);
        assert_eq!(
            kr.unlock_passphrase(&b(), "wrong").unwrap_err(),
            Error::BadPassword
        );
        // Another account (same AK copied over) can't open it.
        assert!(kr
            .unlock_passphrase(&Binding::new("ghostbyte", "2025-06-02"), "correct horse")
            .is_err());
        let u3 = kr.unlock_recovery(&b(), &code).unwrap();
        assert_eq!(*u3.dk, *u.dk);
    }

    #[test]
    fn passphrase_change_and_recovery_rekey() {
        let (mut kr, u, code) = Keyring::create(&b(), "old pass", P, 1).unwrap();
        let (u2, code2) = kr.set_passphrase(&u, &b(), "new pass", P, 2).unwrap();
        assert_ne!(*u2.dk, *u.dk, "a passphrase change re-keys");
        assert!(kr.unlock_passphrase(&b(), "old pass").is_err());
        assert!(
            kr.unlock_recovery(&b(), &code).is_err(),
            "the old recovery code is replaced"
        );
        let n = kr.unlock_passphrase(&b(), "new pass").unwrap();
        assert_eq!(*n.dk, *u2.dk);
        // The old DK is still reachable for slots not yet re-sealed.
        assert_eq!(n.prev.len(), 1);
        assert_eq!(*n.prev[0].1, *u.dk);
        // Forgot it: recovery code, then set another.
        let r = kr.unlock_recovery(&b(), &code2).unwrap();
        assert!(r.pmk.is_none());
        assert!(
            kr.clone().rekey_all(&r, &b(), 3).is_err(),
            "rekey needs the passphrase key"
        );
        let (r2, code3) = kr.set_passphrase(&r, &b(), "third", P, 3).unwrap();
        assert!(kr.unlock_passphrase(&b(), "third").is_ok());
        let (_, fresh) = kr.rekey_all(&r2, &b(), 4).unwrap();
        assert!(kr.unlock_recovery(&b(), &code3).is_err());
        assert!(kr.unlock_recovery(&b(), &fresh).is_ok());
        assert!(kr.prev_dk.len() <= MAX_PREV);
    }

    #[test]
    fn a_stolen_old_keyring_is_useless_after_rekey() {
        let (mut kr, u, code) = Keyring::create(&b(), "leaked pass", P, 1).unwrap();
        let stolen = kr.clone();
        let (_, _) = kr.rekey_all(&u, &b(), 2).unwrap();
        let now = kr.unlock_passphrase(&b(), "leaked pass").unwrap();
        // The attacker opens the old copy with the leaked passphrase or recovery code...
        for old in [
            stolen.unlock_passphrase(&b(), "leaked pass").unwrap(),
            stolen.unlock_recovery(&b(), &code).unwrap(),
        ] {
            let old_mk = old.mk.unwrap();
            // ...but the old MK opens neither the current DK nor the kept previous ones.
            assert!(keys::unwrap32(&old_mk, &kr.wrap_dk, &aad("dk/mk", &b())).is_err());
            for p in &kr.prev_dk {
                assert!(
                    keys::unwrap32(&old_mk, &p.wrap, &aad(&format!("dk-prev/{}/mk", p.id), &b())).is_err()
                );
            }
            assert_ne!(*old.dk, *now.dk);
        }
    }

    #[test]
    fn device_quick_unlock_rotation_and_expiry() {
        let (mut kr, u, _) = Keyring::create(&b(), "pass", P, 1000).unwrap();
        let (secret, w) = kr
            .enroll_device(&u, &b(), "dev-a", "MacBook", "123456", P, 1000, 30)
            .unwrap();
        let (secret_b, wb) = kr
            .enroll_device(&u, &b(), "dev-b", "Pixel", "654321", P, 1000, 30)
            .unwrap();
        let q = kr.unlock_device(&b(), &w, &secret, "123456", 2000).unwrap();
        assert_eq!(*q.dk, *u.dk);
        assert!(q.mk.is_none());
        assert_eq!(
            kr.unlock_device(&b(), &w, &secret, "000000", 2000).unwrap_err(),
            Error::BadPassword
        );
        assert_eq!(
            kr.unlock_device(&b(), &w, &secret, "123456", 1000 + 31 * 86_400_000)
                .unwrap_err()
                .code(),
            "locked"
        );
        // A PIN unlock can't re-key.
        assert!(kr.clone().rekey_all(&q, &b(), 3000).is_err());
        // Revoke every device.
        let (r, _) = kr.rekey_all(&u, &b(), 3000).unwrap();
        assert_ne!(*r.dk, *u.dk);
        assert!(kr.devices.is_empty());
        for (wrap, sec, pin) in [(&wb, &secret_b, "654321"), (&w, &secret, "123456")] {
            assert_eq!(
                kr.unlock_device(&b(), wrap, sec, pin, 3001).unwrap_err().code(),
                "locked"
            );
        }
        assert_eq!(*kr.unlock_passphrase(&b(), "pass").unwrap().dk, *r.dk);
        assert!(kr
            .enroll_device(&r, &b(), "dev-c", "x", "12345", P, 1, 1)
            .is_err());
    }
}
