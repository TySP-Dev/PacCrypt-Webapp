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
    pub devices: Vec<DeviceRecord>,
    /// Chat identity public keys (PLAN §6.2), filled in by the chat feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<serde_json::Value>,
    pub created: u64,
    pub updated: u64,
}

/// Keys held in memory while unlocked. `mk` is only present after a passphrase or recovery
/// unlock; a PIN unlock yields DK alone, so it can't change the passphrase or rotate keys.
pub struct Unlocked {
    pub ak: Key32,
    pub mk: Option<Key32>,
    pub dk: Key32,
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
            devices: vec![],
            identity: None,
            created: now,
            updated: now,
        };
        Ok((kr, Unlocked { ak, mk: Some(mk), dk }, code_text))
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

    pub fn unlock_passphrase(&self, b: &Binding, passphrase: &str) -> Result<Unlocked> {
        let ak = self.ak()?;
        let pk = keys::pass_key(passphrase, &unb64url(&self.kdf.salt)?, self.kdf.params()?)?;
        let pmk = keys::pmk(&ak, &pk, b);
        let mk = keys::unwrap32(&pmk, &self.wrap_pmk, &aad("mk/pmk", b))?;
        let dk = self.open_dk(&mk, b)?;
        Ok(Unlocked { ak, mk: Some(mk), dk })
    }

    pub fn unlock_recovery(&self, b: &Binding, code: &str) -> Result<Unlocked> {
        let ak = self.ak()?;
        let rk = keys::recovery_key(&keys::parse_recovery_code(code)?, &ak, b);
        let mk = keys::unwrap32(&rk, &self.wrap_rec, &aad("mk/rec", b))?;
        let dk = self.open_dk(&mk, b)?;
        Ok(Unlocked { ak, mk: Some(mk), dk })
    }

    fn need_mk(u: &Unlocked) -> Result<&Key32> {
        u.mk.as_ref()
            .ok_or_else(|| Error::Locked("enter your passphrase to do this".into()))
    }

    /// Re-wraps MK under a new passphrase. Nothing else is re-encrypted.
    pub fn set_passphrase(
        &mut self,
        u: &Unlocked,
        b: &Binding,
        new_pass: &str,
        params: Argon2Params,
        now: u64,
    ) -> Result<()> {
        let mk = Self::need_mk(u)?;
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
        self.wrap_pmk = keys::wrap(&pmk, mk.as_ref(), &aad("mk/pmk", b));
        self.touch(now);
        Ok(())
    }

    /// Replaces the recovery code. Returns the new one (show it once).
    pub fn new_recovery(&mut self, u: &Unlocked, b: &Binding, now: u64) -> Result<Zeroizing<String>> {
        let mk = Self::need_mk(u)?;
        let (bytes, text) = keys::new_recovery_code();
        let rk = keys::recovery_key(&bytes, &u.ak, b);
        self.wrap_rec = keys::wrap(&rk, mk.as_ref(), &aad("mk/rec", b));
        self.touch(now);
        Ok(text)
    }

    /// New DK under the same MK. Every slot must be re-sealed afterwards, and every other
    /// device's quick unlock stops working. Returns the new keys.
    pub fn rotate_dk(
        &mut self,
        u: &Unlocked,
        b: &Binding,
        keep_device: Option<&str>,
        now: u64,
    ) -> Result<Unlocked> {
        let mk = Self::need_mk(u)?;
        let dk = keys::random_key();
        self.wrap_dk = keys::wrap(mk, dk.as_ref(), &aad("dk/mk", b));
        self.dk_id = keys::key_id(&dk);
        self.devices.retain(|d| Some(d.id.as_str()) == keep_device);
        self.touch(now);
        Ok(Unlocked {
            ak: u.ak.clone(),
            mk: Some(mk.clone()),
            dk,
        })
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
        Ok(Unlocked { ak, mk: None, dk })
    }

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
    fn passphrase_change_and_recovery() {
        let (mut kr, u, code) = Keyring::create(&b(), "old pass", P, 1).unwrap();
        kr.set_passphrase(&u, &b(), "new pass", P, 2).unwrap();
        assert!(kr.unlock_passphrase(&b(), "old pass").is_err());
        assert_eq!(*kr.unlock_passphrase(&b(), "new pass").unwrap().dk, *u.dk);
        // Forgot it: recovery code, then set another.
        let r = kr.unlock_recovery(&b(), &code).unwrap();
        kr.set_passphrase(&r, &b(), "third", P, 3).unwrap();
        assert!(kr.unlock_passphrase(&b(), "third").is_ok());
        let fresh = kr.new_recovery(&r, &b(), 4).unwrap();
        assert!(kr.unlock_recovery(&b(), &code).is_err());
        assert!(kr.unlock_recovery(&b(), &fresh).is_ok());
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
        // A PIN unlock can't rotate keys.
        assert!(kr.clone().rotate_dk(&q, &b(), None, 3000).is_err());
        // Revoke all others from device A.
        let r = kr.rotate_dk(&u, &b(), Some("dev-a"), 3000).unwrap();
        assert_ne!(*r.dk, *u.dk);
        assert_eq!(
            kr.unlock_device(&b(), &wb, &secret_b, "654321", 3001)
                .unwrap_err()
                .code(),
            "locked"
        );
        // Device A must re-enrol under the new DK too (its wrap holds the old DK).
        assert_eq!(
            kr.unlock_device(&b(), &w, &secret, "123456", 3001)
                .unwrap_err()
                .code(),
            "locked"
        );
        assert_eq!(*kr.unlock_passphrase(&b(), "pass").unwrap().dk, *r.dk);
        assert!(kr
            .enroll_device(&r, &b(), "dev-c", "x", "12345", P, 1, 1)
            .is_err());
    }
}
