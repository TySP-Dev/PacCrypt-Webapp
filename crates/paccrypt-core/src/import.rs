//! Reads the plain exports of other password managers and authenticator apps: CSV with a header
//! row, JSON, or a text file of `otpauth://` links. Nothing here touches the vault; the caller
//! shows what was found and then saves it.

use crate::error::{Error, Result};
use crate::totp::{Account, HashAlg};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_FILE: usize = 10 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 10_000;
/// Longest note kept with a login (the login form has the same limit).
pub const MAX_NOTE: usize = 10_000;

#[derive(Clone, Default)]
pub struct Login {
    pub name: String,
    pub username: String,
    pub url: String,
    pub password: Zeroizing<String>,
    pub note: Zeroizing<String>,
}

impl Login {
    /// Two logins with the same key are the same login, whatever each app called it.
    pub fn key(&self) -> [u8; 32] {
        login_key(&self.name, &self.username, &self.url, &self.password, &self.note)
    }
}

/// A hash, so looking for duplicates makes no extra copies of the passwords.
pub fn login_key(name: &str, user: &str, url: &str, password: &str, note: &str) -> [u8; 32] {
    let host = host_of(url);
    let place = if host.is_empty() {
        name.trim().to_lowercase()
    } else {
        host
    };
    let mut h = Sha256::new();
    for part in [place.as_str(), user, password, note.trim()] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.finalize().into()
}

pub fn code_key(secret: &str) -> [u8; 32] {
    Sha256::digest(secret).into()
}

#[derive(Default)]
pub struct Parsed {
    pub logins: Vec<Login>,
    pub codes: Vec<Account>,
    /// Cards, notes and other things PacCrypt doesn't import.
    pub other: usize,
    /// Accounts whose authenticator code couldn't be read, by name.
    pub failed: Vec<String>,
    /// Logins whose note was too long to keep whole, by name.
    pub shortened: Vec<String>,
}

fn cut(s: &str, n: usize) -> String {
    s.trim().chars().take(n).collect()
}

/// `https://www.itch.io/login?x` → `itch.io`
fn host_of(url: &str) -> String {
    let rest = url.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h).to_lowercase();
    host.strip_prefix("www.").unwrap_or(&host).to_string()
}

impl Parsed {
    /// Adds one entry; its code (if any) becomes an authenticator account of its own.
    fn add(&mut self, mut l: Login, otp: &str) {
        l.url = cut(&l.url, 300);
        l.username = cut(&l.username, 200);
        l.name = cut(&l.name, 80);
        if l.name.is_empty() {
            l.name = cut(&host_of(&l.url), 80);
        }
        if l.name.is_empty() {
            l.name = if l.username.is_empty() {
                "Login".into()
            } else {
                cut(&l.username, 80)
            };
        }
        if !otp.trim().is_empty() {
            match Account::parse(otp, &l.username, &l.name) {
                Ok(mut a) => {
                    if a.issuer.is_empty() {
                        a.issuer = cut(&l.name, 64);
                    }
                    if a.label.is_empty() {
                        a.label = cut(&l.username, 64);
                    }
                    self.codes.push(a);
                }
                Err(_) => self.failed.push(l.name.clone()),
            }
        }
        if l.password.is_empty() && (l.username.is_empty() || !otp.trim().is_empty()) {
            // Only a code, or nothing to log in with.
            if otp.trim().is_empty() {
                self.other += 1;
            }
            return;
        }
        if l.note.chars().count() > MAX_NOTE {
            l.note = Zeroizing::new(l.note.chars().take(MAX_NOTE).collect());
            self.shortened.push(l.name.clone());
        }
        self.logins.push(l);
    }

    fn done(self) -> Result<Self> {
        if self.logins.len() + self.codes.len() > MAX_ENTRIES {
            return Err(Error::invalid(format!(
                "that file has more than {MAX_ENTRIES} entries"
            )));
        }
        if self.logins.is_empty() && self.codes.is_empty() && self.failed.is_empty() {
            return Err(Error::invalid(
                "no passwords or 2FA codes were found in that file",
            ));
        }
        Ok(self)
    }
}

fn locked_file() -> Error {
    Error::Unsupported(
        "that export is locked with a password. Export it again without encryption, then choose the new file"
            .into(),
    )
}

pub fn parse(data: &[u8]) -> Result<Parsed> {
    if data.len() > MAX_FILE {
        return Err(Error::invalid("that file is too big (10 MB at most)"));
    }
    if data.starts_with(b"PK\x03\x04") {
        return Err(Error::Unsupported(
            "that is a zip or 1PUX file. Export as CSV instead, or unzip it and choose the CSV inside".into(),
        ));
    }
    if data.starts_with(&[0x03, 0xd9, 0xa2, 0x9a]) {
        return Err(Error::Unsupported(
            "that is a locked KeePass database. In KeePass, export it as CSV and choose that file".into(),
        ));
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| Error::Unsupported("that isn't a text export. Choose a CSV, JSON or TXT file".into()))?;
    let text = text.trim_start_matches('\u{feff}');
    let start = text.trim_start();
    if start.starts_with('{') || start.starts_with('[') {
        let mut v: Value =
            serde_json::from_str(start).map_err(|_| Error::invalid("that JSON file is damaged"))?;
        let r = from_json(&v);
        crate::account::profile::wipe(&mut v);
        return r?.done();
    }
    if start
        .get(..10)
        .is_some_and(|s| s.eq_ignore_ascii_case("otpauth://"))
    {
        return from_links(start).done();
    }
    if start.starts_with("otpauth-migration://") {
        return Err(Error::Unsupported(
            "Google Authenticator's transfer codes can't be read. Add those accounts one at a time".into(),
        ));
    }
    from_csv(text)?.done()
}

fn from_links(text: &str) -> Parsed {
    let mut p = Parsed::default();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match Account::from_uri(line) {
            Ok(a) => p.codes.push(a),
            // The link's own name, never the part after `?` that holds the secret.
            Err(_) => p.failed.push(cut(
                line.split('?')
                    .next()
                    .unwrap_or("")
                    .rsplit('/')
                    .next()
                    .unwrap_or(""),
                80,
            )),
        }
    }
    p
}

// ---------------------------------------------------------------- CSV

/// RFC 4180: quoted cells may hold commas, line breaks and doubled quotes.
fn csv_rows(text: &str, sep: char) -> Vec<Vec<String>> {
    let mut rows = vec![];
    let mut row = vec![];
    let mut cell = String::new();
    let mut quoted = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if quoted {
            if c != '"' {
                cell.push(c);
            } else if it.peek() == Some(&'"') {
                cell.push('"');
                it.next();
            } else {
                quoted = false;
            }
        } else if c == '"' && cell.is_empty() {
            quoted = true;
        } else if c == sep {
            row.push(std::mem::take(&mut cell));
        } else if c == '\n' || c == '\r' {
            if c == '\r' && it.peek() == Some(&'\n') {
                it.next();
            }
            row.push(std::mem::take(&mut cell));
            rows.push(std::mem::take(&mut row));
        } else {
            cell.push(c);
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows.retain(|r| r.iter().any(|c| !c.trim().is_empty()));
    rows
}

const NAME: &[&str] = &["title", "name", "account", "item name"];
const USER: &[&str] = &[
    "username",
    "login_username",
    "login name",
    "user name",
    "login",
    "user",
    "email",
];
/// Further names some apps keep. They go in the note, so nothing is lost.
const MORE_USERS: &[&str] = &["email", "username2", "username3"];
const URL: &[&str] = &["url", "login_uri", "web site", "website", "uri"];
const PASS: &[&str] = &["password", "login_password", "pwd"];
const NOTE: &[&str] = &["notes", "note", "extra", "comments"];
const OTP: &[&str] = &[
    "totp",
    "login_totp",
    "otpauth",
    "otpurl",
    "otpsecret",
    "otp",
    "one-time password",
];

fn from_csv(text: &str) -> Result<Parsed> {
    let head = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let count = |c| head.matches(c).count();
    let sep = [',', ';', '\t']
        .into_iter()
        .max_by_key(|c| (count(*c), *c == ','))
        .unwrap();
    let mut rows = Zeroizing::new(csv_rows(text, sep));
    let heads: Vec<String> = rows
        .first()
        .map(|r| r.iter().map(|c| c.trim().to_lowercase()).collect())
        .unwrap_or_default();
    let col = |names: &[&str]| names.iter().find_map(|n| heads.iter().position(|h| h == n));
    let (name, url, pass, note, otp) = (col(NAME), col(URL), col(PASS), col(NOTE), col(OTP));
    let users: Vec<usize> = USER
        .iter()
        .filter_map(|n| heads.iter().position(|h| h == n))
        .collect();
    if (pass.is_none() && otp.is_none()) || (name.is_none() && url.is_none() && users.is_empty()) {
        return Err(Error::Unsupported(
            "PacCrypt doesn't recognise that file. Choose a CSV with a header row (such as name, url, username, password), a JSON export, or a list of otpauth links"
                .into(),
        ));
    }
    let kind = col(&["type"]);
    let mut p = Parsed::default();
    for r in rows.iter_mut().skip(1) {
        let get = |i: Option<usize>| i.and_then(|i| r.get(i)).map(String::as_str).unwrap_or("");
        let k = get(kind).trim().to_lowercase();
        if !matches!(k.as_str(), "" | "login" | "password") || get(url) == "http://sn" {
            p.other += 1;
            continue;
        }
        let username = users
            .iter()
            .map(|i| get(Some(*i)).trim())
            .find(|u| !u.is_empty())
            .unwrap_or("")
            .to_string();
        let mut full = Zeroizing::new(get(note).trim().to_string());
        for h in MORE_USERS {
            let v = get(col(&[h])).trim();
            if !v.is_empty() && v != username {
                if !full.is_empty() {
                    full.push('\n');
                }
                full.push_str(&format!("{h}: {v}"));
            }
        }
        // Bitwarden puts every address in one cell.
        let first = get(url).split(",http").next().unwrap_or("");
        let l = Login {
            name: get(name).into(),
            username,
            url: first.into(),
            password: Zeroizing::new(get(pass).to_string()),
            note: full,
        };
        let code = Zeroizing::new(get(otp).to_string());
        p.add(l, &code);
        r.zeroize();
    }
    Ok(p)
}

// ---------------------------------------------------------------- JSON

/// The first of these paths that holds text or a number, as text.
fn text_at(v: &Value, paths: &[&str]) -> String {
    for p in paths {
        match v.pointer(p) {
            Some(Value::String(s)) if !s.trim().is_empty() => return s.clone(),
            Some(Value::Number(n)) => return n.to_string(),
            _ => {}
        }
    }
    String::new()
}

fn from_json(v: &Value) -> Result<Parsed> {
    let locked = v.get("encrypted") == Some(&Value::Bool(true))
        || v.get("db").is_some_and(Value::is_string)
        || v.get("encryptedData").is_some()
        || v.get("servicesEncrypted")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
    if locked {
        return Err(locked_file());
    }
    let mut p = Parsed::default();
    // Bitwarden, and Bitwarden Authenticator.
    if let Some(items) = v.get("items").and_then(Value::as_array) {
        for it in items {
            if it.get("type").and_then(Value::as_u64) != Some(1) {
                p.other += 1;
                continue;
            }
            let l = Login {
                name: text_at(it, &["/name"]),
                username: text_at(it, &["/login/username"]),
                url: text_at(it, &["/login/uris/0/uri"]),
                password: Zeroizing::new(text_at(it, &["/login/password"])),
                note: Zeroizing::new(text_at(it, &["/notes"]).trim().to_string()),
            };
            let code = Zeroizing::new(text_at(it, &["/login/totp"]));
            p.add(l, &code);
        }
        return Ok(p);
    }
    // Authenticator apps: Aegis, 2FAS, andOTP, Raivo.
    let list = v
        .pointer("/db/entries")
        .or_else(|| v.get("services"))
        .unwrap_or(v)
        .as_array()
        .ok_or_else(|| {
            Error::Unsupported("PacCrypt doesn't recognise that JSON file. Try a CSV export instead".into())
        })?;
    for it in list {
        let mut issuer = text_at(it, &["/otp/issuer", "/issuer"]);
        let mut label = text_at(it, &["/otp/account", "/otp/label", "/account", "/label", "/name"]);
        let name = text_at(it, &["/name"]);
        if issuer.is_empty() && name != label {
            issuer = name;
        }
        if issuer.is_empty() {
            issuer = std::mem::take(&mut label);
        }
        let secret = Zeroizing::new(text_at(it, &["/info/secret", "/secret"]));
        let kind = text_at(it, &["/otp/tokenType", "/type", "/kind"]);
        let num = |paths: &[&str], or: u64| {
            let t = text_at(it, paths);
            if t.is_empty() {
                Ok(or)
            } else {
                t.parse().map_err(|_| Error::invalid("bad number"))
            }
        };
        let read = || -> Result<Account> {
            if !(kind.is_empty() || kind.eq_ignore_ascii_case("totp")) {
                return Err(Error::Unsupported("not a time-based code".into()));
            }
            let alg = text_at(it, &["/info/algo", "/otp/algorithm", "/algorithm", "/algo"]);
            let mut a = Account::parse(&secret, &label, &issuer)?;
            if !alg.is_empty() {
                a.alg = HashAlg::parse(&alg)?;
            }
            a.digits = num(&["/info/digits", "/otp/digits", "/digits"], 6)?
                .try_into()
                .unwrap_or(0);
            a.period = num(&["/info/period", "/otp/period", "/period", "/timer"], 30)?;
            a.check()
        };
        match read() {
            Ok(a) => p.codes.push(a),
            Err(_) => p.failed.push(cut(&issuer, 80)),
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: &str = "JBSWY3DPEHPK3PXP";

    fn one(csv: &str) -> Login {
        let p = parse(csv.as_bytes()).unwrap();
        assert_eq!(p.logins.len(), 1, "{csv}");
        p.logins[0].clone()
    }

    #[test]
    fn csv_exports_of_common_apps() {
        let cases = [
            // Chrome, Edge, Brave
            "name,url,username,password,note\nitch.io,https://itch.io/login,pixelfox,\"p,a\"\"ss \",hi\n",
            // Firefox has no name
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\r\n\"https://itch.io\",\"pixelfox\",\"p,a\"\"ss \",,\"\",\"{1}\"\r\n",
            // Apple Passwords
            "Title,URL,Username,Password,Notes,OTPAuth\nitch.io,https://itch.io/,pixelfox,\"p,a\"\"ss \",,\n",
            // Bitwarden
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,itch.io,,,0,\"https://itch.io,https://x.io\",pixelfox,\"p,a\"\"ss \",\n",
            // LastPass
            "url,username,password,totp,extra,name,grouping,fav\nhttps://itch.io,pixelfox,\"p,a\"\"ss \",,,itch.io,,0\n",
            // KeePass 2
            "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"itch.io\",\"pixelfox\",\"p,a\"\"ss \",\"https://itch.io\",\"\"\n",
            // Proton Pass
            "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,itch.io,https://itch.io,,pixelfox,\"p,a\"\"ss \",,,1,1,Personal\n",
            // Semicolons and a byte-order mark
            "\u{feff}name;url;username;password\nitch.io;https://itch.io;pixelfox;\"p,a\"\"ss \"\n",
        ];
        for c in cases {
            let l = one(c);
            assert_eq!(l.name, "itch.io", "{c}");
            assert_eq!(l.username, "pixelfox", "{c}");
            assert_eq!(host_of(&l.url), "itch.io", "{c}");
            // Spaces in a password are part of it.
            assert_eq!(l.password.as_str(), "p,a\"ss ", "{c}");
        }
    }

    #[test]
    fn csv_codes_notes_and_other_items() {
        let csv = format!(
            "url,username,password,totp,extra,name,grouping,fav\n\
             https://a.io,fox,pw1,{K},\"line 1\nline 2\",A,,0\n\
             http://sn,,,,secret note,Note,,0\n\
             https://b.io,fox,pw2,not base32!,,B,,0\n\
             https://c.io,,,otpauth://totp/x?secret={K}&digits=8,,C,,0\n"
        );
        let p = parse(csv.as_bytes()).unwrap();
        assert_eq!(p.logins.len(), 2);
        assert_eq!(p.logins[0].note.as_str(), "line 1\nline 2");
        assert_eq!((p.other, p.failed), (1, vec!["B".to_string()]));
        assert_eq!(p.codes.len(), 2);
        assert_eq!(
            (p.codes[0].issuer.as_str(), p.codes[0].label.as_str()),
            ("A", "fox")
        );
        assert_eq!((p.codes[1].issuer.as_str(), p.codes[1].digits), ("C", 8));
        // A second address or name isn't dropped.
        let l = one("name,url,email,username,password\nA,,fox@example.test,fox,pw\n");
        assert_eq!(l.username, "fox");
        assert_eq!(l.note.as_str(), "email: fox@example.test");
    }

    #[test]
    fn json_exports() {
        let bw = format!(
            r#"{{"encrypted":false,"items":[
              {{"type":1,"name":"itch.io","notes":null,"login":{{"uris":[{{"uri":"https://itch.io"}}],"username":"fox","password":"pw","totp":"{K}"}}}},
              {{"type":1,"name":"Empty","login":null}},
              {{"type":3,"name":"Card"}}]}}"#
        );
        let p = parse(bw.as_bytes()).unwrap();
        assert_eq!((p.logins.len(), p.codes.len(), p.other), (1, 1, 2));

        let aegis = format!(
            r#"{{"version":1,"header":{{"slots":null}},"db":{{"entries":[
              {{"type":"totp","name":"fox","issuer":"GitHub","info":{{"secret":"{K}","algo":"SHA256","digits":8,"period":60}}}},
              {{"type":"hotp","name":"fox","issuer":"Old","info":{{"secret":"{K}","counter":1}}}}]}}}}"#
        );
        let p = parse(aegis.as_bytes()).unwrap();
        let a = &p.codes[0];
        assert_eq!((a.issuer.as_str(), a.label.as_str()), ("GitHub", "fox"));
        assert_eq!((a.alg, a.digits, a.period), (HashAlg::Sha256, 8, 60));
        assert_eq!(p.failed, ["Old"]);

        let fas = format!(
            r#"{{"services":[{{"name":"GitHub","secret":"{K}","otp":{{"account":"fox","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}}}],"schemaVersion":4}}"#
        );
        let raivo = format!(
            r#"[{{"issuer":"GitHub","account":"fox","secret":"{K}","algorithm":"SHA1","digits":"6","kind":"TOTP","timer":"30"}}]"#
        );
        let andotp = format!(
            r#"[{{"secret":"{K}","issuer":"GitHub","label":"fox","digits":6,"type":"TOTP","algorithm":"SHA1","period":30}}]"#
        );
        for j in [fas, raivo, andotp] {
            let p = parse(j.as_bytes()).unwrap();
            let a = &p.codes[0];
            assert_eq!(
                (a.issuer.as_str(), a.label.as_str(), a.secret.as_str()),
                ("GitHub", "fox", K)
            );
        }
    }

    #[test]
    fn link_lists_never_repeat_a_secret_in_an_error() {
        let t = format!(
            "otpauth://totp/GitHub:fox?secret={K}&issuer=GitHub\n\notpauth://hotp/Old:fox?secret={K}&counter=1\n"
        );
        let p = parse(t.as_bytes()).unwrap();
        assert_eq!(p.codes.len(), 1);
        assert_eq!(p.failed, ["Old:fox"]);
    }

    #[test]
    fn refuses_locked_and_unknown_files() {
        for f in [
            &br#"{"encrypted":true,"data":"x"}"#[..],
            br#"{"version":1,"db":"AAAA"}"#,
            br#"{"services":[],"servicesEncrypted":"a:b:c"}"#,
            b"PK\x03\x04zip",
            &[0x03, 0xd9, 0xa2, 0x9a, 1],
            &[0xff, 0xfe, 0, 1],
            b"otpauth-migration://offline?data=x",
            b"just some text",
            br#"{"a":1}"#,
        ] {
            assert!(matches!(parse(f), Err(Error::Unsupported(_))), "{f:?}");
        }
        for f in [
            &b"{broken"[..],
            b"name,url,username,password\n",
            b"[]",
            b"[null, 3]x",
        ] {
            assert!(matches!(parse(f), Err(Error::Invalid(_))), "{f:?}");
        }
        assert!(parse(b"").is_err());
        assert!(parse("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}".as_bytes()).is_err());
        let _ = parse(b"[null, 3, {}]");
    }

    #[test]
    fn same_login_same_key() {
        let k = |n, u, url| login_key(n, u, url, "pw", "");
        assert_eq!(
            k("itch", "fox", "https://www.itch.io/login"),
            k("itch.io", "fox", "itch.io")
        );
        assert_ne!(k("a", "fox", ""), k("b", "fox", ""));
        assert_ne!(k("a", "fox", "a.io"), k("a", "fix", "a.io"));
    }
}
