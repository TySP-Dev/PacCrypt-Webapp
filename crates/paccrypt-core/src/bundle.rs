//! Several files in one PacShare: `PCB1 | index length (u32 LE) | index (JSON) | the files, end to
//! end`. It is the plaintext of a share of kind `files`, so it is only ever read after decryption.

use crate::error::{Error, Result};
use crate::pacshare::MAX_PAYLOAD;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const MAGIC: &[u8] = b"PCB1";
pub const MAX_FILES: usize = 100;
/// The most the magic, length and index can take.
pub const MAX_HEAD: usize = 256 * 1024;
const MAX_NAME: usize = 200;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    #[serde(default)]
    pub mime: String,
    pub size: u64,
}

/// A plain file name: no folders, control characters or text-direction tricks.
fn clean(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let s: String = last
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect();
    match s.trim() {
        "" | "." | ".." => "file".into(),
        t => t.into(),
    }
}

/// Clean names of a sensible length, each used once: `a.txt`, `a (2).txt`.
fn tidy(files: &mut [Entry]) {
    let mut used = HashSet::new();
    for f in files {
        let name = clean(&f.name);
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 && name.len() - i <= 16 => name.split_at(i),
            _ => (name.as_str(), ""),
        };
        let stem: String = stem.chars().take(MAX_NAME - 24).collect();
        let mut out = format!("{stem}{ext}");
        let mut n = 2;
        while !used.insert(out.to_lowercase()) {
            out = format!("{stem} ({n}){ext}");
            n += 1;
        }
        f.name = out;
        f.mime = f.mime.chars().filter(|c| !c.is_control()).take(100).collect();
    }
}

fn total(files: &[Entry]) -> Option<u64> {
    files.iter().try_fold(0u64, |a, f| a.checked_add(f.size))
}

/// What goes in front of the files' contents.
pub fn head(mut files: Vec<Entry>) -> Result<Vec<u8>> {
    if files.len() < 2 || files.len() > MAX_FILES {
        return Err(Error::invalid(format!("choose 2 to {MAX_FILES} files")));
    }
    tidy(&mut files);
    let index = serde_json::to_vec(&files).map_err(|e| Error::invalid(e.to_string()))?;
    let mut out = MAGIC.to_vec();
    out.extend((index.len() as u32).to_le_bytes());
    out.extend(index);
    let fits = total(&files)
        .and_then(|t| t.checked_add(out.len() as u64))
        .is_some_and(|t| t <= MAX_PAYLOAD as u64);
    if out.len() > MAX_HEAD || !fits {
        return Err(Error::invalid("shares are limited to 256 MB"));
    }
    Ok(out)
}

/// Reads the index from the start of a bundle of `len` bytes. Returns where the first file starts.
pub fn index(start: &[u8], len: u64) -> Result<(usize, Vec<Entry>)> {
    let bad = || Error::invalid("the files in this share are damaged");
    let rest = start.strip_prefix(MAGIC).ok_or_else(bad)?;
    let n = u32::from_le_bytes(rest.get(..4).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
    let from = MAGIC.len() + 4;
    if n > MAX_HEAD - from {
        return Err(bad());
    }
    let mut files: Vec<Entry> =
        serde_json::from_slice(start.get(from..from + n).ok_or_else(bad)?).map_err(|_| bad())?;
    let whole = total(&files).and_then(|t| t.checked_add((from + n) as u64));
    if files.is_empty() || files.len() > MAX_FILES || whole != Some(len) {
        return Err(bad());
    }
    tidy(&mut files);
    Ok((from + n, files))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, size: u64) -> Entry {
        Entry {
            name: name.into(),
            mime: "text/plain".into(),
            size,
        }
    }
    fn raw(json: &str) -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        v.extend((json.len() as u32).to_le_bytes());
        v.extend(json.as_bytes());
        v
    }

    #[test]
    fn round_trip() {
        let mut b = head(vec![f("a.txt", 3), f("empty", 0), f("b.bin", 2)]).unwrap();
        let at = b.len();
        b.extend(b"abcde");
        let (from, files) = index(&b, b.len() as u64).unwrap();
        assert_eq!(from, at);
        assert_eq!(files, [f("a.txt", 3), f("empty", 0), f("b.bin", 2)]);
    }

    #[test]
    fn names_are_plain_and_unique() {
        let names = |v: &[&str]| -> Vec<String> {
            let h = head(v.iter().map(|n| f(n, 0)).collect()).unwrap();
            index(&h, h.len() as u64)
                .unwrap()
                .1
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        assert_eq!(
            names(&["../../etc/passwd", "C:\\x\\a.txt", "A.txt", "a.txt", "..", ""]),
            ["passwd", "a.txt", "A (2).txt", "a (3).txt", "file", "file (2)"]
        );
        assert_eq!(names(&["exe\u{202e}txt.scr", "a\nb"]), ["exetxt.scr", "ab"]);
        assert_eq!(names(&[".env", ".env"]), [".env", ".env (2)"]);
        let long = names(&[&format!("{}.pdf", "é".repeat(900)), "b"]);
        assert!(long[0].chars().count() <= MAX_NAME && long[0].ends_with(".pdf"));
        // A sender's own names are cleaned on arrival too.
        let r = raw(r#"[{"name":"../x","size":0},{"name":"y/x","size":0}]"#);
        let got = index(&r, r.len() as u64).unwrap().1;
        assert_eq!((got[0].name.as_str(), got[1].name.as_str()), ("x", "x (2)"));
    }

    #[test]
    fn limits() {
        assert!(head(vec![f("a", 1)]).is_err());
        assert!(head((0..101).map(|i| f(&i.to_string(), 1)).collect()).is_err());
        assert!(head((0..100).map(|i| f(&i.to_string(), 1)).collect()).is_ok());
        assert!(head(vec![f("a", MAX_PAYLOAD as u64), f("b", 0)]).is_err());
        assert!(head(vec![f("a", u64::MAX), f("b", 1)]).is_err());
    }

    #[test]
    fn an_index_that_lies_is_refused() {
        let good = head(vec![f("a", 3), f("b", 2)]).unwrap();
        let len = good.len() as u64 + 5;
        assert!(index(&good, len).is_ok());
        for wrong in [len - 1, len + 1, 0] {
            assert!(index(&good, wrong).is_err());
        }
        for cut in [0, 3, 6, 8, good.len() - 1] {
            assert!(index(&good[..cut], len).is_err());
        }
        let mut huge = MAGIC.to_vec();
        huge.extend(u32::MAX.to_le_bytes());
        assert!(index(&huge, 8).is_err());
        for j in [
            "[]",
            "{}",
            r#"[{"name":"a","size":-1}]"#,
            r#"[{"name":"a","size":18446744073709551615},{"name":"b","size":2}]"#,
            r#"[{"name":"a","size":0,"path":"/etc"}]"#,
        ] {
            let r = raw(j);
            assert!(index(&r, r.len() as u64).is_err(), "{j}");
        }
    }
}
