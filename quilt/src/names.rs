//! Names for saved files. Quilt only takes those that are safe on every system.

/// Longest name that Quilt takes, in characters.
const MAX: usize = 60;

/// A name as much like this one as it can be, with something added at its end.
pub fn safe(name: &str, ending: &str) -> String {
    let (stem, own) = match name.rfind('.') {
        Some(at) if at > 0 && name.len() - at <= 12 => name.split_at(at),
        _ => (name, ""),
    };
    let plain = |text: &str| -> String {
        let is_plain = |c: char| c.is_alphanumeric() || " -_.,()+&'".contains(c);
        let text = text.replace(|c| !is_plain(c), "_");
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let ending = format!("{}{ending}", plain(own));
    let room = MAX.saturating_sub(ending.chars().count());
    let stem: String = plain(stem).chars().take(room).collect();
    let stem = stem.trim_matches([' ', '.', '-']);
    // A few names stand for devices on Windows, whatever follows them.
    let first = stem.split('.').next().unwrap_or_default().trim_end();
    let is_device = matches!(first.to_ascii_lowercase().as_str(), "con" | "prn" | "aux" | "nul")
        || (first.chars().count() == 4
            && ["com", "lpt"]
                .iter()
                .any(|port| first.to_ascii_lowercase().starts_with(port)));
    let stem = if is_device || !stem.contains(char::is_alphanumeric) {
        "file"
    } else {
        stem
    };
    let name = format!("{stem}{ending}");
    name.trim_end_matches([' ', '.']).to_owned()
}

/// A size for people.
pub fn size(bytes: usize) -> String {
    match bytes {
        0..1000 => format!("{bytes} bytes"),
        1000..1_000_000 => format!("{:.1} KB", bytes as f64 / 1e3),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe_everywhere() {
        for (name, ending, wanted) in [
            ("photo.jpg", ".paccrypt", "photo.jpg.paccrypt"),
            ("a/b:c?.txt", "", "a_b_c_.txt"),
            ("two  spaces.txt", "", "two spaces.txt"),
            (".hidden", "", "hidden"),
            ("con.txt", "", "file.txt"),
            ("LPT1", ".paccrypt", "file.paccrypt"),
            ("...", "", "file"),
            ("trailing. ", "", "trailing"),
            ("\u{202e}gpj.exe", "", "_gpj.exe"),
        ] {
            assert_eq!(safe(name, ending), wanted, "{name}");
        }
        let long = safe(&"n".repeat(300), ".aes_cbc.encrypted");
        assert_eq!(long.chars().count(), MAX);
        assert!(long.ends_with(".aes_cbc.encrypted"));
    }
}
