//! Crockford base32: no I, L, O or U; case-insensitive; I/L read as 1 and O as 0 on input.
//! Used for recovery codes and PacShare release codes, which people read aloud and type.

use crate::error::{Error, Result};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn value(c: char) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    let c = match c {
        'I' | 'L' => '1',
        'O' => '0',
        c => c,
    };
    ALPHABET.iter().position(|&a| a as char == c).map(|p| p as u8)
}

/// Encodes the top `bits` bits of `data` as ceil(bits/5) characters.
pub fn encode_bits(data: &[u8], bits: usize) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut n = 0;
    let mut used = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        n += 8;
        while n >= 5 && used < bits {
            n -= 5;
            out.push(ALPHABET[((acc >> n) & 31) as usize] as char);
            used += 5;
        }
        acc &= (1 << n) - 1;
    }
    if used < bits && n > 0 {
        out.push(ALPHABET[((acc << (5 - n)) & 31) as usize] as char);
    }
    out
}

/// Decodes characters (ignoring spaces and dashes) into `bytes` bytes.
pub fn decode(s: &str, bytes: usize) -> Result<Vec<u8>> {
    let mut acc: u64 = 0;
    let mut n = 0;
    let mut out = Vec::with_capacity(bytes);
    let mut count = 0;
    for c in s.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let v = value(c).ok_or_else(|| Error::invalid(format!("'{c}' is not a valid code character")))?;
        count += 1;
        acc = (acc << 5) | v as u64;
        n += 5;
        if n >= 8 {
            n -= 8;
            if out.len() < bytes {
                out.push((acc >> n) as u8);
            }
            acc &= (1 << n) - 1;
        }
    }
    if out.len() < bytes {
        // Short final group: pad with the remaining bits.
        if n > 0 && out.len() + 1 == bytes {
            out.push((acc << (8 - n)) as u8);
        } else {
            return Err(Error::invalid("the code is too short"));
        }
    }
    if count * 5 < bytes * 8 - 7 {
        return Err(Error::invalid("the code is too short"));
    }
    Ok(out)
}

/// Splits into dash-separated groups: "K7P2QX9MDA" → "K7P2Q-X9MDA".
pub fn group(s: &str, size: usize) -> String {
    s.as_bytes()
        .chunks(size)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_160_bits() {
        let data: Vec<u8> = (0..20).map(|i| (i * 37 + 11) as u8).collect();
        let s = encode_bits(&data, 160);
        assert_eq!(s.len(), 32);
        assert_eq!(decode(&s, 20).unwrap(), data);
        assert_eq!(decode(&s.to_lowercase(), 20).unwrap(), data);
        assert_eq!(decode(&group(&s, 4), 20).unwrap(), data);
    }

    #[test]
    fn fifty_bits_and_lookalikes() {
        let data = [0xffu8, 0x00, 0xab, 0xcd, 0xef, 0xc0, 0, 0];
        let s = encode_bits(&data, 50);
        assert_eq!(s.len(), 10);
        let back = decode(&s, 7).unwrap();
        assert_eq!(&back[..6], &data[..6]);
        assert_eq!(back[6] & 0xc0, 0);
        // O and I/L read as 0 and 1.
        assert_eq!(decode("OIL", 1).unwrap(), decode("011", 1).unwrap());
        assert!(decode("U", 1).is_err());
    }
}
