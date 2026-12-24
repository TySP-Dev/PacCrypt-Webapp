//! PacCrypt file format "PCF2": chunked AEAD (the STREAM construction), so large files are
//! encrypted and decrypted piece by piece in the worker without holding them twice in memory.
//!
//! Header (also the AAD of every chunk):
//! `"PCF2" ‖ ver(1)=1 ‖ alg(1) ‖ m_kib(u32 BE) ‖ t(1) ‖ p(1) ‖ salt(16) ‖ nonce_prefix ‖ chunk_size(u32 BE)`
//!
//! - alg 1 = XChaCha20-Poly1305 (prefix 19 bytes), alg 2 = AES-256-GCM (prefix 7 bytes).
//! - key = Argon2id(password, salt, m_kib, t, p).
//! - chunk i nonce = `prefix ‖ i (u32 BE) ‖ last (1 byte: 1 on the final chunk, else 0)`.
//!   The counter stops reordering; the last flag stops truncation. Every chunk but the last is
//!   exactly `chunk_size` bytes of plaintext. An empty file is one empty, final chunk.

use crate::engine::Algorithm;
use crate::error::{Error, Result};
use crate::kdf::{argon2id, Argon2Params, Key32};
use crate::util::random_vec;
use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 4] = b"PCF2";
pub const TAG_LEN: usize = 16;
pub const DEFAULT_CHUNK: u32 = 1024 * 1024;
const FIXED_LEN: usize = 4 + 1 + 1 + 4 + 1 + 1 + 16;

enum Cipher {
    X(Box<XChaCha20Poly1305>),
    G(Box<Aes256Gcm>),
}

impl Cipher {
    fn new(alg: u8, key: &Key32) -> Result<Self> {
        match alg {
            1 => Ok(Cipher::X(Box::new(
                XChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key"),
            ))),
            2 => Ok(Cipher::G(Box::new(
                Aes256Gcm::new_from_slice(key.as_ref()).expect("32-byte key"),
            ))),
            _ => Err(Error::Unsupported("PCF2 algorithm".into())),
        }
    }
}

fn prefix_len(alg: u8) -> Result<usize> {
    match alg {
        1 => Ok(19),
        2 => Ok(7),
        _ => Err(Error::Unsupported("PCF2 algorithm".into())),
    }
}

fn alg_byte(alg: Algorithm) -> Result<u8> {
    match alg {
        Algorithm::Xchacha => Ok(1),
        Algorithm::AesGcm => Ok(2),
        Algorithm::AesCbc => Err(Error::Unsupported("AES-CBC files use the simple format".into())),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderInfo {
    pub algorithm: Algorithm,
    pub params: Argon2Params,
    pub chunk_size: u32,
    pub header_len: usize,
}

pub fn is_pcf2(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == MAGIC
}

pub fn parse_header(data: &[u8]) -> Result<HeaderInfo> {
    if !is_pcf2(data) {
        return Err(Error::invalid("not a chunked PacCrypt file"));
    }
    if data.len() < FIXED_LEN {
        return Err(Error::invalid("PCF2 header is truncated"));
    }
    if data[4] != 1 {
        return Err(Error::Unsupported(format!("PCF2 version {}", data[4])));
    }
    let alg = data[5];
    let plen = prefix_len(alg)?;
    let header_len = FIXED_LEN + plen + 4;
    if data.len() < header_len {
        return Err(Error::invalid("PCF2 header is truncated"));
    }
    let m_kib = u32::from_be_bytes(data[6..10].try_into().unwrap());
    let params = Argon2Params {
        m_kib,
        t: data[10] as u32,
        p: data[11] as u32,
    };
    let chunk_size = u32::from_be_bytes(data[header_len - 4..header_len].try_into().unwrap());
    if !(1024..=16 * 1024 * 1024).contains(&chunk_size) {
        return Err(Error::invalid("PCF2 chunk size out of range"));
    }
    let algorithm = if alg == 1 {
        Algorithm::Xchacha
    } else {
        Algorithm::AesGcm
    };
    Ok(HeaderInfo {
        algorithm,
        params,
        chunk_size,
        header_len,
    })
}

struct State {
    cipher: Cipher,
    prefix: Vec<u8>,
    header: Vec<u8>,
    counter: u32,
    done: bool,
    chunk_size: usize,
}

impl State {
    fn nonce(&self, last: bool) -> Vec<u8> {
        let mut n = self.prefix.clone();
        n.extend_from_slice(&self.counter.to_be_bytes());
        n.push(last as u8);
        n
    }
    fn advance(&mut self, last: bool) -> Result<()> {
        if self.done {
            return Err(Error::invalid("stream already finished"));
        }
        self.done = last;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| Error::invalid("file too large"))?;
        Ok(())
    }
}

/// A random nonce prefix of the right length for `alg`.
pub fn new_prefix(alg: Algorithm) -> Result<Vec<u8>> {
    Ok(random_vec(prefix_len(alg_byte(alg)?)?))
}

pub struct StreamEncryptor(State);

impl StreamEncryptor {
    /// A stream under an existing key (PacShare payloads). `aad` is bound to every chunk; the
    /// caller stores `prefix` (from [`new_prefix`]) and the AAD to decrypt later.
    pub fn with_key(
        key: &Key32,
        alg: Algorithm,
        prefix: Vec<u8>,
        chunk_size: u32,
        aad: Vec<u8>,
    ) -> Result<Self> {
        let a = alg_byte(alg)?;
        if prefix.len() != prefix_len(a)? || !(1024..=16 * 1024 * 1024).contains(&chunk_size) {
            return Err(Error::invalid("chunk size out of range"));
        }
        Ok(StreamEncryptor(State {
            cipher: Cipher::new(a, key)?,
            prefix,
            header: aad,
            counter: 0,
            done: false,
            chunk_size: chunk_size as usize,
        }))
    }

    pub fn new(password: &str, alg: Algorithm, params: Argon2Params, chunk_size: u32) -> Result<Self> {
        let a = alg_byte(alg)?;
        if !(1024..=16 * 1024 * 1024).contains(&chunk_size) {
            return Err(Error::invalid("chunk size out of range"));
        }
        let salt = random_vec(16);
        let prefix = random_vec(prefix_len(a)?);
        let mut header = Vec::with_capacity(FIXED_LEN + prefix.len() + 4);
        header.extend_from_slice(MAGIC);
        header.push(1);
        header.push(a);
        header.extend_from_slice(&params.m_kib.to_be_bytes());
        header.push(params.t as u8);
        header.push(params.p as u8);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&prefix);
        header.extend_from_slice(&chunk_size.to_be_bytes());
        let key = argon2id(password.as_bytes(), &salt, params)?;
        Ok(StreamEncryptor(State {
            cipher: Cipher::new(a, &key)?,
            prefix,
            header,
            counter: 0,
            done: false,
            chunk_size: chunk_size as usize,
        }))
    }

    pub fn header(&self) -> &[u8] {
        &self.0.header
    }

    pub fn chunk_size(&self) -> usize {
        self.0.chunk_size
    }

    /// Encrypts the next plaintext chunk. Every chunk but the last must be exactly `chunk_size`.
    pub fn push(&mut self, chunk: &[u8], last: bool) -> Result<Vec<u8>> {
        let s = &mut self.0;
        if chunk.len() > s.chunk_size || (!last && chunk.len() != s.chunk_size) {
            return Err(Error::invalid("chunk has the wrong size"));
        }
        let nonce = s.nonce(last);
        let payload = Payload {
            msg: chunk,
            aad: &s.header,
        };
        let ct = match &s.cipher {
            Cipher::X(c) => c.encrypt(chacha20poly1305::XNonce::from_slice(&nonce), payload),
            Cipher::G(c) => c.encrypt(aes_gcm::Nonce::from_slice(&nonce), payload),
        }
        .map_err(|_| Error::Crypto("chunk encryption failed".into()))?;
        s.advance(last)?;
        Ok(ct)
    }
}

pub struct StreamDecryptor(State);

impl StreamDecryptor {
    /// The counterpart of [`StreamEncryptor::with_key`].
    pub fn with_key(
        key: &Key32,
        alg: Algorithm,
        prefix: Vec<u8>,
        chunk_size: u32,
        aad: Vec<u8>,
    ) -> Result<Self> {
        let a = alg_byte(alg)?;
        if prefix.len() != prefix_len(a)? || !(1024..=16 * 1024 * 1024).contains(&chunk_size) {
            return Err(Error::invalid("bad stream parameters"));
        }
        Ok(StreamDecryptor(State {
            cipher: Cipher::new(a, key)?,
            prefix,
            header: aad,
            counter: 0,
            done: false,
            chunk_size: chunk_size as usize,
        }))
    }

    /// `header` must hold at least the full header (extra bytes are ignored).
    pub fn new(password: &str, header: &[u8]) -> Result<(Self, HeaderInfo)> {
        let info = parse_header(header)?;
        let h = header[..info.header_len].to_vec();
        let a = h[5];
        let prefix = h[FIXED_LEN..info.header_len - 4].to_vec();
        let key = argon2id(password.as_bytes(), &h[12..28], info.params)?;
        Ok((
            StreamDecryptor(State {
                cipher: Cipher::new(a, &key)?,
                prefix,
                header: h,
                counter: 0,
                done: false,
                chunk_size: info.chunk_size as usize,
            }),
            info,
        ))
    }

    /// Size of every encrypted chunk except possibly the last.
    pub fn ciphertext_chunk_len(&self) -> usize {
        self.0.chunk_size + TAG_LEN
    }

    pub fn push(&mut self, chunk: &[u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
        let s = &mut self.0;
        if chunk.len() < TAG_LEN || chunk.len() > s.chunk_size + TAG_LEN {
            return Err(Error::invalid("encrypted chunk has the wrong size"));
        }
        let nonce = s.nonce(last);
        let payload = Payload {
            msg: chunk,
            aad: &s.header,
        };
        let pt = match &s.cipher {
            Cipher::X(c) => c.decrypt(chacha20poly1305::XNonce::from_slice(&nonce), payload),
            Cipher::G(c) => c.decrypt(aes_gcm::Nonce::from_slice(&nonce), payload),
        }
        .map_err(|_| Error::BadPassword)?;
        s.advance(last)?;
        Ok(Zeroizing::new(pt))
    }

    pub fn finished(&self) -> bool {
        self.0.done
    }
}

/// Whole-buffer helpers (used by tests, PacShare and small files).
pub fn encrypt_all(
    data: &[u8],
    password: &str,
    alg: Algorithm,
    params: Argon2Params,
    chunk_size: u32,
) -> Result<Vec<u8>> {
    let mut enc = StreamEncryptor::new(password, alg, params, chunk_size)?;
    let mut out = enc.header().to_vec();
    let cs = enc.chunk_size();
    if data.is_empty() {
        out.extend(enc.push(&[], true)?);
        return Ok(out);
    }
    let n = data.len().div_ceil(cs);
    for (i, c) in data.chunks(cs).enumerate() {
        out.extend(enc.push(c, i + 1 == n)?);
    }
    Ok(out)
}

pub fn decrypt_all(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (mut dec, info) = StreamDecryptor::new(password, data)?;
    let body = &data[info.header_len..];
    let cl = dec.ciphertext_chunk_len();
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    if body.is_empty() {
        return Err(Error::invalid("PCF2 file has no data"));
    }
    let n = body.len().div_ceil(cl);
    for (i, c) in body.chunks(cl).enumerate() {
        out.extend_from_slice(&dec.push(c, i + 1 == n)?);
    }
    if !dec.finished() {
        return Err(Error::invalid("PCF2 file is truncated"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: Argon2Params = Argon2Params::TEST;

    #[test]
    fn round_trips_sizes_and_algs() {
        for alg in [Algorithm::Xchacha, Algorithm::AesGcm] {
            for len in [0usize, 1, 1023, 1024, 1025, 5000, 4096] {
                let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                let ct = encrypt_all(&data, "pw", alg, P, 1024).unwrap();
                assert_eq!(parse_header(&ct).unwrap().algorithm, alg);
                assert_eq!(&*decrypt_all(&ct, "pw").unwrap(), &data);
                assert_eq!(decrypt_all(&ct, "wrong").unwrap_err(), Error::BadPassword);
            }
        }
    }

    #[test]
    fn truncation_and_reorder_fail() {
        let data = vec![9u8; 3000];
        let ct = encrypt_all(&data, "pw", Algorithm::Xchacha, P, 1024).unwrap();
        let h = parse_header(&ct).unwrap().header_len;
        // Drop the final chunk: the new last chunk was not flagged last.
        let cut = &ct[..h + 2 * (1024 + TAG_LEN)];
        assert!(decrypt_all(cut, "pw").is_err());
        // Swap chunk 0 and 1.
        let mut sw = ct.clone();
        let (a, b) = (h, h + 1024 + TAG_LEN);
        let c0 = ct[a..b].to_vec();
        let c1 = ct[b..b + 1024 + TAG_LEN].to_vec();
        sw[a..b].copy_from_slice(&c1);
        sw[b..b + 1024 + TAG_LEN].copy_from_slice(&c0);
        assert!(decrypt_all(&sw, "pw").is_err());
        // Header tamper (chunk size field is AAD).
        let mut ht = ct.clone();
        ht[12] ^= 1;
        assert!(decrypt_all(&ht, "pw").is_err());
    }

    #[test]
    fn cbc_is_not_a_stream_alg() {
        assert!(StreamEncryptor::new("pw", Algorithm::AesCbc, P, 1024).is_err());
    }
}
