//! Encrypting and decrypting files, one after the other.

use std::collections::VecDeque;

use paccrypt_core::{
    Algorithm, Error, engine,
    kdf::{Argon2Params, BASE_PBKDF2_ITERATIONS},
    stream::{self, DEFAULT_CHUNK, StreamDecryptor, StreamEncryptor},
};
use quilt_site::{Done, Element, Problem, downloads, files, get};

use crate::{fail, names, plain, say, take};

/// Largest file that Quilt lets a page read at once and save, in bytes.
pub const MAX_FILE: usize = 16 * 1024 * 1024;
/// More than encrypting ever adds to a file.
const MAX_ADDED: usize = 4096;
/// Finished files that are kept until they are saved, in bytes.
const MAX_KEPT: usize = 48 * 1024 * 1024;
/// Memory that opening a file may take. Anyone can write a larger number into one, and Quilt stops
/// a page that goes over its limit.
pub const MAX_MEMORY_KIB: u32 = 64 * 1024;

struct Job {
    /// The number of the chosen file.
    file: u32,
    name: String,
    size: u64,
    /// Its line on the page.
    row: Element,
}

struct Finished {
    row: Element,
    name: String,
    data: Vec<u8>,
}

/// What was asked for with a click, for all of its files.
struct Run {
    encrypts: bool,
    algorithm: String,
    password: String,
    /// The one being read, and the number of that request.
    now: Option<(u32, Job)>,
    waiting: VecDeque<Job>,
}

#[derive(Default)]
pub struct Files {
    run: Option<Run>,
    finished: Vec<Finished>,
    /// The numbers of files being saved, and their lines.
    saving: Vec<(u32, Element)>,
}

fn is_encrypting() -> Result<bool, Problem> {
    Ok(get("#files-mode")?.value() == "encrypt")
}

impl Files {
    pub fn change_mode(&self) -> Done {
        let encrypts = is_encrypting()?;
        let algorithms = get("#files-algorithm")?;
        let fill = get("#files-fill")?;
        if encrypts {
            algorithms.show()?;
            fill.show()?;
        } else {
            algorithms.hide()?;
            fill.hide()?;
        }
        say("#files-status", "")?;
        get("#files-run")?.set_text(if encrypts {
            "Encrypt files"
        } else {
            "Decrypt files"
        })
    }

    pub fn start(&mut self) -> Done {
        if self.run.is_some() {
            return Ok(());
        }
        let password = take("#files-password")?;
        let chosen = get("#files-chosen")?.files();
        if chosen.is_empty() {
            return fail("#files-status", "Choose one or more files first.");
        }
        if password.is_empty() {
            return fail("#files-status", "Enter a password.");
        }
        say("#files-status", "Working...")?;
        let mut waiting = VecDeque::new();
        for file in chosen {
            let row = get("#files-list")?.append(
                "<row .job><span .grow></> <span .pill .quiet>waiting</> <button .save-file hidden>Save</></>",
            )?;
            row.children()[0].set_text(&file.name)?;
            waiting.push_back(Job {
                file: file.id,
                name: file.name,
                size: file.size,
                row,
            });
        }
        self.run = Some(Run {
            encrypts: is_encrypting()?,
            algorithm: get("#files-algorithm")?.value(),
            password,
            now: None,
            waiting,
        });
        self.next()
    }

    /// Reads the next file, or finishes.
    fn next(&mut self) -> Done {
        let Some(run) = &mut self.run else {
            return Ok(());
        };
        let added = if run.encrypts { MAX_ADDED } else { 0 };
        let kept: usize = self.finished.iter().map(|file| file.data.len()).sum();
        while let Some(job) = run.waiting.pop_front() {
            let problem = if job.size > (MAX_FILE - added) as u64 {
                "over 16 MB, which is too large here"
            } else if kept + job.size as usize > MAX_KEPT {
                "save the finished files first"
            } else {
                mark(job.row, "working", "")?;
                let number = files::read(job.file, 0, MAX_FILE as u32);
                run.now = Some((number, job));
                return Ok(());
            };
            mark(job.row, problem, "bad")?;
        }
        self.run = None;
        say("#files-status", "Done. Save what you want to keep.")
    }

    /// Takes a file that was read. Returns false if it isn't for this.
    pub fn loaded(&mut self, number: u32, file: &Result<Vec<u8>, files::Error>) -> Result<bool, Problem> {
        let Some(run) = &mut self.run else {
            return Ok(false);
        };
        let Some((_, job)) = run.now.take_if(|(waits_for, _)| *waits_for == number) else {
            return Ok(false);
        };
        let result = match file {
            Ok(data) if data.len() as u64 != job.size => Err("it changed meanwhile".to_owned()),
            Ok(data) if run.encrypts => {
                encrypt(&job.name, data, &run.password, &run.algorithm).map_err(|error| plain(&error))
            }
            Ok(data) => decrypt(&job.name, data, &run.password).map_err(|error| plain(&error)),
            Err(_) => Err("it can't be read".to_owned()),
        };
        match result {
            Ok((name, data)) => {
                job.row.children()[0].set_text(&name)?;
                mark(job.row, &names::size(data.len()), "good")?;
                job.row.children()[2].show()?;
                let row = job.row;
                self.finished.push(Finished { row, name, data });
            }
            Err(problem) => mark(job.row, &problem, "bad")?,
        }
        self.next()?;
        Ok(true)
    }

    pub fn save(&mut self, button: Element) -> Done {
        let row = button.around(".job");
        let Some(file) = self.finished.iter().find(|file| Some(file.row) == row) else {
            return Ok(());
        };
        let number = downloads::save(&file.name, &file.data);
        self.saving.push((number, file.row));
        Ok(())
    }

    /// Hears what came of saving. Returns false if it isn't for this.
    pub fn saved(&mut self, number: u32, result: &Result<(), downloads::Error>) -> Result<bool, Problem> {
        let Some(at) = self.saving.iter().position(|(waits_for, _)| *waits_for == number) else {
            return Ok(false);
        };
        let (_, row) = self.saving.swap_remove(at);
        match result {
            // It isn't needed any more, and takes memory.
            Ok(()) => {
                self.finished.retain(|file| file.row != row);
                row.children()[2].hide()?;
                mark(row, "saved", "good")?;
            }
            Err(downloads::Error::Refused) => mark(row, "not saved", "")?,
            Err(_) => mark(row, "it couldn't be saved", "bad")?,
        }
        Ok(true)
    }
}

/// Changes what the line of a file says about it.
fn mark(row: Element, text: &str, class: &str) -> Done {
    let pill = row.children()[1];
    pill.set_text(text)?;
    pill.set_class("good", class == "good")?;
    pill.set_class("bad", class == "bad")?;
    pill.set_class("quiet", class.is_empty())
}

fn encrypt(name: &str, data: &[u8], password: &str, algorithm: &str) -> Result<(String, Vec<u8>), Error> {
    let algorithm = Algorithm::parse(algorithm)?;
    if algorithm == Algorithm::AesCbc {
        let data = engine::encrypt_bytes(algorithm, data, password, BASE_PBKDF2_ITERATIONS)?;
        return Ok((names::safe(name, ".aes_cbc.encrypted"), data));
    }
    let mut stream = StreamEncryptor::new(password, algorithm, Argon2Params::SHARE, DEFAULT_CHUNK)?;
    let mut output = Vec::with_capacity(data.len() + MAX_ADDED);
    output.extend_from_slice(stream.header());
    let mut chunks = data.chunks(stream.chunk_size()).peekable();
    if chunks.peek().is_none() {
        output.extend(stream.push(&[], true)?);
    }
    while let Some(chunk) = chunks.next() {
        output.extend(stream.push(chunk, chunks.peek().is_none())?);
    }
    Ok((names::safe(name, ".paccrypt"), output))
}

/// What the file was called before, and its algorithm if the name says so.
fn before(name: &str) -> (String, Option<Algorithm>) {
    for algorithm in Algorithm::ALL {
        if let Some(name) = name.strip_suffix(&format!(".{}.encrypted", algorithm.id())) {
            return (names::safe(name, ""), Some(algorithm));
        }
    }
    let name = name
        .strip_suffix(".paccrypt")
        .or_else(|| name.strip_suffix(".encrypted"))
        .unwrap_or(name);
    (names::safe(name, ""), None)
}

fn decrypt(name: &str, data: &[u8], password: &str) -> Result<(String, Vec<u8>), Error> {
    let (name, algorithm) = before(name);
    if stream::is_pcf2(data) {
        if stream::parse_header(data)?.params.m_kib > MAX_MEMORY_KIB {
            return Err(Error::invalid("opening it takes more memory than a page has"));
        }
        let (mut stream, info) = StreamDecryptor::new(password, data)?;
        let mut output = Vec::with_capacity(data.len());
        let body = data.get(info.header_len..).unwrap_or_default();
        let mut chunks = body.chunks(stream.ciphertext_chunk_len()).peekable();
        if chunks.peek().is_none() {
            return Err(Error::invalid("the file is cut off"));
        }
        while let Some(chunk) = chunks.next() {
            output.extend_from_slice(&stream.push(chunk, chunks.peek().is_none())?);
        }
        return Ok((name, output));
    }
    let algorithms = algorithm.map_or(Algorithm::ALL.to_vec(), |one| vec![one]);
    let mut last = Error::invalid("this isn't a PacCrypt file");
    for algorithm in algorithms {
        match engine::decrypt_bytes(algorithm, data, password, BASE_PBKDF2_ITERATIONS) {
            Ok(output) => return Ok((name, output.to_vec())),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_come_back_whole() {
        let chunk = DEFAULT_CHUNK as usize;
        for size in [0, 1, chunk - 1, chunk, chunk + 1] {
            let data: Vec<u8> = (0..size).map(|at| at as u8).collect();
            for algorithm in ["xchacha", "aes_gcm", "aes_cbc"] {
                let (name, closed) = encrypt("a.txt", &data, "pw", algorithm).unwrap();
                assert!(closed.len() <= data.len() + MAX_ADDED);
                assert_eq!(
                    decrypt(&name, &closed, "pw").unwrap(),
                    ("a.txt".to_owned(), data.clone())
                );
                assert!(decrypt(&name, &closed, "no").is_err());
                assert!(decrypt(&name, &closed[..closed.len() - 1], "pw").is_err());
            }
        }
        // Someone else's file can't ask for all of the memory.
        let (_, mut closed) = encrypt("a", b"x", "pw", "xchacha").unwrap();
        closed[6..10].copy_from_slice(&(256_u32 * 1024).to_be_bytes());
        assert!(matches!(decrypt("a", &closed, "pw"), Err(Error::Invalid(_))));
    }
}
