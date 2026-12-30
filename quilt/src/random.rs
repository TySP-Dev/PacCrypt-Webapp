//! Random numbers from the browser, for `paccrypt-core`.
#![allow(unsafe_code)]

use getrandom::Error;

/// How many bytes to ask for at once.
const PART: usize = 4096;

fn fill(bytes: &mut [u8]) -> Result<(), Error> {
    for part in bytes.chunks_mut(PART) {
        let random = quilt_site::system::random(part.len() as u32);
        if random.len() != part.len() {
            return Err(Error::UNEXPECTED);
        }
        part.copy_from_slice(&random);
    }
    Ok(())
}

getrandom::register_custom_getrandom!(fill);
