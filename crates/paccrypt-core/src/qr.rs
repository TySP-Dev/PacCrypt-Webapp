//! QR codes drawn in-app (no network, no image files): returns the module matrix.

use crate::error::{Error, Result};
use qrcode::{EcLevel, QrCode};
use serde::Serialize;

#[derive(Serialize)]
pub struct Matrix {
    pub size: usize,
    /// Row-major, one char per module: '1' dark, '0' light.
    pub bits: String,
}

pub fn matrix(text: &str) -> Result<Matrix> {
    // Shown on a screen, a long link is easier to scan with fewer, bigger modules.
    let level = if text.len() > 300 { EcLevel::L } else { EcLevel::M };
    let code = QrCode::with_error_correction_level(text.as_bytes(), level)
        .map_err(|e| Error::invalid(format!("too much data for a QR code ({e})")))?;
    let size = code.width();
    let bits = code
        .to_colors()
        .iter()
        .map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' })
        .collect();
    Ok(Matrix { size, bits })
}

#[cfg(test)]
mod tests {
    #[test]
    fn draws() {
        let m = super::matrix("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(m.bits.len(), m.size * m.size);
        assert!(m.size >= 21);
    }
}
