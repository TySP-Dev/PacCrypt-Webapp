//! QR codes, drawn on a canvas.

use paccrypt_core::qr::Matrix;
use quilt_site::{
    Done,
    canvas::{self, Color, Command, Paint, Point, Rect, Segment, Shape},
    get,
};

/// The canvas is this wide and high.
const SIZE: f32 = 280.0;
/// Light squares around the code, which scanners need.
const MARGIN: usize = 4;

/// Shows a code in the page's dialog for them.
pub fn show(matrix: &Matrix, title: &str, note: &str) -> Done {
    let side = SIZE / (matrix.size + 2 * MARGIN) as f32;
    let mut dark = Vec::new();
    for (at, _) in matrix.bits.bytes().enumerate().filter(|(_, bit)| *bit == b'1') {
        let (column, row) = (at % matrix.size + MARGIN, at / matrix.size + MARGIN);
        let point = |column: usize, row: usize| Point {
            x: column as f32 * side,
            y: row as f32 * side,
        };
        dark.push(Segment::MoveTo(point(column, row)));
        dark.push(Segment::LineTo(point(column + 1, row)));
        dark.push(Segment::LineTo(point(column + 1, row + 1)));
        dark.push(Segment::LineTo(point(column, row + 1)));
        dark.push(Segment::Close);
    }
    let gray = |light| Color {
        red: light,
        green: light,
        blue: light,
        alpha: 255,
    };
    let all = Rect {
        x: 0.0,
        y: 0.0,
        width: SIZE,
        height: SIZE,
    };
    get("#qr-title")?.set_text(title)?;
    get("#qr-note")?.set_text(note)?;
    canvas::draw(
        get("#qr-code")?.id(),
        &[],
        &[
            Command::Fill((Shape::Rect(all), Paint::Color(gray(255)))),
            Command::Fill((Shape::Path(dark), Paint::Color(gray(0)))),
        ],
    )?;
    get("#qr")?.show()
}

/// Closes it, and forgets the code.
pub fn clear() -> Done {
    get("#qr")?.hide()?;
    canvas::draw(get("#qr-code")?.id(), &[], &[])?;
    Ok(())
}
