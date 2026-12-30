//! Draws Bit Heist. Every picture is made here, as in the web app's `draw.ts`.

use std::f32::consts::{FRAC_PI_2, PI};

use quilt_site::{
    Problem,
    canvas::{self, Align, Color, Command, Group, Paint, Point, Radial, Rect, Segment, Shape, Stroke, Text},
};

use super::game::{DOOR, Dir, Game, Glitch, H, Mode, Phase, Tile, W, is_wall};

const COLORS: [Color; 4] = [PINK, CYAN, rgb(0x39, 0xff, 0x88), rgb(0xff, 0x9a, 0x3c)];
const PINK: Color = rgb(0xff, 0x3e, 0xa5);
const CYAN: Color = rgb(0x22, 0xf3, 0xff);
const YELLOW: Color = rgb(0xff, 0xd4, 0x00);
const DARK: Color = rgb(0x04, 0x06, 0x16);

/// The glitch, with its legs in two places. `e` is where its eye starts.
const BUG: [[&[u8; 8]; 8]; 2] = [
    [
        b"##.####.",
        b"##.#####",
        b"...#####",
        b"###e.###",
        b"###..###",
        b"#####...",
        b"#####.##",
        b".####.##",
    ],
    [
        b".####.##",
        b"#####.##",
        b"#####...",
        b"###e.###",
        b"###..###",
        b"...#####",
        b"##.#####",
        b"##.####.",
    ],
];

const fn rgb(red: u8, green: u8, blue: u8) -> Color {
    Color {
        red,
        green,
        blue,
        alpha: 255,
    }
}

fn faded(color: Color, alpha: u8) -> Color {
    Color { alpha, ..color }
}

fn point(x: f32, y: f32) -> Point {
    Point { x, y }
}

fn rect(x: f32, y: f32, width: f32, height: f32) -> Rect {
    Rect { x, y, width, height }
}

fn fill(shape: Shape, color: Color) -> Command {
    Command::Fill((shape, Paint::Color(color)))
}

fn stroke(shape: Shape, color: Color, width: f32) -> Command {
    let paint = Paint::Color(color);
    Command::Stroke(Stroke { shape, paint, width })
}

/// Several rectangles as one shape.
fn dots(places: impl Iterator<Item = Rect>) -> Shape {
    let corners = places.flat_map(|at| {
        let (right, bottom) = (at.x + at.width, at.y + at.height);
        [
            Segment::MoveTo(point(at.x, at.y)),
            Segment::LineTo(point(right, at.y)),
            Segment::LineTo(point(right, bottom)),
            Segment::LineTo(point(at.x, bottom)),
            Segment::Close,
        ]
    });
    Shape::Path(corners.collect())
}

/// The vault itself, which stays the same.
pub struct Board(Vec<Command>);

impl Default for Board {
    fn default() -> Self {
        let is_inside = |x: i32, y: i32| (0..W as i32).contains(&x) && (0..H as i32).contains(&y);
        // Only walls beside the way are drawn, so that they look like the lines of a circuit.
        let is_line = |x: i32, y: i32| {
            let mut around = (-1..=1).flat_map(|dx| (-1..=1).map(move |dy| (x + dx, y + dy)));
            is_wall(x, y) && is_inside(x, y) && around.any(|(x, y)| !is_wall(x, y))
        };
        let mut lines = Vec::new();
        let mut pads = Vec::new();
        for (x, y) in (0..W as i32).flat_map(|x| (0..H as i32).map(move |y| (x, y))) {
            if !is_line(x, y) {
                continue;
            }
            let middle = point(x as f32 + 0.5, y as f32 + 0.5);
            for (dx, dy) in [(1, 0), (0, 1)] {
                if is_line(x + dx, y + dy) {
                    let end = point(middle.x + dx as f32, middle.y + dy as f32);
                    lines.extend([Segment::MoveTo(middle), Segment::LineTo(end)]);
                }
            }
            let walls = |dx, dy| [is_wall(x - dx, y - dy), is_wall(x + dx, y + dy)];
            let count = |walls: [bool; 2]| walls.into_iter().filter(|is_wall| *is_wall).count();
            let (across, down) = (count(walls(1, 0)), count(walls(0, 1)));
            // Where a line ends.
            if across + down < 4 && matches!((across, down), (1, 0) | (0, 1) | (0, 0)) {
                pads.push(fill(Shape::Circle((middle, 0.16)), rgb(0x7f, 0xe9, 0xff)));
            }
        }
        let lines = Shape::Path(lines);
        let whole = rect(0.0, 0.0, W as f32, H as f32);
        let mut commands = vec![
            fill(Shape::Rect(whole), DARK),
            stroke(lines.clone(), faded(CYAN, 56), 0.42),
            stroke(lines, rgb(0x2a, 0x7d, 0xbb), 0.14),
        ];
        commands.append(&mut pads);
        let door = (0..3).map(|part| {
            let x = DOOR.0 as f32 + part as f32 * 0.36 + 0.04;
            rect(x, DOOR.1 as f32 + 0.44, 0.2, 0.12)
        });
        commands.push(fill(dots(door), PINK));
        Self(commands)
    }
}

impl Board {
    /// Shows the game. `time` moves the small things, and is nothing for those who don't want that.
    pub fn draw(&self, canvas: u64, game: &Game, width: f32, time: Option<f64>) -> Result<(), Problem> {
        let scale = width / W as f32;
        let mut commands = vec![Command::Begin(Group {
            transform: Some((scale, 0.0, 0.0, scale, 0.0, 0.0)),
            clip: None,
            opacity: 1.0,
        })];
        commands.extend_from_slice(&self.0);

        let places = |wanted: Tile| {
            let rows = game.tiles.iter().enumerate();
            rows.flat_map(move |(y, row)| {
                let tiles = row.iter().enumerate();
                tiles
                    .filter(move |(_, tile)| **tile == wanted)
                    .map(move |(x, _)| point(x as f32 + 0.5, y as f32 + 0.5))
            })
        };
        let bits = places(Tile::Bit).map(|at| rect(at.x - 0.08, at.y - 0.08, 0.16, 0.16));
        commands.push(fill(dots(bits), YELLOW));
        let pulse = time.map_or(1.0, |time| 0.75 + 0.25 * (time * 6.0).sin()) as f32;
        for at in places(Tile::Power) {
            commands.push(stroke(Shape::Circle((at, 0.3 * pulse)), PINK, 0.12));
            commands.push(fill(Shape::Circle((point(at.x, at.y - 0.05), 0.08)), PINK));
            let slot = rect(at.x - 0.035, at.y, 0.07, 0.13);
            commands.push(fill(Shape::Rect(slot), PINK));
        }

        for glitch in &game.glitches {
            draw_glitch(&mut commands, glitch, game, time);
        }
        let is_shown = time.is_none_or(|time| (time * 8.0) as i64 % 2 == 0);
        if game.phase != Phase::Dying || is_shown {
            draw_key(&mut commands, game);
        }
        draw_label(&mut commands, game);
        commands.push(Command::End);
        Ok(canvas::draw(canvas, &[], &commands)?)
    }
}

fn draw_label(commands: &mut Vec<Command>, game: &Game) {
    let label = match game.phase {
        Phase::Ready if game.level > 1 => format!("LEVEL {}", game.level),
        Phase::Ready => "READY".to_owned(),
        Phase::Cleared => "VAULT CLEARED".to_owned(),
        Phase::Over => "GAME OVER".to_owned(),
        Phase::Playing | Phase::Dying => return,
    };
    let middle = W as f32 / 2.0;
    let width = label.len() as f32 * 0.55 + 1.0;
    let back = rect(middle - width / 2.0, 11.03, width, 0.94);
    commands.push(fill(Shape::Rect(back), faded(DARK, 220)));
    commands.push(Command::Text(Text {
        value: label,
        at: point(middle, 11.82),
        align: Align::Center,
        size: 0.9,
        family: "monospace".to_owned(),
        weight: 900,
        italic: false,
        color: if game.phase == Phase::Over { PINK } else { YELLOW },
    }));
}

/// The player: a key, with its teeth in front.
fn draw_key(commands: &mut Vec<Command>, game: &Game) {
    let (x, y) = (game.player.x as f32 + 0.5, game.player.y as f32 + 0.5);
    let turn = match game.player.dir {
        Dir::Right | Dir::None => 0.0,
        Dir::Down => FRAC_PI_2,
        Dir::Left => PI,
        Dir::Up => -FRAC_PI_2,
    };
    let (sin, cos) = turn.sin_cos();
    commands.push(Command::Begin(Group {
        transform: Some((cos, sin, -sin, cos, x, y)),
        clip: None,
        opacity: 1.0,
    }));
    let glow = Paint::Radial(Radial {
        center: point(0.0, 0.0),
        radius: 0.8,
        stops: vec![(0.0, faded(YELLOW, 90)), (1.0, faded(YELLOW, 0))],
    });
    commands.push(Command::Fill((Shape::Circle((point(0.0, 0.0), 0.8)), glow)));
    commands.push(stroke(Shape::Circle((point(-0.2, 0.0), 0.22)), YELLOW, 0.13));
    // The teeth nibble.
    let bite = (game.mouth.sin().abs() * 0.08) as f32;
    let parts = [
        rect(0.0, -0.07, 0.45, 0.14),
        rect(0.22, 0.05, 0.08, 0.12 + bite),
        rect(0.36, 0.05, 0.08, 0.18 - bite),
    ];
    commands.extend(parts.map(|part| fill(Shape::Rect(part), YELLOW)));
    commands.push(Command::End);
}

fn draw_glitch(commands: &mut Vec<Command>, glitch: &Glitch, game: &Game, time: Option<f64>) {
    const DOT: f32 = 1.0 / 9.0;
    let is_scared = glitch.mode == Mode::Scared;
    let beat = |times: f64| time.map_or(0, |time| (time * times) as i64);
    let ends_soon = is_scared && game.scared < 2.0 && beat(6.0) % 2 == 1;
    let color = match (is_scared, ends_soon) {
        (true, true) => rgb(0xe8, 0xec, 0xff),
        (true, false) => rgb(0x4a, 0x55, 0xc8),
        _ => COLORS[glitch.kind],
    };
    // It jumps to the side now and then, as a glitch does.
    let jumps = matches!(glitch.mode, Mode::Home | Mode::Leaving | Mode::Roam)
        && time.is_some()
        && (beat(20.0) + glitch.kind as i64) % 17 == 0;
    let left = glitch.at.x as f32 + 0.5 - 4.0 * DOT + if jumps { DOT } else { 0.0 };
    let top = glitch.at.y as f32 + 0.5 - 4.0 * DOT;
    let bug = BUG[(beat(8.0) % 2) as usize];
    let cells = bug.iter().enumerate().flat_map(|(row, cells)| {
        let cells = cells.iter().enumerate();
        cells.map(move |(column, cell)| (left + column as f32 * DOT, top + row as f32 * DOT, *cell))
    });
    if glitch.mode != Mode::Eyes {
        // A little larger, so that no lines show between them.
        let body = cells.clone().filter(|(_, _, cell)| *cell == b'#');
        let body = dots(body.map(|(x, y, _)| rect(x, y, DOT * 1.04, DOT * 1.04)));
        commands.push(fill(body, color));
    }
    for (x, y, _) in cells.filter(|(_, _, cell)| *cell == b'e') {
        let eye = Shape::Rect(rect(x, y, DOT * 2.0, DOT * 2.0));
        commands.push(fill(eye, if is_scared { PINK } else { rgb(255, 255, 255) }));
        if !is_scared {
            // It looks where it goes.
            let (dx, dy) = glitch.at.dir.step();
            let place = |from: f32, step: i32| from + (0.5 + step as f32 * 0.5) * DOT;
            let pupil = rect(place(x, dx), place(y, dy), DOT, DOT);
            commands.push(fill(Shape::Rect(pupil), rgb(0x05, 0x06, 0x0f)));
        }
    }
}
