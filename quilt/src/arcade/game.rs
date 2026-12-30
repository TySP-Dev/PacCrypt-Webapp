//! The rules of Bit Heist, as in the web app's `game.ts`. A key collects bits in a circuit-board
//! vault while glitches hunt it. A decryptor turns the glitches for a few seconds.

/// An original vault. `#` is a trace, `.` a bit, `o` a decryptor, `-` the core's door, `G` the core
/// and `P` the start.
pub const MAZE: [&[u8; W]; H] = [
    b"###################",
    b"#o.....#...#.....o#",
    b"#.###.#.#.#.#.###.#",
    b"#.................#",
    b"#.##.#.#####.#.##.#",
    b"#....#...#...#....#",
    b"####.###.#.###.####",
    b"####.#.......#.####",
    b"####.#.##-##.#.####",
    b"####...#GGG#...####",
    b"####.#.#####.#.####",
    b"####.#.......#.####",
    b"####.#.#####.#.####",
    b"#........#........#",
    b"#.##.###.#.###.##.#",
    b"#o.#.....P.....#.o#",
    b"##.#.#.#####.#.#.##",
    b"#....#...#...#....#",
    b"#.######.#.######.#",
    b"#.................#",
    b"###################",
];
pub const W: usize = 19;
pub const H: usize = 21;

/// Where the four glitches gather now and then.
const CORNERS: [(f64, f64); 4] = [(17.0, 1.0), (1.0, 1.0), (17.0, 19.0), (1.0, 19.0)];
pub const DOOR: (i32, i32) = (9, 8);
const CORE: (i32, i32) = (9, 9);
const START: (i32, i32) = (9, 15);
const NEAR: f64 = 1e-6;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Dir {
    Up,
    Left,
    Down,
    Right,
    #[default]
    None,
}

/// The order decides which way a glitch goes when two are as good.
const DIRS: [Dir; 4] = [Dir::Up, Dir::Left, Dir::Down, Dir::Right];

impl Dir {
    pub fn step(self) -> (i32, i32) {
        match self {
            Self::Up => (0, -1),
            Self::Left => (-1, 0),
            Self::Down => (0, 1),
            Self::Right => (1, 0),
            Self::None => (0, 0),
        }
    }

    fn back(self) -> Self {
        match self {
            Self::Up => Self::Down,
            Self::Left => Self::Right,
            Self::Down => Self::Up,
            Self::Right => Self::Left,
            Self::None => Self::None,
        }
    }
}

/// Something in the maze, in tiles.
#[derive(Clone, Debug, Default)]
pub struct Mover {
    pub x: f64,
    pub y: f64,
    pub dir: Dir,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Home,
    Leaving,
    Roam,
    Scared,
    /// It was caught, and goes home.
    Eyes,
}

#[derive(Clone, Debug)]
pub struct Glitch {
    pub at: Mover,
    pub kind: usize,
    pub mode: Mode,
    /// Seconds until it leaves the core.
    wait: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Happened {
    Bit,
    Power,
    Caught,
    Lost,
    Cleared,
    Over,
    Extra,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Phase {
    Ready,
    Playing,
    Dying,
    Cleared,
    Over,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tile {
    Empty,
    Bit,
    Power,
}

pub struct Game {
    pub level: u32,
    pub score: u32,
    pub lives: u32,
    pub phase: Phase,
    /// Seconds left of a phase that ends by itself.
    timer: f64,
    pub tiles: [[Tile; W]; H],
    pub player: Mover,
    want: Dir,
    /// Turns while the key moves, for its teeth.
    pub mouth: f64,
    pub glitches: Vec<Glitch>,
    /// Seconds of decryptor left.
    pub scared: f64,
    /// Points for the next glitch.
    chain: u32,
    /// Decides when the glitches gather.
    clock: f64,
    extra_given: bool,
    random: Random,
}

/// `mulberry32`, as in the web app. It only has to look random.
struct Random(u32);

impl Random {
    fn below(&mut self, count: usize) -> usize {
        self.0 = self.0.wrapping_add(0x6d2b_79f5);
        let mut t = self.0;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        let along = f64::from(t ^ (t >> 14)) / 4_294_967_296.0;
        (along * count as f64) as usize
    }
}

fn tile(x: i32, y: i32) -> u8 {
    let row = usize::try_from(y).ok().and_then(|y| MAZE.get(y));
    let tile = row.and_then(|row| row.get(usize::try_from(x).ok()?));
    tile.copied().unwrap_or(b'#')
}

pub fn is_wall(x: i32, y: i32) -> bool {
    tile(x, y) == b'#'
}

fn is_open(x: i32, y: i32, dir: Dir, through_door: bool) -> bool {
    let (dx, dy) = dir.step();
    match tile(x + dx, y + dy) {
        b'#' => false,
        b'-' => through_door,
        _ => true,
    }
}

/// Moves by some tiles. At each middle of a tile, `decide` gets the way it goes and says where to.
fn advance(at: &mut Mover, tiles: f64, mut decide: impl FnMut(Dir, i32, i32) -> Dir) {
    let mut left = tiles;
    for _ in 0..16 {
        if left <= NEAR {
            return;
        }
        let (x, y) = (at.x.round(), at.y.round());
        if (at.x - x).abs() < NEAR && (at.y - y).abs() < NEAR {
            (at.x, at.y) = (x, y);
            at.dir = decide(at.dir, x as i32, y as i32);
        }
        let (dx, dy) = at.dir.step();
        if (dx, dy) == (0, 0) {
            return;
        }
        let along = if dx != 0 { &mut at.x } else { &mut at.y };
        let sign = f64::from(dx + dy);
        let next = if sign > 0.0 {
            (*along + NEAR).floor() + 1.0
        } else {
            (*along - NEAR).ceil() - 1.0
        };
        let step = left.min((next - *along).abs());
        *along += sign * step;
        left -= step;
        if (next - *along).abs() < NEAR {
            *along = next;
        }
    }
}

impl Game {
    pub fn new(seed: u32) -> Self {
        let mut game = Self {
            level: 1,
            score: 0,
            lives: 3,
            phase: Phase::Ready,
            timer: 2.0,
            tiles: [[Tile::Empty; W]; H],
            player: Mover::default(),
            want: Dir::None,
            mouth: 0.0,
            glitches: Vec::new(),
            scared: 0.0,
            chain: 200,
            clock: 0.0,
            extra_given: false,
            random: Random(seed),
        };
        game.fill();
        game.reset();
        game
    }

    fn fill(&mut self) {
        for (tiles, row) in self.tiles.iter_mut().zip(MAZE) {
            *tiles = row.map(|tile| match tile {
                b'.' => Tile::Bit,
                b'o' => Tile::Power,
                _ => Tile::Empty,
            });
        }
    }

    /// Puts everyone where they start.
    fn reset(&mut self) {
        self.player = Mover {
            x: f64::from(START.0),
            y: f64::from(START.1),
            dir: Dir::None,
        };
        self.want = Dir::None;
        self.mouth = 0.0;
        self.scared = 0.0;
        self.clock = 0.0;
        self.glitches = (0..4)
            .map(|kind| {
                let is_out = kind == 0;
                let (x, y) = if is_out {
                    (DOOR.0, DOOR.1 - 1)
                } else {
                    (7 + kind, CORE.1)
                };
                Glitch {
                    at: Mover {
                        x: f64::from(x),
                        y: f64::from(y),
                        dir: Dir::Left,
                    },
                    kind: kind as usize,
                    mode: if is_out { Mode::Roam } else { Mode::Home },
                    wait: f64::from(kind) * 2.5,
                }
            })
            .collect();
    }

    pub fn steer(&mut self, dir: Dir) {
        self.want = dir;
        // Turning around never has to wait for the middle of a tile.
        if dir != Dir::None && dir == self.player.dir.back() {
            self.player.dir = dir;
        }
    }

    pub fn give_up(&mut self) {
        self.phase = Phase::Over;
    }

    fn player_speed(&self) -> f64 {
        (5.4 + f64::from(self.level) * 0.2).min(7.0)
    }

    fn glitch_speed(&self) -> f64 {
        (4.6 + f64::from(self.level) * 0.3).min(6.8)
    }

    /// Where a glitch heads while it hunts. Each has its own way.
    fn target(&self, glitch: &Glitch, x: i32, y: i32) -> (f64, f64) {
        let player = (self.player.x.round(), self.player.y.round());
        // They gather in their corners for a moment, and then hunt.
        if self.clock % 27.0 < 6.0 {
            return CORNERS[glitch.kind];
        }
        let away = (f64::from(x) - player.0).hypot(f64::from(y) - player.1);
        let (dx, dy) = self.player.dir.step();
        match glitch.kind {
            0 => player,
            1 => (player.0 + f64::from(dx) * 3.0, player.1 + f64::from(dy) * 3.0),
            2 if away <= 5.0 => CORNERS[2],
            3 if away <= 7.0 => CORNERS[3],
            _ => player,
        }
    }

    fn move_glitch(&mut self, number: usize, seconds: f64) {
        let mut glitch = self.glitches[number].clone();
        if glitch.mode == Mode::Home {
            glitch.wait -= seconds;
            if glitch.wait <= 0.0 {
                glitch.mode = Mode::Leaving;
                glitch.at = Mover {
                    x: f64::from(CORE.0),
                    y: f64::from(CORE.1),
                    dir: Dir::Up,
                };
            }
            self.glitches[number] = glitch;
            return;
        }
        let speed = match glitch.mode {
            Mode::Eyes => 10.0,
            Mode::Scared => self.glitch_speed() * 0.55,
            Mode::Leaving => 3.0,
            _ => self.glitch_speed(),
        };
        let mut at = glitch.at.clone();
        advance(&mut at, speed * seconds, |dir, x, y| {
            if glitch.mode == Mode::Leaving && (x, y) == (DOOR.0, DOOR.1 - 1) {
                glitch.mode = if self.scared > 0.0 {
                    Mode::Scared
                } else {
                    Mode::Roam
                };
            }
            if glitch.mode == Mode::Eyes && (x, y) == CORE {
                glitch.mode = Mode::Leaving;
                return Dir::Up;
            }
            self.choose(&glitch, dir, x, y)
        });
        glitch.at = at;
        self.glitches[number] = glitch;
    }

    fn choose(&mut self, glitch: &Glitch, dir: Dir, x: i32, y: i32) -> Dir {
        let through_door = matches!(glitch.mode, Mode::Leaving | Mode::Eyes);
        let ways = |may_turn: bool| {
            let is_way = |way: &Dir| (may_turn || *way != dir.back()) && is_open(x, y, *way, through_door);
            DIRS.into_iter().filter(is_way).collect::<Vec<_>>()
        };
        let mut open = ways(false);
        if open.is_empty() {
            open = ways(true);
        }
        if open.is_empty() {
            return Dir::None;
        }
        let to = match glitch.mode {
            Mode::Scared => return open[self.random.below(open.len())],
            Mode::Eyes => (f64::from(CORE.0), f64::from(CORE.1)),
            Mode::Leaving => (f64::from(DOOR.0), f64::from(DOOR.1 - 1)),
            _ => self.target(glitch, x, y),
        };
        let far = |way: &Dir| {
            let (dx, dy) = way.step();
            (f64::from(x + dx) - to.0).powi(2) + (f64::from(y + dy) - to.1).powi(2)
        };
        let best = open.into_iter().min_by(|a, b| far(a).total_cmp(&far(b)));
        best.unwrap_or_default()
    }

    /// Plays on for a moment, and returns what happened in it.
    pub fn play(&mut self, seconds: f64) -> Vec<Happened> {
        let mut happened = Vec::new();
        let seconds = seconds.min(0.05);
        match self.phase {
            Phase::Over => return happened,
            Phase::Playing => {}
            _ => {
                self.wait(seconds, &mut happened);
                return happened;
            }
        }

        self.clock += seconds;
        if self.scared > 0.0 {
            self.scared = (self.scared - seconds).max(0.0);
            if self.scared == 0.0 {
                self.change_modes(Mode::Scared, Mode::Roam);
            }
        }

        let (tiles, want) = (self.player_speed() * seconds, self.want);
        advance(&mut self.player, tiles, |dir, x, y| {
            let mut ways = [want, dir].into_iter();
            ways.find(|way| *way != Dir::None && is_open(x, y, *way, false))
                .unwrap_or_default()
        });
        if self.player.dir != Dir::None {
            self.mouth = (self.mouth + seconds * 10.0) % std::f64::consts::TAU;
        }
        self.collect(&mut happened);
        if !self.extra_given && self.score >= 10_000 {
            self.extra_given = true;
            self.lives += 1;
            happened.push(Happened::Extra);
        }

        for number in 0..self.glitches.len() {
            self.move_glitch(number, seconds);
            let player = (self.player.x, self.player.y);
            let glitch = &mut self.glitches[number];
            let is_near = (glitch.at.x - player.0).hypot(glitch.at.y - player.1) < 0.6;
            match glitch.mode {
                Mode::Home | Mode::Eyes => {}
                _ if !is_near => {}
                Mode::Scared => {
                    glitch.mode = Mode::Eyes;
                    self.score += self.chain;
                    self.chain = (self.chain * 2).min(1600);
                    happened.push(Happened::Caught);
                }
                _ => {
                    self.lives -= 1;
                    self.phase = Phase::Dying;
                    self.timer = 1.2;
                    happened.push(Happened::Lost);
                    return happened;
                }
            }
        }

        if self.tiles.iter().flatten().all(|tile| *tile == Tile::Empty) {
            self.score += 500;
            self.phase = Phase::Cleared;
            self.timer = 1.5;
            happened.push(Happened::Cleared);
        }
        happened
    }

    /// Counts down a phase that ends by itself.
    fn wait(&mut self, seconds: f64, happened: &mut Vec<Happened>) {
        self.timer -= seconds;
        if self.timer > 0.0 {
            return;
        }
        match self.phase {
            Phase::Ready => {
                self.phase = Phase::Playing;
                return;
            }
            Phase::Dying if self.lives == 0 => {
                self.phase = Phase::Over;
                happened.push(Happened::Over);
                return;
            }
            Phase::Cleared => {
                self.level += 1;
                self.fill();
            }
            _ => {}
        }
        self.reset();
        self.phase = Phase::Ready;
        self.timer = 1.5;
    }

    /// Takes what is on the key's tile.
    fn collect(&mut self, happened: &mut Vec<Happened>) {
        let (x, y) = (self.player.x.round(), self.player.y.round());
        if (self.player.x - x).hypot(self.player.y - y) >= 0.35 {
            return;
        }
        let tile = &mut self.tiles[y as usize][x as usize];
        match std::mem::replace(tile, Tile::Empty) {
            Tile::Empty => {}
            Tile::Bit => {
                self.score += 10;
                happened.push(Happened::Bit);
            }
            Tile::Power => {
                self.score += 50;
                self.scared = (7.0 - f64::from(self.level - 1) * 0.75).max(2.0);
                self.chain = 200;
                self.change_modes(Mode::Roam, Mode::Scared);
                happened.push(Happened::Power);
            }
        }
    }

    /// Glitches that get scared turn around.
    fn change_modes(&mut self, from: Mode, to: Mode) {
        for glitch in self.glitches.iter_mut().filter(|glitch| glitch.mode == from) {
            glitch.mode = to;
            if to == Mode::Scared {
                glitch.at.dir = glitch.at.dir.back();
            }
        }
    }
}

// The same tests as the web app's.
#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: f64 = 1.0 / 60.0;

    fn run(game: &mut Game, seconds: f64) -> Vec<Happened> {
        let frames = (seconds / FRAME).ceil() as usize;
        (0..frames).flat_map(|_| game.play(FRAME)).collect()
    }

    fn playing(seed: u32) -> Game {
        let mut game = Game::new(seed);
        run(&mut game, 2.1);
        assert_eq!(game.phase, Phase::Playing);
        game
    }

    #[test]
    fn every_bit_can_be_reached() {
        let mut seen = [[false; W]; H];
        let mut next = vec![START];
        while let Some((x, y)) = next.pop() {
            if is_wall(x, y) || tile(x, y) == b'-' || seen[y as usize][x as usize] {
                continue;
            }
            seen[y as usize][x as usize] = true;
            next.extend([(x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)]);
        }
        let game = Game::new(1);
        for (tiles, seen) in game.tiles.iter().zip(seen) {
            assert!(
                tiles
                    .iter()
                    .zip(seen)
                    .all(|(tile, seen)| *tile == Tile::Empty || seen)
            );
        }
        assert_eq!(tile(START.0, START.1), b'P');
        assert_eq!(tile(DOOR.0, DOOR.1), b'-');
    }

    #[test]
    fn collects_bits_and_stops_at_walls() {
        let mut game = playing(1);
        game.steer(Dir::Up);
        run(&mut game, 0.5);
        assert_eq!((game.player.x, game.player.y), (9.0, 15.0));
        game.steer(Dir::Left);
        assert!(run(&mut game, 0.6).contains(&Happened::Bit));
        assert!(game.player.x < 9.0 && game.score > 0);
    }

    #[test]
    fn a_decryptor_scares_glitches() {
        let mut game = playing(1);
        (game.player.x, game.player.y) = (2.0, 15.0);
        game.steer(Dir::Left);
        run(&mut game, 0.3);
        assert!(game.scared > 0.0);
        assert_eq!(game.glitches[0].mode, Mode::Scared);
        game.glitches[0].at = game.player.clone();
        let before = game.score;
        assert!(game.play(FRAME).contains(&Happened::Caught));
        assert!(game.score - before >= 200);
        assert_eq!(game.glitches[0].mode, Mode::Eyes);
        // It goes home and comes out again.
        (game.player.x, game.player.y) = (1.0, 19.0);
        game.steer(Dir::None);
        for _ in 0..600 {
            game.lives = 3;
            game.play(FRAME);
            if game.glitches[0].mode == Mode::Roam {
                return;
            }
        }
        panic!("{:?}", game.glitches[0]);
    }

    #[test]
    fn three_glitches_end_the_game() {
        let mut game = Game::new(1);
        for lives in (0..3).rev() {
            run(&mut game, 3.5);
            assert_eq!(game.phase, Phase::Playing);
            game.glitches[0].at = game.player.clone();
            assert!(game.play(FRAME).contains(&Happened::Lost));
            assert_eq!(game.lives, lives);
        }
        assert!(run(&mut game, 1.5).contains(&Happened::Over));
        assert_eq!(game.phase, Phase::Over);
    }

    #[test]
    fn an_empty_vault_leads_to_the_next() {
        let mut game = playing(1);
        game.tiles = [[Tile::Empty; W]; H];
        assert!(game.play(FRAME).contains(&Happened::Cleared));
        run(&mut game, 3.2);
        assert_eq!((game.level, game.phase), (2, Phase::Playing));
        assert!(
            game.tiles
                .iter()
                .flatten()
                .filter(|tile| **tile == Tile::Bit)
                .count()
                > 100
        );
    }

    #[test]
    fn glitches_leave_the_core() {
        let mut game = Game::new(7);
        run(&mut game, 12.0);
        let is_out = |at: &Mover| at.y < 8.0 || at.y > 10.0 || at.x < 7.0 || at.x > 11.0;
        let out = game.glitches.iter().filter(|glitch| is_out(&glitch.at));
        assert!(out.count() >= 3);
        for glitch in &game.glitches {
            assert!(!is_wall(glitch.at.x.round() as i32, glitch.at.y.round() as i32));
        }
    }
}
