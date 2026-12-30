//! The arcade: PacCrypt's own maze game, Bit Heist.

mod draw;
mod game;
mod sound;

use draw::Board;
use game::{Dir, Game, Happened, Phase};
use quilt_site::{
    Done, Element,
    events::{Key, Pointer, PointerAction},
    get, storage, system,
};
use sound::Sounds;

use crate::{fail, say};

const STATUS: &str = "#arcade-status";
/// What the best score is stored as. It isn't a secret, so it isn't encrypted.
const STORED: &str = "arcade-best";
/// The least that a finger moves to steer, in px.
const SWIPE: f32 = 18.0;

#[derive(Default)]
pub struct Arcade {
    game: Option<Game>,
    board: Board,
    /// Made when the game first starts, because most visitors never play.
    sounds: Option<Sounds>,
    is_paused: bool,
    best: u32,
    /// The request for what is stored, if one waits for its answer.
    reading: Option<u32>,
    writing: Option<u32>,
    /// Whether the visitor wants the best score kept on this device.
    is_kept: bool,
    width: f32,
    last_frame: Option<f64>,
    /// Whether a frame was asked for that hasn't come yet.
    is_waiting: bool,
    pressed_at: Option<(f32, f32)>,
    /// What the page says now, so that it only changes when it must.
    said: Option<(u32, u32, u32, Phase, bool)>,
}

impl Arcade {
    /// Starts a new game.
    pub fn start(&mut self) -> Done {
        let seed = system::random(4).try_into().unwrap_or_default();
        self.game = Some(Game::new(u32::from_le_bytes(seed)));
        if self.sounds.is_none() {
            self.sounds = Some(Sounds::new()?);
        }
        self.is_paused = false;
        self.last_frame = None;
        self.said = None;
        get("#arcade-intro")?.hide()?;
        get("#arcade-game")?.show()?;
        say(STATUS, "")?;
        get("#maze")?.focus()?;
        self.show(None)
    }

    pub fn pause_or_go(&mut self) -> Done {
        if self.is_paused {
            self.is_paused = false;
            get("#maze")?.focus()?;
            say(STATUS, "")?;
            self.show(None)
        } else {
            self.pause()
        }
    }

    /// Stops the clock, when there is a game that goes on.
    pub fn pause(&mut self) -> Done {
        let is_on = self.game.as_ref().is_some_and(|game| game.phase != Phase::Over);
        if !is_on || self.is_paused {
            return Ok(());
        }
        self.is_paused = true;
        self.last_frame = None;
        say(STATUS, "Paused.")?;
        self.show(None)
    }

    pub fn end(&mut self) -> Done {
        if let Some(game) = &mut self.game
            && game.phase != Phase::Over
        {
            game.give_up();
            self.finish()?;
        }
        self.show(None)
    }

    pub fn steer(&mut self, dir: Dir) -> Done {
        let Some(game) = &mut self.game else {
            return Ok(());
        };
        game.steer(dir);
        if self.is_paused {
            self.pause_or_go()
        } else {
            Ok(())
        }
    }

    /// One of the four buttons under the maze.
    pub fn press(&mut self, button: Element) -> Done {
        let ways = [
            ("#steer-up", Dir::Up),
            ("#steer-left", Dir::Left),
            ("#steer-down", Dir::Down),
        ];
        let way = ways.into_iter().find(|(name, _)| button.is(name));
        self.steer(way.map_or(Dir::Right, |(_, dir)| dir))?;
        get("#maze")?.focus()
    }

    pub fn key(&mut self, key: &Key) -> Done {
        if !key.down {
            return Ok(());
        }
        // Where the key is counts for W, A, S and D, whatever it types.
        let dir = match key.code.as_str() {
            "ArrowUp" | "KeyW" => Dir::Up,
            "ArrowLeft" | "KeyA" => Dir::Left,
            "ArrowDown" | "KeyS" => Dir::Down,
            "ArrowRight" | "KeyD" => Dir::Right,
            _ if key.repeat => return Ok(()),
            _ if matches!(key.key.as_str(), "p" | "P" | " ") => return self.pause_or_go(),
            _ => return Ok(()),
        };
        self.steer(dir)
    }

    pub fn pointer(&mut self, pointer: &Pointer) -> Done {
        match pointer.action {
            PointerAction::Down => self.pressed_at = Some((pointer.x, pointer.y)),
            PointerAction::Up => {
                let Some((x, y)) = self.pressed_at.take() else {
                    return Ok(());
                };
                let (x, y) = (pointer.x - x, pointer.y - y);
                if x.abs().max(y.abs()) >= SWIPE {
                    return self.steer(match (x.abs() > y.abs(), x > 0.0, y > 0.0) {
                        (true, true, _) => Dir::Right,
                        (true, false, _) => Dir::Left,
                        (false, _, true) => Dir::Down,
                        (false, _, false) => Dir::Up,
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn resize(&mut self, width: f32) -> Done {
        self.width = width;
        self.show(None)
    }

    pub fn frame(&mut self, now: f64) -> Done {
        self.is_waiting = false;
        let Some(game) = &mut self.game else {
            return Ok(());
        };
        let seconds = self.last_frame.replace(now).map_or(0.0, |last| now - last);
        if self.is_paused {
            return Ok(());
        }
        let happened = game.play(seconds);
        if let Some(sounds) = &mut self.sounds
            && get("#arcade-sound")?.is_checked()
        {
            for happened in &happened {
                sounds.play(*happened);
            }
        }
        if happened.contains(&Happened::Over) {
            self.finish()?;
        }
        self.show(Some(now))
    }

    fn finish(&mut self) -> Done {
        let Some(game) = &self.game else {
            return Ok(());
        };
        let (score, level) = (game.score, game.level);
        self.is_paused = false;
        let is_best = score > self.best;
        if is_best {
            self.best = score;
            if self.is_kept {
                self.reading = Some(storage::read());
            }
        }
        let score = match score {
            0 => "No score this run.".to_owned(),
            _ if is_best => format!("New best: {score}, on level {level}."),
            _ => format!(
                "You scored {score}, on level {level}. Your best is still {}.",
                self.best
            ),
        };
        say(STATUS, &score)?;
        self.show_best()
    }

    fn show_best(&self) -> Done {
        let best = match self.best {
            0 => "No best score yet".to_owned(),
            best => format!("Your best: {best}"),
        };
        get("#arcade-best")?.set_text(best)?;
        let keep = get("#arcade-keep")?;
        let is_done = self.is_kept || self.best == 0;
        if is_done { keep.hide() } else { keep.show() }
    }

    /// Asks for what is stored, to keep the better of that and this one.
    pub fn keep_best(&mut self) {
        self.reading = Some(storage::read());
    }

    /// Looks for the best score in what is stored, whoever asked for that.
    pub fn stored(&mut self, number: u32, values: &Result<Vec<(String, Vec<u8>)>, storage::Error>) -> Done {
        let is_own = self.reading.take_if(|waits_for| *waits_for == number).is_some();
        let Ok(values) = values else {
            return if is_own {
                fail(
                    STATUS,
                    "Without storage, the best score is forgotten when the page closes.",
                )
            } else {
                Ok(())
            };
        };
        let stored = values.iter().find(|(name, _)| name == STORED);
        let best = stored.and_then(|(_, best)| std::str::from_utf8(best).ok()?.parse().ok());
        self.is_kept |= is_own || best.is_some();
        let best = best.unwrap_or(0);
        if is_own && self.best > best {
            let value = self.best.to_string();
            self.writing = Some(storage::write(STORED, Some(value.as_bytes())));
        }
        self.best = self.best.max(best);
        self.show_best()
    }

    pub fn saved(&mut self, number: u32, result: &Result<(), storage::Error>) -> Done {
        let is_own = self.writing.take_if(|waits_for| *waits_for == number).is_some();
        if is_own && result.is_err() {
            return fail(STATUS, "The best score couldn't be saved.");
        }
        Ok(())
    }

    /// Shows the game as it is now, and asks for the next frame if it goes on.
    fn show(&mut self, now: Option<f64>) -> Done {
        let Some(game) = &self.game else {
            return Ok(());
        };
        if self.width > 0.0 {
            let time = now.filter(|_| !system::reduced_motion());
            self.board.draw(get("#maze")?.id(), game, self.width, time)?;
        }
        let is_over = game.phase == Phase::Over;
        if !is_over && !self.is_paused && !self.is_waiting {
            self.is_waiting = true;
            system::request_frame();
        }
        let now = (game.score, game.level, game.lives, game.phase, self.is_paused);
        if self.said.replace(now) == Some(now) {
            return Ok(());
        }
        get("#arcade-score")?.set_text(game.score)?;
        get("#arcade-level")?.set_text(game.level)?;
        get("#arcade-lives")?.set_text(game.lives)?;
        get("#arcade-pause")?.set_text(if self.is_paused { "Go on" } else { "Pause" })?;
        for (id, is_shown) in [
            ("#arcade-pause", !is_over),
            ("#arcade-end", !is_over),
            ("#arcade-again", is_over),
        ] {
            let button = get(id)?;
            if is_shown { button.show()? } else { button.hide()? }
        }
        Ok(())
    }
}
