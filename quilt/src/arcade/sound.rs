//! The sounds of Bit Heist, made from numbers as in the web app's `sound.ts`.

use std::f32::consts::TAU;

use quilt_site::{
    Problem,
    audio::{self, Options, Sound},
};

use super::game::Happened;

const RATE: u32 = 22_050;

#[derive(Clone, Copy)]
enum Wave {
    Square,
    Saw,
    Triangle,
}

/// A tone that slides between two pitches and fades out.
struct Tone {
    from: f32,
    to: f32,
    seconds: f32,
    wave: Wave,
    volume: f32,
    /// When it starts.
    at: f32,
}

fn tone(from: f32, to: f32, seconds: f32, wave: Wave, volume: f32) -> Tone {
    Tone {
        from,
        to,
        seconds,
        wave,
        volume,
        at: 0.0,
    }
}

/// The same tone at several pitches, one after another.
fn notes<const N: usize>(pitches: [f32; N], apart: f32, seconds: f32, wave: Wave, volume: f32) -> [Tone; N] {
    let mut number = 0.0;
    pitches.map(|pitch| {
        let at = number * apart;
        number += 1.0;
        Tone {
            at,
            ..tone(pitch, pitch, seconds, wave, volume)
        }
    })
}

fn sound(tones: &[Tone]) -> Result<Sound, Problem> {
    let ends = tones.iter().map(|tone| tone.at + tone.seconds);
    let length = ends.fold(0.0, f32::max);
    let mut samples = vec![0.0_f32; (length * RATE as f32) as usize + 1];
    for tone in tones {
        let start = (tone.at * RATE as f32) as usize;
        let count = (tone.seconds * RATE as f32) as usize;
        let mut turn = 0.0_f32;
        for (number, sample) in samples.iter_mut().skip(start).take(count).enumerate() {
            let along = number as f32 / count as f32;
            turn = (turn + tone.from * (tone.to / tone.from).powf(along) / RATE as f32).fract();
            let wave = match tone.wave {
                Wave::Square => (TAU * turn).sin().signum(),
                Wave::Saw => turn * 2.0 - 1.0,
                Wave::Triangle => (turn - 0.5).abs() * 4.0 - 1.0,
            };
            *sample += wave * tone.volume * (0.0001 / tone.volume).powf(along);
        }
    }
    Ok(Sound::from_samples(RATE, &samples)?)
}

pub struct Sounds {
    bits: [Sound; 2],
    power: Sound,
    caught: Sound,
    lost: Sound,
    extra: Sound,
    cleared: Sound,
    over: Sound,
    is_second: bool,
}

impl Sounds {
    pub fn new() -> Result<Self, Problem> {
        use Wave::{Saw, Square, Triangle};
        Ok(Self {
            bits: [
                sound(&[tone(620.0, 660.0, 0.05, Square, 0.03)])?,
                sound(&[tone(540.0, 500.0, 0.05, Square, 0.03)])?,
            ],
            power: sound(&[tone(220.0, 880.0, 0.3, Saw, 0.04)])?,
            caught: sound(&[tone(300.0, 1400.0, 0.18, Square, 0.05)])?,
            lost: sound(&[tone(700.0, 60.0, 0.9, Triangle, 0.08)])?,
            extra: sound(&notes([660.0, 880.0, 1100.0], 0.1, 0.08, Square, 0.04))?,
            cleared: sound(&notes([523.0, 659.0, 784.0, 1047.0], 0.12, 0.12, Square, 0.04))?,
            over: sound(&notes([392.0, 330.0, 262.0], 0.22, 0.2, Triangle, 0.06))?,
            is_second: false,
        })
    }

    pub fn play(&mut self, happened: Happened) {
        let sound = match happened {
            Happened::Bit => {
                self.is_second = !self.is_second;
                &self.bits[usize::from(!self.is_second)]
            }
            Happened::Power => &self.power,
            Happened::Caught => &self.caught,
            Happened::Lost => &self.lost,
            Happened::Extra => &self.extra,
            Happened::Cleared => &self.cleared,
            Happened::Over => &self.over,
        };
        let options = Options {
            volume: 1.0,
            speed: 1.0,
            repeat: false,
        };
        audio::play(sound, options);
    }
}
