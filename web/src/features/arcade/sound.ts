/** Tiny synthesized sound effects (WebAudio): no audio files to bundle. */
import type { GameEvent } from './game';

let ctx: AudioContext | null = null;
let alt = false;
const MUTE_KEY = 'paccrypt:arcade:mute';

export const isMuted = () => localStorage.getItem(MUTE_KEY) === '1';
export const setMuted = (m: boolean) => localStorage.setItem(MUTE_KEY, m ? '1' : '0');

/** Call from a click so browsers allow audio. */
export function wakeAudio() {
  if (typeof AudioContext === 'undefined') return;
  ctx ??= new AudioContext();
  void ctx.resume().catch(() => {});
}

function tone(from: number, to: number, dur: number, type: OscillatorType = 'square', vol = 0.05, at = 0) {
  if (!ctx || isMuted()) return;
  const t0 = ctx.currentTime + at;
  const o = ctx.createOscillator();
  const g = ctx.createGain();
  o.type = type;
  o.frequency.setValueAtTime(from, t0);
  o.frequency.exponentialRampToValueAtTime(Math.max(1, to), t0 + dur);
  g.gain.setValueAtTime(vol, t0);
  g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
  o.connect(g).connect(ctx.destination);
  o.start(t0);
  o.stop(t0 + dur + 0.02);
}

export function play(ev: GameEvent) {
  switch (ev) {
    case 'bit':
      alt = !alt;
      return tone(alt ? 620 : 540, alt ? 660 : 500, 0.05, 'square', 0.03);
    case 'power':
      return tone(220, 880, 0.3, 'sawtooth', 0.04);
    case 'eat':
      return tone(300, 1400, 0.18, 'square', 0.05);
    case 'die':
      return tone(700, 60, 0.9, 'triangle', 0.08);
    case 'extra':
      return [0, 0.1, 0.2].forEach((d, i) => tone(660 + i * 220, 660 + i * 220, 0.08, 'square', 0.04, d));
    case 'clear':
      return [523, 659, 784, 1047].forEach((f, i) => tone(f, f, 0.12, 'square', 0.04, i * 0.12));
    case 'over':
      return [392, 330, 262].forEach((f, i) => tone(f, f * 0.98, 0.2, 'triangle', 0.06, i * 0.22));
  }
}
