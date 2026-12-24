# Deterministic rules

A [verified board](/docs/anti-cheat) replays every run on the server. The replay only gives the
same score as the game if your rules are **deterministic**: the same seed and the same inputs must
always produce the same result, in any browser and in the launcher's sandbox.

The trick is to split the game in two:

- **Rules** (the simulation): game state, what an input does, scoring. Pure code that takes the
  seed and the inputs and nothing else. This is the part the verifier runs.
- **Everything else**: drawing, sound, menus, input devices, network. Free to use the clock, the
  DOM and `Math.random` for effects that don't change the score.

Put the rules in one module, use it from the game, and declare the same file as the verifier, so
there's one copy of the rules and the two can never drift apart.

## 1. Fixed timestep

Advance the rules in fixed **ticks** (say 10, 30 or 60 per second), never by "time since the last
frame". Record each input with the tick it happened on:

```js
const TICK_MS = 1000 / 30;
let tick = 0;
let carry = 0;
let last = performance.now();
function frame(now) {
	carry += now - last;
	last = now;
	while (carry >= TICK_MS) {
		rules.step(state, inputsFor(tick)); // the only place the game state changes
		tick++;
		carry -= TICK_MS;
	}
	draw(state); // may interpolate, use the clock, anything
	requestAnimationFrame(frame);
}
```

The record is then just "what happened on which tick": `[[tick, input], …]`, or one entry per
tick when inputs change often. Keep it small: at most 2 MB gzipped.

## 2. Seeded randomness from the ticket

Use the run ticket's `seed` for every random choice the rules make, with a small RNG you ship in
the rules module. `Math.random()` can't be seeded, so a replay would differ.

```js
/** mulberry32: 32-bit integer math only, identical in every engine. */
export function rng(seed) {
	let a = seed >>> 0;
	return function () {
		a = (a + 0x6d2b79f5) >>> 0;
		let t = a;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return (t ^ (t >>> 14)) >>> 0;
	};
}
const next = rng(parseInt(ticket.seed.slice(0, 8), 16));
```

The seed comes from the server, so a player can't pick a lucky one, and each ticket is single
use.

## 3. Deterministic math

Plain JavaScript arithmetic (`+ - * /`, `Math.floor`, `Math.imul`, `Math.sqrt`, comparisons) gives
the same results everywhere. These **may differ between engines and machines**, so keep them out
of the rules:

- `Math.sin`, `Math.cos`, `Math.tan`, `Math.atan2`, `Math.exp`, `Math.log`, `Math.pow` with
  fractional exponents, and friends: use a lookup table or your own polynomial, or work in
  integers (fixed-point) where you can
- iterating objects whose key order depends on how they were built: use arrays
- `Array.prototype.sort` with a comparator that isn't a strict total order (ties): break ties
  explicitly
- anything that depends on floating-point results being bit-identical across long accumulations:
  integers or fixed-point are safer

## 4. No outside world in the rules

The rules module must not use:

- the clock: `Date`, `performance.now()`, timers. Time is the tick number
- `Math.random()`: use the seeded RNG
- the DOM, `window`, `localStorage`, `fetch`, the SDK: none exist in the sandbox
- `import`: the verifier is one self-contained file (bundle it if your rules span several files)

## 5. Check the replay yourself

Before uploading, replay a few recorded runs through your `verify` in Node or the browser console
and compare the score with what the game showed. The launcher counts a mismatch between the score
the game claims and the verifier's score as a cheat signal, so a bug here makes honest players look
suspicious.

## The example game

[Patch Popper](/docs/sdk-demo.zip) has a ranked mode built this way: `rules/sim.js` holds the
rules (10 ticks per second, a mulberry32 RNG seeded from the ticket, integers only), `game.js`
imports it for ranked rounds and records each click as `[tick, patch]`, and `patchwork.json`
declares the same file as the verifier.
