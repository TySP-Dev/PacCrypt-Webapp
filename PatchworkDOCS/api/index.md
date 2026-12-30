# Getting started

Hosted games on Patchwork Labs can use the **Patchwork SDK** for cloud saves, leaderboards (with
server-side anti-cheat), achievements, the player's public profile, per-game settings, social
features and multiplayer (local seats and online rooms). It's one small script, with no
build step and no dependencies.

Not hosted here? See [Your own site or app](/docs/external).

## 1. Load the SDK

Every game subdomain serves the SDK from its own origin, so it works under the strict network
policy community games get:

```html
<script src="/__pw/sdk/v1/patchwork.js"></script>
```

Use exactly this path (not a copy, not a CDN). The script defines `window.Patchwork`. You can also
download it from [`/sdk/v1/patchwork.js`](/sdk/v1/patchwork.js) to read it.

> **Don't bundle the SDK; the platform serves the current version.** Leave it out of your zip and
> your bundler's output: the `/__pw/` path always answers with the latest 2.x, so your game gets
> fixes and new calls without a new build.

## 2. Wait for `ready()`

```js
const pw = window.Patchwork;
const { framed, signedIn, player, settings } = await pw.ready();
```

- `framed` is `true` when the game runs inside the Patchwork player page. Opened on its own, or
  anywhere else, it's `false` and every call answers with the `unavailable` error code.
- `signedIn` says whether a player is signed in. Visitors can play; they just have no saves,
  scores or achievements.
- `settings` holds the values of the game's settings (see [Game settings](/docs/settings)).

## 3. Use what you need

```js
// Greet the player
if (signedIn) hello.textContent = `Hi, ${player.displayName}!`;

// Cloud saves (signed-in players with a confirmed email)
await pw.saves.save('main', { level: 3, coins: 120 });
const progress = await pw.saves.load('main'); // null when empty

// Leaderboards and achievements (defined in Dev Login, or on your submission page)
await pw.leaderboards.submitScore('high-score', 4200);
await pw.achievements.unlock('first-win');
```

Every call returns a promise. Failures reject with an `Error` whose `code` says why (see
[Limits and errors](/docs/limits)), so a game can fall back gracefully:

```js
try {
	await pw.saves.save('main', state);
} catch (e) {
	if (e.code === 'not_signed_in' || e.code === 'unavailable') localStorage.setItem('main', JSON.stringify(state));
	else console.warn('Save failed:', e.code);
}
```

## How it works

The SDK talks **only** to the player page that frames your game, through `postMessage`. The player
page checks every message (where it came from, its size and its shape) and calls the Patchwork API
for your game only. Your game never sees cookies, tokens, email addresses or internal ids, and it
can only reach its own saves, scores, achievements and settings.

## Example game

[Download the example game](/docs/sdk-demo.zip): a tiny clicker that uses every call, with a
`patchwork.json` declaring a few settings, a save schema, an anti-cheat verifier and a room module
(couch co-op on local seats, and an online race in an authoritative room). Upload it as a
hosted build to try everything (see [Publishing your game](/docs/publishing)); the comment at the top of `game.js` lists the boards and
achievements to define.

## Next

- [Publishing your game](/docs/publishing): packaging the zip (relative paths!), what the scanner
  checks, the network policy, testing, review
- [SDK reference](/docs/sdk): every call, its arguments and results
- [Game settings](/docs/settings): the `patchwork.json` manifest
- [Anti-cheat](/docs/anti-cheat): board levels, run tickets, rules, held scores, verified replay
- [Deterministic rules](/docs/determinism): writing rules a verifier can replay
- [Multiplayer](/docs/multiplayer): local seats, online rooms, room modules
- [Limits and errors](/docs/limits)
- [These docs as one Markdown file](/docs/patchwork-sdk-docs.md), to read offline or give to an AI coding tool
- [OpenAPI spec](/docs/openapi.yaml) of the HTTP API behind the SDK (used by the player page)
