> Patchwork Labs SDK docs, for SDK 2.6.0. The latest are at https://patchworklabs.app/docs.

# Getting started

Hosted games on Patchwork Labs can use the **Patchwork SDK** for cloud saves, leaderboards (with
server-side anti-cheat), achievements, the player's public profile, per-game settings, social
features and multiplayer (local seats and online rooms). It's one small script, with no
build step and no dependencies.

## 1. Load the SDK

Every game subdomain serves the SDK from its own origin, so it works under the strict network
policy community games get:

```html
<script src="/__pw/sdk/v1/patchwork.js"></script>
```

Use exactly this path (not a copy, not a CDN). The script defines `window.Patchwork`. You can also
download it from [`/sdk/v1/patchwork.js`](https://patchworklabs.app/sdk/v1/patchwork.js) to read it.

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
- `settings` holds the values of the game's settings (see [Game settings](https://patchworklabs.app/docs/settings)).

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
[Limits and errors](https://patchworklabs.app/docs/limits)), so a game can fall back gracefully:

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

[Download the example game](https://patchworklabs.app/docs/sdk-demo.zip): a tiny clicker that uses every call, with a
`patchwork.json` declaring a few settings, a save schema, an anti-cheat verifier and a room module
(couch co-op on local seats, and an online race in an authoritative room). Upload it as a
hosted build to try everything (see [Publishing your game](https://patchworklabs.app/docs/publishing)); the comment at the top of `game.js` lists the boards and
achievements to define.

## Next

- [Publishing your game](https://patchworklabs.app/docs/publishing): packaging the zip (relative paths!), what the scanner
  checks, the network policy, testing, review
- [SDK reference](https://patchworklabs.app/docs/sdk): every call, its arguments and results
- [Game settings](https://patchworklabs.app/docs/settings): the `patchwork.json` manifest
- [Anti-cheat](https://patchworklabs.app/docs/anti-cheat): board levels, run tickets, rules, held scores, verified replay
- [Deterministic rules](https://patchworklabs.app/docs/determinism): writing rules a verifier can replay
- [Multiplayer](https://patchworklabs.app/docs/multiplayer): local seats, online rooms, room modules
- [Limits and errors](https://patchworklabs.app/docs/limits)
- [These docs as one Markdown file](https://patchworklabs.app/docs/patchwork-sdk-docs.md), to read offline or give to an AI coding tool
- [OpenAPI spec](https://patchworklabs.app/docs/openapi.yaml) of the HTTP API behind the SDK (used by the player page)

---

# Publishing your game

How to package a web build, what the scanner checks, how to test it, and what happens after you
upload. Studio games are uploaded in Dev Login; community games from [Submit a game](https://patchworklabs.app/submit) and
then **My games**.

## The build

Upload one `.zip`:

- `index.html` at the top of the zip, or inside a single top folder (`my-game/index.html` is fine).
  A build with no `index.html` but exactly one `.html` file gets that file served as `index.html`.
- **Use relative paths** for everything in your build: `game.js`, `assets/hero.png`, never
  `/game.js`. Builds are also played from preview addresses (`/_v/<version>/`) during review, where
  an absolute path points somewhere else. Bundlers: set Vite's `base: './'`, webpack's
  `publicPath: ''`, or your engine's "relative paths" export option. The one absolute path is the
  SDK's, `/__pw/sdk/v1/patchwork.js`, which works everywhere.
- **Your files are cached for a year.** The player page plays the live version from a versioned
  address (`/_c/<token>/`), and each new version gets a new one, so browsers keep its files until
  you publish again. Only the entry page is checked each time. Relative paths get this; an absolute
  path loads from the root, which is revalidated on every visit. Big text files (JS, WASM, JSON)
  are also gzipped when you publish, so don't compress them yourself.
- `patchwork.json` at the build root is optional (settings, verifier, save schema, room module:
  see [Game settings](https://patchworklabs.app/docs/settings)).
- Dotfiles and `__MACOSX/` folders are dropped.

### Zip layout

The **build root** is the top of the zip, or its single top folder if everything is inside one.
It's served as the root of your game's address (`https://<slug>.<games domain>/`), so a file at
`assets/hero.png` in the build is `assets/hero.png` from `index.html`. A typical production zip:

```text
my-game.zip
└── my-game/            optional top folder: stripped, this is the root
    ├── index.html      required: the page players open
    ├── patchwork.json  optional: settings, saves, verifier, room
    ├── game.js         your code and bundles, at any depth
    ├── style.css
    ├── assets/
    │   ├── sprites.png
    │   ├── music.ogg
    │   └── level-1.json
    └── rules/          only if patchwork.json names them
        ├── sim.js      "verifier": "rules/sim.js"
        └── room.js     "room": "rules/room.js"
```

- **One build root.** An `index.html` at the top of the zip always wins. Otherwise the single top
  folder is the root, but only if nothing sits beside it: `my-game/` plus a stray `readme.txt`
  next to it is no longer a single top folder, and a zip whose `index.html` files are all deeper
  (several games in one zip) can't go live until someone picks the root folder.
- **`index.html` at the build root**, with every other path relative to it (see above). Engine
  exports usually produce exactly this: point the zip at the export folder's contents.
- **`patchwork.json` at the build root**, next to `index.html`. Paths inside it (`verifier`,
  `room`) are relative to the build root and must point at `.js` or `.mjs` files in the zip.
- **Don't ship the SDK** or a `__pw/` folder: the play server answers `/__pw/sdk/v1/patchwork.js`
  itself, on every game address. Leave out source maps you don't want public, `node_modules`,
  source folders and anything else players don't need: every file counts toward the limits.
- Folders and file names: any depth up to the limits below; names are case-sensitive on the
  server, so match the case your code uses.

Allowed file types (checked by extension **and** content):

| Kind | Extensions |
|---|---|
| Web | `html` `htm` `js` `mjs` `css` `json` `map` `wasm` `txt` `md` `xml` |
| Images | `png` `jpg` `jpeg` `gif` `webp` `avif` `ico` `svg` |
| Audio, video | `mp3` `ogg` `wav` `m4a` `flac` `mp4` `webm` |
| Fonts | `woff` `woff2` `ttf` `otf` |
| Engine data | `data` `pck` `bin` `unityweb` `mem` `glb` `gltf` `atlas` `fnt` `csv` `tmx` `tsx` |

Anything else rejects the build, and so do archives inside the zip, executables (whatever they're
named), server-side scripts and symlinks.

| Limit | Value |
|---|---|
| Zip size | 200 MB |
| Unpacked size | 500 MB |
| Files | 5,000 |
| Paths | 240 characters, 32 folders deep |
| Compression | a file over 1 MB may unpack to at most 200 times its zipped size |

## What the scanner checks

Every upload is scanned before anyone can play it. You see the result on the version page
(studio) or under My games (community).

- **Rejected:** a broken zip, a path that escapes the build, a file type or limit from above, or
  malware found by the antivirus.
- **Flagged** for the reviewer (the build isn't rejected, but someone has to check each flag):
  password fields or "log in / verify your account" wording, crypto miners, code hidden in long
  strings run with `eval` or packers, external URLs, `window.open`, `top.location`,
  `document.cookie`, service workers, notification or clipboard access, tracker or ad snippets,
  scripts inside SVGs, and a `patchwork.json` that doesn't validate. Ordinary minified bundles are
  fine. Community builds with password capture or mining are declined automatically.

Builds are rescanned regularly with fresh antivirus signatures; one that turns out to carry
malware is taken down.

## The network policy

Community games run under a **strict** policy: the game can load and connect to **its own
address only**. So bundle everything into the build: no CDNs, web fonts from other sites,
analytics, ads or outside APIs (they're blocked, and also flagged for review). Inline scripts,
`eval`, WebAssembly, `blob:` and `data:` URLs and web workers from your own build all work; service
workers don't. Studio games use the `open` policy unless a dev changes it.

Every game also runs in a sandboxed frame: no forms, popups or `alert()`. See
[Limits and errors](https://patchworklabs.app/docs/limits) → *What the frame allows*.

## Testing

- **On your machine:** serve the folder with any static file server. `/__pw/sdk/v1/patchwork.js`
  exists only on game addresses, so for local work save [`/sdk/v1/patchwork.js`](https://patchworklabs.app/sdk/v1/patchwork.js)
  as `__pw/sdk/v1/patchwork.js` in your dev server's folder and leave it out of the zip (or check
  that `window.Patchwork` exists before using it). Outside the player page `ready()` answers
  `framed: false` and every call rejects with `unavailable`: that's the fallback your game should
  handle anyway (keep progress in `localStorage`, hide online buttons).
- **Community, before approval: test mode.** Once an upload has passed the scan, **Try this build**
  on its page in My games (or the **Test mode** tab) plays it framed, signed in as you, with the
  game's settings. Saves, leaderboards, runs and achievements work as they will live: the same
  answers and errors, your game's slot count and size, the save schema in your `patchwork.json`,
  and the boards and achievements you've defined in the draft (with their anti-cheat rules). The
  differences:
  - Everything is kept **in your browser tab only**. Nothing reaches the server, nobody else sees
    it, and none of it carries over when the game is approved. It survives reloads and new builds
    of the same game until you close the tab or press **Reset test data**.
  - Boards hold only your own scores (you're always rank 1).
  - Verifiers don't run. A `verified` board needs a verifier in the build to start a run; the score
    you claim then counts, with a note saying so.
  - Friends, chat, rooms, channels, invites, local seats, multiplayer and support answer
    `unavailable`.

  **Open on its own** loads the build outside the player page instead (SDK calls answer
  `unavailable`), to check your fallback.

  The reviewer gets the same test mode on your submission (a **Test mode** switch next to the
  preview), playing as a made-up player, `@patchwork_tester`, rather than as themselves. Their test
  data stays in their own browser tab, separate from yours.
- **Studio:** the version page plays the build in a preview frame with the game's settings and
  your linked game account's public profile (saves, scores and achievements are off there). Beta
  versions can be played from their preview address before they go live.

## Setting it up

Before the game calls them, define its **leaderboards**, **stats** and **achievements**, and tick
the **social features** it uses (`friends`, `dm`, `rooms`, `channel`, `invites`, `support`,
`multiplayer`): in Dev Login → your game → **Game services** (boards, stats, achievements) and the
entry page's **SDK features** card (social features; an Uploader's choice is approved in Review) for studio games, on the submission
page (**Leaderboards and achievements**) for community games. Boards, stats and achievements can
also live in your build's `patchwork.json` (see
[Leaderboards, stats and achievements](https://patchworklabs.app/docs/settings#leaderboards-stats-and-achievements)). Calls
for a board or achievement that doesn't exist answer `not_found`; undeclared features answer
`refused` (`pw.mp`: `not_found`).

The game's address, `<slug>.<games domain>`, comes from its slug: lowercase letters, digits and
hyphens, and it can't change once the game is published.

## Cover, previews and screenshots

Your game's art is uploaded on its own, not in the build zip. Every file is checked by its
contents (not its name), scanned like a build, and served from the launcher. Images are re-encoded
to WebP, which drops their metadata (camera, location, editor history). **SVG is never accepted**.

- **Cover** (every game): PNG, JPEG, WebP or GIF (animated is fine), up to 15 MB, shown at up to
  1600 px on its longest side.
- **Preview** (studio games): animated WebP or GIF up to 15 MB (shown at up to 960 px), or MP4 or
  WebM up to 50 MB (played as uploaded).
- **Screenshots** (studio games): PNG, JPEG, WebP or GIF, up to 15 MB each and 8 a game, shown at
  up to 1920 px on the longest side.

Images are never scaled up, so a small image stays small. Each frame can be up to 40 megapixels.

### Cover

The cover is your game's face everywhere: library cards, the home page's hero tiles, Continue
playing, the quick view, the game page and link previews on other sites.

- **Make it 16:9, for example 1600×900.** Cards come in a few shapes and crop to fill, so keep the
  title and anything important near the middle, away from the edges. The age rating chip sits on
  the top right corner.
- **No cover?** A hosted game gets an **auto cover**: a 1280×720 frame of the build, captured in
  a sandbox when the build is uploaded. A link-only game gets a patchwork pattern. An uploaded
  cover always wins over the auto cover.
- Community games: upload it on the submission page (a change to a live game's cover goes through
  review with the rest of an update). Studio games: Dev Login → your game → **Media**.

### Animated covers

A GIF or animated WebP cover stays animated (it's stored as an animated WebP).

- **Cards show a still frame** until they're hovered or focused, so the library isn't a wall of
  motion. The quick view and the game page play it.
- The still is the first frame. Studio games can pick another one with the **paused frame** slider
  under Media. Pick a frame that works on its own: it's what most people see.
- Players who turn on **reduced motion** (on their device, or in the site's accessibility
  settings) only ever see the still.
- **Size:** all frames together can be up to 150 million pixels: about 160 frames at 1280×720, or
  70 at 1920×1080. Over that, the upload says how many frames fit at your size. Short loops of a
  few seconds at 15–24 fps look smooth and load fast.
- Keep it calm: no flashing more than 3 times a second, and no full-screen strobing or big
  brightness swings.

### Video previews

The preview plays in the quick view's header in place of the cover: **muted, looped, with no
controls**, so it's a teaser, not a trailer.

- MP4 (H.264) or WebM (VP9). Videos are scanned and served as uploaded, not re-encoded, so export
  them small: 5–15 seconds at 1280×720 is plenty, and well under the 50 MB cap.
- No sound is ever played. Don't rely on narration or text that's only on screen for a moment.
- An animated WebP or GIF works as a preview too (scaled to 960 px).
- With reduced motion, the quick view shows the cover instead. A game without a preview shows its
  cover there.

### Screenshots

Screenshots appear in the **Screenshots** section of the game page, two across, each opening at
full size.

- Up to 8 a game, shown in the order they were added. Take them at your game's real resolution;
  16:9 lines up best.
- They're described to screen readers as "Screenshot 1 of *your game*", so show the game, not
  text that matters: put that in the description.
- **From your README:** if the game is linked to a repo, **Import from README** (next to the
  Description box) fills the description from the repo's README and offers its images as
  screenshots. Pick the ones you want; badges, icons smaller than 200×120 and SVGs are skipped.

## Review and updates

- **Community games:** after the scan, someone from the studio plays the game, then approves it or
  declines it with a note (you get it by email too). At most 3 submissions wait for review at once.
  Every update goes through review again, while the live version stays up. Follow the
  [content guidelines](https://patchworklabs.app/guidelines): no malware, phishing, tracking, ads, adult content or
  collecting credentials.
- **Studio games:** a dev makes a scanned version live. Flags must be ticked first, and a
  high-risk version needs an Admin.

---

# SDK reference

This reference is for SDK **2.6.0** (`pw.version`); the "Since" notes say when a call arrived.
The SDK at `/__pw/sdk/v1/patchwork.js` is always the latest 2.x, so new calls appear without
changing your build.

All calls live on `window.Patchwork` (shortened to `pw` below) and return promises. Calls that
need a player reject with `not_signed_in` for visitors and `not_verified` until the player has
confirmed their email. See [Limits and errors](https://patchworklabs.app/docs/limits) for every error code.

## Start

### `pw.ready()`

Resolves once with `{ framed, direct, signedIn, player, settings }`. Other calls wait for it, so
calling it yourself is optional. `pw.version` is the SDK version. `framed` is true whenever the
launcher answered; `direct` (since SDK 2.6.0) when that happened at the game's own address.

### Direct play (SDK 2.6.0)

Opened at its own address (`https://<slug>.<games domain>/`) instead of on the player page, a
game still reaches Patchwork Labs: the SDK adds a small launcher frame over the page and every
call works as on the player page, as the signed-in player. Sign-in, profile, support and chat
prompts and achievement toasts show over the game, also while it's fullscreen; allowing friends
and messages opens a Patchwork window. Local seats (`pw.local.open`) and the moderation overlay
are player-page only. Open-tier games have it; community (strict-tier) games list `direct` in
`features` and it's turned on when the submission is approved. Previews (`/_v/…`) stay offline.

List `direct` in `features` (any tier) to say your game supports it: the game page then shows a
**Direct play** button beside Play (opening your game's address in a new tab), and the player
page's toolbar and the library's quick view get one too. A game that doesn't list it gets no
button, and its own address answers **403** (with a link to its Patchwork page) when opened in a
browser tab; it still runs on the player page.

## Player

### `pw.player.get()`

The signed-in player's public profile, or `{ signedIn: false }`:

```js
{
	signedIn: true,
	username: 'frogfan',
	displayName: 'Frog Fan',
	avatar: 'data:image/webp;base64,…', // small data: URL, safe under the strict policy
	profileUrl: 'https://patchworklabs.app/u/frogfan',
	memberSince: '2026-03-14',
	studio: false, // true for studio team members who chose to show it
	can: { saves: true, leaderboards: true, achievements: true }
}
```

`can` says what the player can use right now (false while their email is unconfirmed), so you can
hide buttons instead of failing calls. A game never gets the email address, ids or anything that
isn't on the public profile.

### `pw.player.onChange(callback)`

Called with the new info when the player signs in or out (in any tab), or edits their profile.
Returns a function that unsubscribes.

### `pw.player.openProfile(username?)`

Asks the player page to offer a link to a profile (the player's own by default). The page shows
the link; the game never navigates the page.

### `pw.player.signIn()`

Asks the player page to show its sign-in prompt. The player signs in on the main site; your game
then gets `onChange`.

## Cloud saves

Each game has a number of slots per player (3 by default) of a fixed size (1 MB by default). Slot
names: letters, digits, `-` and `_`, up to 32 characters.

| Call | Result |
|---|---|
| `pw.saves.save(slot, data)` | `{ slot, bytes, updatedAt }`. `data` is any JSON value, or a string (stored as is) |
| `pw.saves.load(slot)` | The data as saved, or `null` when the slot is empty |
| `pw.saves.list()` | `{ slots, slotBytes, saves: [{ slot, bytes, updatedAt }] }` |
| `pw.saves.delete(slot)` | `{ deleted: true \| false }` |

Saves belong to the player: they can be edited by someone determined, so never trust them for
scores.

## Leaderboards

**Where they're defined:** in your build's `patchwork.json` (see
[Leaderboards, stats and achievements](https://patchworklabs.app/docs/settings#leaderboards-stats-and-achievements)), or in
the launcher, or both:

- **Studio games:** Dev Login → Entries → your game → **Game services** (Leaderboards, Stats,
  Achievements, with icons), including **Use the build's definitions**.
- **Community games:** My account → Submissions → your game → **Leaderboards and achievements**.
  They're part of the review; changes after approval are reviewed again.

The ids are the ones your code passes (`submitScore('best', …)`, `unlock('first-pop')`).

Each board has an id, a name, a direction (`desc`: highest is best, or `asc`), a
format (`number` with 0–3 decimals, or `time` in milliseconds) and an anti-cheat level: `open`
boards take scores straight from the game (shown as **Unverified**), `checked` and `verified`
boards only take them from runs (see [Anti-cheat](https://patchworklabs.app/docs/anti-cheat)).

| Call | Result |
|---|---|
| `pw.leaderboards.list()` | `[{ id, name, sort, format, decimals, level, team }]`, `level` is `open`, `checked` or `verified`; `team` is `true` on team boards (one row per group of players, see [Multiplayer](https://patchworklabs.app/docs/multiplayer)) |
| `pw.leaderboards.submitScore(board, score)` | `open` boards only: `{ best, improved, rank }`. The player's best is kept |
| `pw.leaderboards.top(board, { limit })` | `{ board, scores: [{ rank, username, displayName, score, at, unverified }] }`, `limit` 1–100 (default 10) |
| `pw.leaderboards.around(board, { range })` | `{ me, scores, held }`: the player's own row, `range` (1–25) rows either side, and their scores waiting for a moderator (`[{ score, at }]`, only they see them) |

Scores must be finite numbers; times can't be negative. `unverified` marks scores from an `open`
board, or from before a board's level was raised.

## Runs

Scores on `checked` and `verified` boards come from runs. See [Anti-cheat](https://patchworklabs.app/docs/anti-cheat) for
how runs are judged and [Deterministic rules](https://patchworklabs.app/docs/determinism) for writing a verifier.

| Call | Result |
|---|---|
| `pw.runs.start(board)` | `{ runId, seed, startedAt }`: a single-use ticket for one attempt. Seed your RNG with `seed` |
| `pw.runs.finish(runId, { score, stats?, achievements?, record? })` | Resolves when the result is final: `{ runId, status, score, best?, improved?, rank?, unlocked?, message? }`, `status` is `accepted`, `held` or `rejected`. If a verified board's replay is still queued after 3 minutes it resolves with `status: 'verifying'`: show "Checking your run…" and look again later with `pw.runs.get` |
| `pw.runs.get(runId)` | The run's state now, in the same shape as `finish`'s result (`status` may still be `verifying`). Only the run's own player can read it; anyone else's id answers `not_found`. Since SDK 2.4.0 |

- `record` (any JSON value, required on `verified` boards) is gzipped by the SDK; at most 2 MB
  compressed. Finishing needs a browser with `CompressionStream` when a record is sent.
- On verified boards `finish` waits while the launcher replays the run (up to a few minutes when
  it's busy).
- `best`, `improved` and `rank` come with accepted runs; `unlocked` lists the achievements the run
  earned; `message` explains a held or rejected run in words you can show the player.

## Achievements

Defined in the same places as boards (`patchwork.json`, Game services in Dev Login, or your
submission page; see [Leaderboards](#leaderboards)): an id, name, description, icon, hidden flag and
verified flag, plus a **trigger** that says what unlocks it. The launcher runs achievements, so
most games never call `unlock` at all.

| Trigger | Unlocks when |
|---|---|
| The game calls unlock(id) | your game calls `pw.achievements.unlock(id)` |
| A stat reaches a number | one of your [stats](#stats) reaches the target |
| A best score reaches a number | the player's best accepted score on a board reaches the target (or gets down to it, on lower-is-better boards) |
| The player is in a board's top N | an accepted score puts them in the top N |
| Opened N times / played on N days / N runs accepted | counted by the launcher itself (days are UTC days) |
| Every other achievement is unlocked | the completionist |

When one unlocks, **the launcher shows its own toast** over the game ("Achievement unlocked", the
name, icon and how many of the game's achievements the player has). You can't draw or hide it;
add your own sound or effect with `onUnlock`.

| Call | Result |
|---|---|
| `pw.achievements.list()` | `[{ id, name, description, hidden, unlocked, unlockedAt, progress }]`. Hidden ones show as `???` until unlocked. `progress` is `{ current, target }` for locked achievements the launcher can count (stats, scores on higher-is-better boards, plays, days, runs, every other one), else `null`. `progress` since SDK 2.5.0 |
| `pw.achievements.unlock(id)` | `{ unlocked: true, new, unlockedAt }`. Safe to call again: `new` is `true` only the first time. **Verified** achievements answer `refused`: they unlock only from accepted runs |
| `pw.achievements.onUnlock(cb)` | `cb({ id })` when the player unlocks one of this game's achievements, whatever unlocked it. Returns an unsubscribe function. Since SDK 2.5.0 |

The verified flag isn't returned by `list()`: a verified achievement answers `refused` to `unlock`,
counts only stats from accepted runs (never `pw.stats`), and its score or rank trigger needs a
`checked` or `verified` board.

Players see progress bars on the player page (the trophy button), the game's page, their profile
and **My account → Achievements**.

## Stats

Numbers you define per game in `patchwork.json` or in Dev Login (up to 32): an id, a name and a kind. A **running total**
adds every report (`kills`, `coins_collected`); a **highest value** keeps the best (`level`,
`longest_combo`). Achievements with a *stat* trigger unlock from them. Since SDK 2.5.0.

| Call | Result |
|---|---|
| `pw.stats.get()` | `{ key: value }` for every stat (0 until reported) |
| `pw.stats.get(key)` | `{ value }` |
| `pw.stats.add(key, n = 1)` | Adds `n` (a highest-value stat keeps the larger of the two). Resolves `{ value }` |
| `pw.stats.set(key, n)` | Sets a running total; a highest-value stat only goes up. Resolves `{ value }` |

- Values are finite numbers within ±10¹²; an unknown id answers `not_found`.
- `stats.add` / `stats.set` are rate-limited to 60 a minute per player and game: add up a level's
  kills and report once, not on every kill.
- Stats sent with a run (`runs.finish(runId, { score, stats })`) count too, and they're the only
  stats **verified** achievements count. Run stats use letters, digits and `_`, so give stats you
  send with runs ids without `-`.
- `pw.local.seat(n).stats` reports for a signed-in local seat.

## Settings

| Call | Result |
|---|---|
| `pw.settings.get()` | Every setting's value: `{ key: value }` |
| `pw.settings.get(key)` | One value |
| `pw.settings.onChange(callback)` | Called with all values when a dev or the creator saves new ones |

Outside the player page there are no values: use your own defaults. See
[Game settings](https://patchworklabs.app/docs/settings).

## Social (SDK 2.0)

Declare the features your game uses (`friends`, `dm`, `rooms`, `channel`, `invites`, `support`,
and `multiplayer` for online rooms): in Dev Login → entry → Chat for studio games, under *Social
and multiplayer features* on the submission page for community games (part of the review). A call
for an undeclared feature answers `refused`; `pw.mp.*` calls answer `not_found` without
`multiplayer`. Local seats need no declaration. Every call needs a signed-in player, and blocks and privacy settings
apply exactly as in the launcher.

**Friends and messages need the player's OK.** The first `friends.*` or `chat.*` call shows a
Patchwork Labs prompt on the player page ("<Game> wants to see your friends and messages"). If
the player says no, the call answers `refused`; you can ask again later. Players can take it back
any time in Account → Privacy. Rooms, the channel and invites don't need it.

You get usernames and display names, never ids, emails or avatars. Message `text` is plain text:
show it as text, never as HTML.

| Call | Result |
|---|---|
| `pw.friends.list()` | `[{ username, displayName, presence: { state, game?, status?, joinable? } }]` |
| `pw.friends.request(username)` | `{ relation }`. Accepts if they already asked you |
| `pw.friends.onChange(callback)` | The new list when friends or their presence change |
| `pw.presence.set({ status, joinable? })` / `pw.presence.clear()` | A short status for friends while your game is open (64 characters) |
| `pw.chat.conversations()` | `[{ id, kind: 'dm' \| 'group', title, with?, unread }]` |
| `pw.chat.history(id, before?)` | Messages, oldest first: `{ id, from: { username, displayName }, text, at, mine }` |
| `pw.chat.send(id, text)` | The sent message |
| `pw.chat.onMessage(callback)` | `{ conversation, message }` for new DM and group messages |
| `pw.chat.open()` | Opens the launcher's chat dock |
| `pw.chat.share(card)` | Opens the dock with a card attached; the **player** picks the chat and sends it (the game never sees where). `card` is `{ type: 'entry' }` (this game), `{ type: 'now_playing' }`, `{ type: 'achievement', achievement }` (one they've unlocked), `{ type: 'score', board }` (their own best, read by the launcher) or `{ type: 'invite', payload? }` (an invite to the friend they send it to: DMs only, needs the `invites` feature). Resolves `null`; needs a signed-in player, no consent prompt. Since SDK 2.3.0 |
| `pw.rooms.create()` | `{ code }`: 6 characters your players share |
| `pw.rooms.join(code)` / `pw.rooms.leave(code)` / `pw.rooms.list()` | Join, leave, your rooms' codes |
| `pw.rooms.get(code, before?)` / `pw.rooms.members(code)` | `{ code, max, owner, members, messages }` (the latest messages; pass a message id as `before` for older ones) / the members |
| `pw.rooms.send(code, text)` | The sent message |
| `pw.rooms.onMessage(callback)` / `pw.rooms.onChange(callback)` | `{ code, message }` / `{ code, closed }` |
| `pw.channel.get(before?)` / `join()` / `leave()` / `send(text)` | Your game's public channel (when turned on); `get` pages back with a message id as `before`; slow mode applies |
| `pw.channel.onMessage(callback)` | New channel messages (after `join()`) |
| `pw.invites.send(username, payload?)` | Invites a player to your game; `payload` is any JSON up to 1 KB |
| `pw.invites.onInvite(callback)` | `{ from, payload, room }` when the game was opened from an invite (once, at start); `room` is the sender's multiplayer room code, or `null` |
| `pw.report({ player?, message?, reason, note? })` | Reports a player (username) or a message (id): `pw.report({ player: 'bob', reason: 'spam_or_ads' })` |
| `pw.block(username)` | Blocks a player for the signed-in player, everywhere |

Reasons for `report`: `hate_or_harassment`, `spam_or_ads`, `adult_or_violent`,
`malware_or_phishing`, `impersonation`, `other`.

Limits are the launcher's: 6 messages per 12 seconds, 500 characters, rooms of up to the game's
room size (16 by default), 5 pending invites to one player. Game creators can make them stricter
for their own game.

## Multiplayer

Full guide: [Multiplayer](https://patchworklabs.app/docs/multiplayer). Online rooms need the `multiplayer` feature declared.

### Online rooms: `pw.mp` (SDK 2.1)

| Call | Result |
|---|---|
| `pw.mp.create({ mode?, max?, private?, model?, data? })` | Opens a room as host: `{ code, mode, model, private, max, data, me, members }` |
| `pw.mp.join(code)` / `pw.mp.quickJoin({ mode })` | Joins a room by code / an open public room in `mode` (or opens one) |
| `pw.mp.leave()` / `pw.mp.close()` / `pw.mp.kick(member)` | Leave; host: close the room, remove a member |
| `pw.mp.send(data, { to? })` | Relay rooms: JSON (≤ 16 KB) to the others, or one member |
| `pw.mp.input(data)` | Lockstep and authoritative rooms: this player's input |
| `pw.mp.onMessage` / `onState` / `onInputs` / `onMembers` / `onClose` / `onConnection` | `{ from, data }` / `{ tick, data }` / `{ tick, inputs }` / `{ me, host, members }` / `{ reason, kicked }` / `{ status }` |
| `pw.mp.members()` / `me()` / `isHost()` / `time()` | The room right now; the server clock in ms |
| `pw.mp.ping()` | Round trip in ms |
| `pw.mp.report(member, reason, note?)` | Reports a room member (reasons as for `pw.report`) |

### Local seats: `pw.local` (SDK 2.2)

| Call | Result |
|---|---|
| `pw.local.seats()` | `[{ seat, kind: 'player' \| 'guest', name, username?, gamepad, keyboard }]` (synchronous) |
| `pw.local.onChange(callback)` | The new list when seats change |
| `pw.local.open()` | Shows the player page's seat overlay (join, controls, sign in) |
| `pw.local.refresh()` | Asks the page for the list again |
| `pw.local.seat(n)` | A signed-in seat's own `{ player, saves, leaderboards, runs, achievements, stats }` (`stats` since SDK 2.5.0) |
| `pw.runs.start(board, { team: [2, 3] })` | From seat 1: a team run with the other signed-in seats (team boards) |

## Support

### `pw.support.open({ category?, context? })`

Offers the launcher's support form to the player, pre-filled with your game, a `category`
(`bug`, `account` or `other`; default `bug`) and your `context`: any JSON up to 1 KB, such as the
level, a build id or a save slot. The player page shows the offer outside your game; the player
reads the form and sends it. A game never files a ticket itself, and the context reaches the
studio only if your game declares the `support` feature. Resolves `null`. Since SDK 1.2.0.

## Moderation

### `pw.moderation.open({ player?, message? })`

Asks the launcher to open its moderation menu for a player (`player`: a username) and/or a
message in your game's rooms or public channel (`message`: its id). Give your moderation button
to everyone: the player page shows the menu, outside your game, only to people who can moderate
your game (the game's creator, and Patchwork Labs moderators). For everyone else nothing happens.

It always resolves `null`, so a game can't tell who is a moderator. Every action in the menu is
checked by the launcher; your game never gets moderator powers. Since SDK 1.2.0.

---

# Game settings

A hosted build can declare **settings** in a `patchwork.json` file at its root (next to
`index.html`). The launcher reads it when the build is scanned and gives the game a settings menu:
in Dev Login for studio games, and for community games on the creator's submission page. The game
reads the values with `pw.settings`.

Settings are for tuning, not secrets: **values reach every player's browser**.

## The manifest

```json
{
	"version": 1,
	"settings": [
		{ "key": "lives", "label": "Lives", "type": "integer", "default": 3, "min": 1, "max": 9, "group": "Rules" },
		{ "key": "hardMode", "label": "Hard mode", "type": "boolean", "default": false, "group": "Rules" },
		{ "key": "speed", "label": "Speed", "type": "number", "default": 1, "min": 0.5, "max": 3, "step": 0.25 },
		{ "key": "banner", "label": "Banner text", "type": "string", "default": "Welcome!", "maxLength": 40 },
		{ "key": "rules", "label": "Rules", "type": "text", "default": "Be nice." },
		{
			"key": "map",
			"label": "Map",
			"type": "select",
			"default": "forest",
			"options": [
				{ "value": "forest", "label": "Forest" },
				{ "value": "cave", "label": "Cave" }
			]
		},
		{ "key": "accent", "label": "Accent colour", "type": "color", "default": "#22f3ff" }
	]
}
```

Every setting has:

- `key`: starts with a letter; letters, digits and `_`; up to 40 characters. Your game reads it by
  this key, so don't rename it.
- `label` (up to 60 characters) and an optional `description` (up to 300): plain text.
- `type` and a `default` that passes its own constraints.
- an optional `group`: the menu section it appears in.

| Type | Value | Constraints |
|---|---|---|
| `boolean` | `true` / `false` | |
| `integer` | whole number | `min`, `max`, `step` |
| `number` | number | `min`, `max`, `step` |
| `string` | one line | `maxLength` (≤ 500, default 200), `pattern` |
| `text` | several lines | `maxLength` (≤ 4000, default 2000) |
| `select` | one of `options[].value` | 1–50 options |
| `color` | `#rrggbb` | |

`pattern` is a regular expression the whole value must match (up to 100 characters). Patterns that
could be very slow to check (a repeated group that itself repeats or alternates, like `(a+)+`) and
back-references are refused.

Limits: at most 50 settings, the file at most 64 KB, all values together at most 16 KB. Unknown
fields in a setting are errors; unknown top-level fields are ignored.

The same file can also declare an anti-cheat `verifier` and a `saves.schema` (see
[Anti-cheat](https://patchworklabs.app/docs/anti-cheat)) and the `room` module for authoritative rooms (see
[Multiplayer](https://patchworklabs.app/docs/multiplayer)). All of it is optional.

## Declaring the SDK features you use

List what your game uses in `features`, so the launcher can show it and set it up:

```json
{ "version": 1, "features": ["saves", "leaderboards", "friends", "multiplayer"] }
```

| Name | SDK | Needs a dev to turn it on |
|---|---|---|
| `saves` | `pw.saves` | no |
| `leaderboards` | `pw.leaderboards` | no |
| `achievements` | `pw.achievements` | no |
| `stats` | `pw.stats` | no |
| `runs` | `pw.runs` | no |
| `seats` | `pw.local` (local multiplayer) | no |
| `friends` | `pw.friends` | yes |
| `dm` | `pw.chat` (direct messages) | yes |
| `rooms` | `pw.rooms` | yes |
| `channel` | `pw.channel` | yes |
| `invites` | `pw.invites` | yes |
| `support` | `pw.support` | yes |
| `multiplayer` | `pw.mp` (online rooms) | yes |
| `direct` | every call, at the game's own address ([direct play](https://patchworklabs.app/docs/sdk#direct-play-sdk-260)); also shows the **Direct play** button | strict-tier games only |

Declaring `leaderboards` or `achievements` here only says you use them. Define the boards, stats
and achievements themselves in the same file (next section) or in the launcher.

- The social ones are a **request**, not a switch. Studio games: the entry page's **SDK features this game
  uses** card ticks them from your first build. A Moderator's or Admin's upload turns them on at
  once; an Uploader's (or a Gitea import) waits in Review for a Moderator. Later builds only show
  what they ask for, with a **Use what the build asks for** button. Community games: when you send your
  build for review without picking features yourself, the request becomes your proposal, and the
  reviewer approves it with the rest. Until then those calls answer `refused` (`pw.mp`:
  `not_found`).
- The game page lists what the live build uses (**Uses**), showing social features only once
  they're on.
- An unknown name makes the manifest invalid (the build is flagged and its settings are ignored).

## Leaderboards, stats and achievements

A game can define its leaderboards, stats and achievements in `patchwork.json`, next to its code.
They can also be made and edited in the launcher; both end up in the same place. The ids are what
your code passes (`pw.leaderboards.submitScore('high-score', …)`, `pw.stats.add('coins', 1)`,
`pw.achievements.unlock('first-pop')`).

```json
{
  "version": 1,
  "features": ["leaderboards", "stats", "achievements"],
  "leaderboards": [
    { "id": "high-score", "name": "High score" },
    { "id": "best-time", "name": "Best time", "sort": "asc", "format": "time" },
    { "id": "ranked", "name": "Ranked", "level": "verified" }
  ],
  "stats": [
    { "id": "coins", "name": "Coins collected", "kind": "sum" },
    { "id": "level", "name": "Highest level", "kind": "max" }
  ],
  "achievements": [
    { "id": "first-pop", "name": "First pop", "description": "Pop your first patch.", "icon": "icons/first-pop.png" },
    { "id": "rich", "name": "Rich", "trigger": { "type": "stat", "stat": "coins", "target": 1000 } },
    { "id": "podium", "name": "Podium", "trigger": { "type": "rank", "board": "high-score", "top": 3 } },
    { "id": "secret", "name": "Found it", "hidden": true }
  ]
}
```

**Leaderboards** (up to 20): `id` and `name` (40 characters) are required.

| Field | Values | Default |
|---|---|---|
| `sort` | `desc` (highest is best) or `asc` (lowest is best) | `desc` |
| `format` | `number` or `time` (milliseconds) | `number` |
| `decimals` | 0–3, for `number` | `0` |
| `level` | `open`, `checked` or `verified` (see [Anti-cheat](https://patchworklabs.app/docs/anti-cheat)) | `open` |
| `team` | `true` for a team board (see [Multiplayer](https://patchworklabs.app/docs/multiplayer)) | `false` |
| `anomaly`, `verifyTimeoutMs`, `rules` | anti-cheat settings, as in [Anti-cheat](https://patchworklabs.app/docs/anti-cheat) | the launcher's defaults |

**Stats** (up to 32): `id`, `name` and `kind` (`sum`: a running total, `max`: the highest value).

**Achievements** (up to 200): `id` and `name` (60 characters) are required; `description` (200
characters), `hidden` and `verified` (`true`/`false`) are optional.

- `icon`: a PNG, JPEG, WebP or SVG file in your build (a relative path, like `icons/first-pop.png`). An SVG may only draw: scripts, event handlers, styles, embedded files and links to other files make the build's definitions invalid.
  It's scanned and re-encoded to 128×128 when the definitions are used. No SVG or GIF.
- `trigger`: what unlocks it. Leave it out for "the game calls `unlock(id)`". The others:

| `trigger` | Unlocks when |
|---|---|
| `{ "type": "stat", "stat": "coins", "target": 1000 }` | the stat reaches the target |
| `{ "type": "score", "board": "high-score", "target": 500 }` | the player's best on the board reaches it |
| `{ "type": "rank", "board": "high-score", "top": 3 }` | an accepted score puts them in the top N |
| `{ "type": "event", "event": "plays", "target": 10 }` | opened N times (`days`: played on N days, `runs`: N accepted runs) |
| `{ "type": "event", "event": "all" }` | every other achievement is unlocked |

Ids: lowercase letters, digits, `-` and `_`, up to 32, unique within each list. A trigger must
name a stat or board that exists (in this file, or in the launcher if the file doesn't list that
kind); score and rank triggers need a solo board, and a `verified` achievement needs a `checked`
or `verified` board.

**How they're used.** The file never changes the live game by itself:

- **Studio games:** Dev Login → your game → **Game services** shows what the newest build
  defines and what would change. **Use the build's definitions** applies it. A list in the file
  replaces that list in the launcher: boards, stats or achievements it leaves out are removed
  (with their scores and unlocks), and the change list says so first. Lists the file doesn't
  mention stay as they are.
- **Community games:** when you send a build for review, the lists you haven't edited on your
  submission page come from the file, and are reviewed with the rest. **Use what my build
  defines** on the submission page copies them in sooner, so you can look them over or tweak
  them.
- Either way, you can still add, edit or remove them in the launcher afterwards.

A mistake in these lists (an unknown field value, a duplicate id, a missing icon) flags the build
with the reason; its settings still work, but its leaderboards, stats and achievements can't be
used until a build fixes it.

## When the manifest is wrong

An invalid `patchwork.json` doesn't stop the build: the version is **flagged** with the reason (a
reviewer must tick it) and the game gets no settings until a build fixes it.

## Values across versions

Values are stored per game, by key:

- a new build keeps the values of keys it still declares;
- if a key's type or limits changed and the old value no longer fits, the default is used;
- values of keys a build drops are kept, so rolling back gets them back.

Beta and review previews get the game's values merged with that version's defaults.

## Who can change them

- Studio games: devs in Dev Login.
- Community games: the creator, at once and without review (values are typed and checked), and the
  studio's Moderators, who see every change and can **lock** a setting or reset it.

---

# Multiplayer

Patchwork games can be played together in two ways:

- **Local seats** (SDK 2.2): several people on one device, each with a controller or the
  keyboard. Extra seats play as guests or sign in to their own account.
- **Online rooms** (SDK 2.1): players on different devices join a room by code, by invite or by
  quick join.

Both go through the player page, like the rest of the SDK. Your game never sees tokens, passwords,
email addresses, account ids or IP addresses. There is no peer-to-peer: all online traffic goes
through Patchwork Labs, so players never learn each other's IP address.

## Local seats

```js
const pw = window.Patchwork;
pw.local.onChange((seats) => drawLobby(seats));
pw.local.open(); // the player page's seat overlay
```

Seat 1 is the page's own player (signed in or a guest). In the **seat overlay**, which the player
page draws over your game, people add seats by pressing a button on a new controller or with
**Add a keyboard player**. They pick each seat's controls there, and any seat but 1 can
**sign in** to its own Patchwork account. The password and the 2FA code go to Patchwork Labs
directly: your game never sees the form.

### `pw.local.seats()`

The current seats, synchronously:

```js
[
	{ seat: 1, kind: 'player', name: 'Ada', username: 'ada', gamepad: null, keyboard: true },
	{ seat: 2, kind: 'guest', name: 'P2', gamepad: 0, keyboard: false },
	{ seat: 3, kind: 'player', name: 'Bo', username: 'bo', gamepad: 1, keyboard: false }
];
```

- `kind`: `player` (signed in) or `guest`.
- `gamepad`: the index into `navigator.getGamepads()` for this seat, or `null`.
- `keyboard`: whether this seat plays on the keyboard. Several seats can share it (split the keys
  however your game likes).

At most 8 seats. `pw.local.onChange(cb)` calls `cb(seats)` whenever a seat joins, leaves, signs in
or out, or changes controls. `pw.local.refresh()` asks the page again (resolves the list).
You can also run your own join screen and read gamepads yourself: the overlay is optional.

### `pw.local.seat(n)`

A signed-in seat's own API: `{ player, saves, leaderboards, runs, achievements }`, with the same
calls as `pw.saves`, `pw.leaderboards`, `pw.runs` and `pw.achievements`. `seat(1)` is `Patchwork`
itself.

```js
const p2 = pw.local.seat(2);
await p2.saves.save('main', { level: 4 });
await p2.achievements.unlock('first-win');
const me = await p2.player.get(); // that seat's public profile
```

While the seat is a guest, calls reject with `not_signed_in`. Guests have no saves, scores or
achievements: keep their progress in your game (or `localStorage`) for the session.

A seat sign-in is a **seat session**: for this game only, in this tab only. It can reach this
game's saves, leaderboards, runs, achievements and the player's public profile, and nothing else
(no account settings, no friends or chat, no other games). It ends when the tab closes, when the
seat signs out or is removed, after 2 hours without use (12 hours at most), and when the account
signs out everywhere, changes its password or is suspended.

### Co-op scores: team boards

A board marked **Team board** (in Dev Login, or on your submission page) keeps one entry per
team: every member is credited, and the team shows as one row. Start the run from seat 1 and name
the other signed-in seats:

```js
const { runId, seed } = await pw.runs.start('co-op', { team: [2, 3] });
// … play …
await pw.runs.finish(runId, { score });
```

Guests can play along but can't be on a team. The run is refused if a teammate is banned from this
game's leaderboards. Team runs use tickets, so team boards are `checked` or `verified` (see
[Anti-cheat](https://patchworklabs.app/docs/anti-cheat)).

## Online rooms

Declare the **`multiplayer`** feature first (Dev Login → entry → Chat for studio games, *Social and
multiplayer features* on the submission page for community games; it's part of the review):
without it every `pw.mp` call answers `not_found`. Local seats need no declaration.

Online play needs a signed-in player with a confirmed email who isn't banned from this game's
multiplayer. A room has a 6-character code (like `K7P2QX`), belongs to your game only, and holds 2
to 32 players (8 by default; devs set the most per game).

```js
const room = await pw.mp.create({ mode: 'duel', max: 2 });
showCode(room.code); // friends join with pw.mp.join(code), or an invite

pw.mp.onMembers(({ members, host }) => drawLobby(members, host));
pw.mp.onMessage(({ from, data }) => apply(from, data));
pw.mp.send({ move: 'e4' });
```

### Room models

Pick one per room with `mp.create({ model })` (the game's default otherwise, set in Dev Login):

| Model | How it works | Use for |
|---|---|---|
| `relay` (default) | Patchwork forwards each member's messages to the others. One member is the **host** (the next one takes over if they leave). The server checks membership, sizes and rates only | Turn-based, casual and co-op games with friends |
| `lockstep` | Members send inputs; the server collects them and sends everyone the same batch once per tick (`onInputs`). Every client runs the same deterministic simulation | Action games with a deterministic simulation |
| `authoritative` | Your **room module** runs on the server in a sandbox: members send inputs, the module runs the game and sends state. Scores and unlocks it reports count as **verified** | Competitive or cheat-sensitive play |

### `pw.mp` calls

| Call | Result |
|---|---|
| `create({ mode?, max?, private?, model?, data? })` | Opens a room and joins it as host. `mode` is a short id (`a-z`, `0-9`, `-`, `_`; quick join uses it), `private` rooms can't be quick-joined, `data` (JSON ≤ 1 KB) is shown to joiners |
| `join(code)` | Joins a room by its code |
| `quickJoin({ mode })` | Joins an open public room in `mode`, or opens one |
| `leave()` | Leaves the current room |
| `close()` | Host: closes the room for everyone |
| `kick(member)` | Host (relay rooms): removes a member, who can't come back to this room |
| `send(data, { to? })` | Relay: JSON (≤ 16 KB) to everyone else, or to one member |
| `input(data)` | Lockstep and authoritative: this player's input |
| `members()`, `me()`, `isHost()` | The current room, synchronously |
| `time()` | The server clock in ms (estimated, the same for every member): use it to sync |
| `ping()` | Round trip to the server in ms |
| `report(member, reason, note?)` | Reports a member to the studio's moderators |

`create`, `join` and `quickJoin` resolve with the room:
`{ code, mode, model, private, max, data, me, members }`. Members are
`{ id, username, displayName, host, connected }`, where `id` is a room-local id (`m1`, `m2`…),
never an account id.

Events: `onMembers(cb)` → `{ me, host, members }`; `onMessage(cb)` → `{ from, data }` (`from` is
`null` for messages from the room module); `onState(cb)` → `{ tick, data }`; `onInputs(cb)` →
`{ tick, inputs: [{ member, data }] }`; `onClose(cb)` → `{ reason, kicked }`;
`onConnection(cb)` → `{ status: 'open' | 'reconnecting' | 'offline' }`.

A player who drops keeps their place for 60 seconds (`connected: false` meanwhile); the page
reconnects on its own. A room closes when it's empty, when the host or the module closes it, when
a moderator does, or after 10 minutes with no messages.

### Social

Rooms work with the social features your game declares: room chat (`pw.rooms.*`) uses the same
code as the multiplayer room, and invites (`pw.invites.send`) carry it, so `onInvite` gets
`{ from, payload, room }` and can call `pw.mp.join(room)`. Friends see "In a room (2/4)" in your
game's presence while the room has space. Blocked players are never matched into the same public
room and can't join each other's rooms.

## Room modules

An authoritative room runs your **room module**: one self-contained ES module in your build,
declared in `patchwork.json`:

```json
{ "version": 1, "room": "rules/room.js" }
```

It exports any of these hooks. Each runs with a time limit, and a room's hooks together get a CPU
budget per second; a module that throws, runs too long or goes over budget closes the room ("The
game server stopped.").

```js
let scores = {};

export function init() {
	// room.code, room.mode, room.max, room.data, room.seed, room.tickRate
}
export function join(member) {
	scores[member.id] = 0;
	room.state({ scores });
}
export function leave(member) {
	delete scores[member.id];
}
export function input(member, data) {
	if (data && data.pop === true) scores[member.id]++;
}
export function tick(n, dt) {
	// n: tick number from 1; dt: ms since the last tick. Runs room.tickRate times a second
	// (only if you export it).
	room.state({ scores });
}
```

The global `room` object:

| Member | What it does |
|---|---|
| `room.code`, `mode`, `max`, `data`, `seed`, `tickRate` | The room (`seed`: random, for your RNG) |
| `room.members()` | `[{ id, username, displayName }]` |
| `room.state(data, to?)` | State (JSON ≤ 16 KB) to everyone, or one member: their `onState` |
| `room.send(data, to?)` | A message to everyone, or one member: their `onMessage` with `from: null` |
| `room.kick(member, reason?)` | Removes a member |
| `room.close(reason?)` | Closes the room |
| `room.score(board, members, score)` | A **verified** score: one member, or the whole team on a team board |
| `room.unlock(member, achievementId)` | Unlocks an achievement (verified ones too) |

Rules for room modules:

- No imports, no network, no timers (`tick` is the timer), no `eval` or `new Function`.
- Everything in and out is JSON: hooks get copies, and objects you pass to `room.*` are copied.
- At most 64 outputs (`state`, `send`, …) per hook call; a hook may take up to 100 ms by default.
- Each room runs alone in its own process, in the `runtime` sandbox (no internet, read-only
  files, memory and CPU limits). A server restart ends every room.
- Community builds: the room module is scanned and reviewed with the build.

## Limits

| What | Default (devs can lower; caps in brackets) |
|---|---|
| Players per room | 8 (2–32) |
| Open rooms per game | 50 (up to 500) |
| Message size | 16 KB |
| Messages per player | 30 a second |
| Room bandwidth | 512 KB a second (up to 2 MB) |
| Tick rate (lockstep, authoritative) | 20 Hz (up to 60) |
| Room `data` | 1 KB |
| Open tabs with multiplayer per player | 4 |
| Reconnect window | 60 s |
| Idle room | closes after 10 minutes |
| Local seats | 8 per page; 8 seat sessions per account |

`send` and `input` are fire-and-forget: messages over a size or rate limit are dropped without an error. Creating, joining or leaving rooms too fast answers `rate_limited`.

## Errors

Besides the [usual codes](https://patchworklabs.app/docs/limits): `busy` (the room is full, or the game has too many rooms
open), `refused` (banned from this game's multiplayer, blocked by someone in the room, kicked from
it before, or not the host), `not_found` (no such room, not in one, or the game doesn't declare `multiplayer`), `unavailable` (the model
isn't available: no room module, no `runtime` service, or no connection right now). Watch the
connection itself with `pw.mp.onConnection`: its status is `open`, `reconnecting` or `offline`.

## How it works

The player page opens one WebSocket to `/api/v1/games/<slug>/mp` with the player's session cookie
(same origin only; signed-out and cross-origin connections are refused). Your game never speaks
it: it calls `pw.mp.*`, and the page turns each call into a frame. The protocol, for reference:

- Client → server: `{ t: 'create' | 'join' | 'quick' | 'resume' | 'leave' | 'close' | 'kick' | 'time' | 'ping', id, … }`,
  `{ t: 'send', data, to? }`, `{ t: 'input', data }`.
- Server → client: `{ t: 'hello', time }`, `{ t: 're', id, ok, result | error }`,
  `{ t: 'msg', from, data }`, `{ t: 'state', tick, data }`, `{ t: 'inputs', tick, inputs }`,
  `{ t: 'members', members, host }`, `{ t: 'closed', reason }`, `{ t: 'kicked', reason }`.

Frames over 32 KB are dropped; the server pings every 25 s and closes sockets that miss two.

---

# Anti-cheat

Scores and achievements come from the player's browser, so anyone determined can send whatever
they like. Patchwork checks them on the server, as strictly as each leaderboard asks. There is no
client-side anti-cheat: no fingerprinting, no browser tricks, nothing you need to obfuscate.

## Levels

Every leaderboard has a level, set in Dev Login (studio games) or on your submission page
(community games, reviewed with the submission). Boards show it as a badge.

| Level | How a score gets on the board | Use for |
|---|---|---|
| `open` | `pw.leaderboards.submitScore(board, score)`, rate limits only. Shown as **Unverified** | Casual boards, games that also work offline |
| `checked` (default for new boards) | A **run ticket**, the board's **rules**, then **anomaly review** | Most games |
| `verified` | Everything in `checked`, plus the launcher **replays the run** with your verifier and stores the score it computes | Competitive boards, daily challenges |

`submitScore` only works on `open` boards; `checked` and `verified` boards only take scores from
runs. When a board's level is raised, its existing scores stay but are marked unverified.

## Runs

A run is one attempt: a round, a level, a race.

```js
const { runId, seed, startedAt } = await pw.runs.start('ranked');
// …play, using `seed` for anything random…
const result = await pw.runs.finish(runId, { score: 42 });
```

`pw.runs.start(board)` returns a **ticket**: a server-made `runId`, a random `seed` (32 hex
characters) and the server's start time. A ticket:

- is used once: finishing it again is refused
- belongs to this player, this game, this board and the build that's live right now (if that build
  is withdrawn before the run finishes, finishing it is refused: reload and play again)
- expires after 6 hours
- is replaced when the player starts another run on the same board, so a player can't hold
  several seeds and only finish the lucky one

`pw.runs.finish(runId, { score, stats?, achievements?, record? })` resolves when the result is
final:

```js
{ runId, status: 'accepted', score: 42, best: 57, improved: false, rank: 3, unlocked: ['first-win'] }
{ runId, status: 'held', score: 99, message: 'The score is waiting for a moderator’s check…' }
{ runId, status: 'rejected', score: null, message: 'The score broke one of this board’s rules.' }
```

- `stats`: up to 32 named numbers (`{ kills: 12, misses: 3 }`), kept with the run for moderators.
- `achievements`: achievement ids the run earned (see *Verified achievements* below).
- `record`: what the verifier replays (verified boards; see below).

On a `verified` board, `finish` waits while the run is replayed (it may take a few seconds) and
resolves with the final status.

## Rules

Each board can have plausibility rules. Each one either **rejects** the score or **holds** it for
a moderator:

| Rule | Checks |
|---|---|
| Minimum / maximum score | The score's range |
| Minimum run time | Time between `runs.start` and `runs.finish`, **measured by the server** |
| Maximum score per second | The score divided by that server-measured time |
| Maximum runs per hour | Finished runs by this player on this board |

Run time always comes from the server, so a game can't claim a 20-second round took 20 minutes.

## Anomaly review

Once a board has at least 20 players, a score far beyond the rest (well past the current #1, or a
sudden jump past the player's own best; on boards with 1,000 or more players, anything above the
99.9th percentile) is **held**:

- the player sees their held score (`runs.finish` says `held`, and `leaderboards.around()` lists
  it under `held`); nobody else does
- a moderator approves it (it joins the board) or removes it

Per board: `off`, `balanced` (default) or `strict` (also holds every new #1 and anything in the
top 1%).

## Verified replay

On a `verified` board the launcher doesn't trust the score at all. Your build includes a
**verifier**: one self-contained JavaScript module with your game's rules. For every run the
launcher calls it with the run's **record** and the ticket, and stores the score the verifier
returns.

Declare it in `patchwork.json`:

```json
{ "version": 1, "verifier": "rules/sim.js" }
```

The verifier:

```js
export function verify(record, ticket) {
	// ticket: { runId, seed, startedAt, board, version }
	// Replay the run from ticket.seed and the record, with the same code the game uses.
	return { score: 42, stats: { misses: 3 }, achievements: ['sharp-eye'] };
}
```

- **One file, no `import`s** (bundle it if your rules span several files), at most 2 MB, an
  `export`ed `verify`. It may be `async`.
- It runs in a locked-down sandbox: no network, no files, no timers, no `eval`, no
  `require` or `process`. It gets the record and the ticket as plain JSON, and only its JSON
  result comes back. (`Date` and `Math.random` exist but make a replay unrepeatable: don't use
  them in the rules.)
- Time limit 10 seconds by default (devs can set 1–60 per board); 256 MB of memory.
- `score` is required; `stats` (≤ 32 numbers) and `achievements` (ids) are optional.
- It's checked when the build is uploaded. A missing or broken verifier flags the build, and
  verified boards stay closed for it (`runs.start` answers `unavailable`). Each run is verified
  with the verifier of the build its ticket was issued for.
- Community verifiers are reviewed with the submission.

The **record** is anything JSON (typically the player's inputs per tick), at most 2 MB once
gzipped (the SDK compresses it for you). Pass it to `runs.finish`:

```js
await pw.runs.finish(runId, { score, record: { v: 1, inputs } });
```

What happens with the result:

- The verifier's score is the one stored. If your game claimed a different one, the run counts
  as a cheat signal for moderators (so keep the game and the verifier in step).
- If the verifier throws, times out or returns something odd, the score is **held** as
  unverified, never accepted. A moderator can still approve it as `checked`.

For a replay to match the game, the rules must be **deterministic**: see
[Deterministic rules](https://patchworklabs.app/docs/determinism).

## Verified achievements

An achievement can be marked **verified** in Dev Login (or on your submission page). Then:

- `pw.achievements.unlock(id)` refuses it (`refused`)
- it unlocks only from an **accepted** run: the verifier's `achievements` on verified boards, or
  the `achievements` you send with `runs.finish` on checked boards
- held runs unlock theirs when a moderator approves them

`runs.finish` lists what the run unlocked in `unlocked`.

## Save schemas

Saves belong to the player and can be edited, so never trust them for scores. To keep them
well-formed, `patchwork.json` can declare a JSON Schema that every save must match:

```json
{
	"version": 1,
	"saves": {
		"schema": {
			"type": "object",
			"required": ["best"],
			"properties": { "best": { "type": "integer", "minimum": 0 } }
		}
	}
}
```

Supported keywords: `type`, `enum`, `const`, `minimum`, `maximum`, `minLength`, `maxLength`,
`pattern` (with a `maxLength` of at most 1000), `items`, `minItems`, `maxItems`, `properties`,
`required`, `additionalProperties`. Descriptions and titles are ignored; anything else makes the
manifest invalid. At most 16 levels deep and 500 schema nodes. A save that doesn't match is
refused with `invalid` and the path that failed.

## Moderators

Rejected replays, broken rules, reused tickets and held scores leave **cheat signals** on the
player, visible to moderators. Moderators can approve or remove held scores, remove any score,
reset a board, and ban a player from a game's leaderboards (or all of them). A leaderboard-banned
player's scores are hidden and their runs answer `refused`.

## What this can't stop

A bot that plays through real inputs looks like a very good player, and `open` and `checked`
boards can still be gamed within their rules. Use `verified` for boards that matter.

The example game ([download](https://patchworklabs.app/docs/sdk-demo.zip)) has a ranked mode with a verified board and a
verifier you can copy.

---

# Deterministic rules

A [verified board](https://patchworklabs.app/docs/anti-cheat) replays every run on the server. The replay only gives the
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

[Patch Popper](https://patchworklabs.app/docs/sdk-demo.zip) has a ranked mode built this way: `rules/sim.js` holds the
rules (10 ticks per second, a mulberry32 RNG seeded from the ticket, integers only), `game.js`
imports it for ranked rounds and records each click as `[tick, patch]`, and `patchwork.json`
declares the same file as the verifier.

---

# Limits and errors

## Errors

A failed call rejects with an `Error` whose `code` is one of:

| Code | Meaning |
|---|---|
| `unavailable` | Not running inside the Patchwork player page (or not in a preview), a feature that previews and test mode don't offer (social, multiplayer, seats, support), or a verified board whose build has no working verifier |
| `not_signed_in` | The call needs a signed-in player |
| `not_verified` | The player hasn't confirmed their email yet |
| `refused` | Not allowed here: a verified achievement sent to `unlock`, or a player banned from this game's leaderboards |
| `invalid` | Bad arguments (slot name, score, id…), a save that doesn't match the save schema, a used or expired run ticket, a missing record on a verified board |
| `not_found` | No such board, achievement, stat, game or run ticket (also for another player's ticket) |
| `too_large` | The save is bigger than the game's slot size, or the run record is over 2 MB |
| `too_many_slots` | Every slot is in use: delete one first |
| `rate_limited` | Too many calls: slow down and try again later |
| `busy` | Too many calls in flight at once (more than 8) |
| `error` | Something went wrong on our side |
| `timeout` | The player page didn't answer within 20 seconds (raised by the SDK itself). Outside the player page calls answer `unavailable` instead |

A call that gets no answer within 20 seconds rejects with `timeout`.

## Limits

| What | Limit |
|---|---|
| Save slots | 3 per player per game by default (devs can set 1–20) |
| Slot size | 1 MB by default (devs can set up to 5 MB) |
| Slot names | letters, digits, `-`, `_`; up to 32 characters |
| Saves | 30 writes per minute per player per game |
| Scores | 30 per minute per player per game; finite, at most 10¹⁵ |
| Achievement unlocks | 60 per minute per player per game |
| Stats (`stats.add` / `stats.set`) | 60 per minute per player per game; finite, within ±10¹² |
| Runs | 60 starts or finishes per minute per player per game; 20 unfinished tickets per game; tickets expire after 6 hours |
| Run records | 2 MB gzipped (32 MB inflated); stats: 32 numbers, 4 KB; 50 achievement ids |
| Verifiers | one self-contained module ≤ 2 MB; 10 s per run by default (1–60 s per board); 256 MB of memory |
| Save schemas | 16 levels deep, 500 nodes |
| Reads (lists, top, around, settings) | 240 per minute |
| Boards | 20 per game; top lists up to 100 rows; around-me up to ±25 |
| Achievements | 200 per game |
| Stats | 32 per game |
| Settings | 50 per game; values together ≤ 16 KB; `patchwork.json` ≤ 64 KB |

## Security model

- The SDK only talks to the player page, through `postMessage`. Messages from anywhere else are
  ignored, and the player page answers only your game's exact origin.
- Your game can only reach its own data. It never sees cookies, tokens, email addresses, internal
  ids, IP addresses or moderation state.
- Community games run under a strict network policy: no requests to other sites. Load everything
  from your own build.

### What the frame allows

Your game runs in a sandboxed frame: scripts, its own origin (storage, `fetch` to itself),
pointer lock, fullscreen, gamepads and autoplay. Nothing else:

- **No form submission.** A `<form>`'s `submit` event never fires, even with `preventDefault()`.
  Handle a button's `click` and Enter in the field (`keydown`) instead. The example game's chat
  boxes do this.
- **No popups, new tabs or top-level navigation.** Use `pw.player.openProfile()` and the other SDK
  calls that open launcher pages.
- **No `alert()`, `confirm()` or `prompt()`.** Draw your own dialogs.
