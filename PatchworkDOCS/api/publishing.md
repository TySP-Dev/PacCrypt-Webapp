# Publishing your game

How to package a web build, what the scanner checks, how to test it, and what happens after you
upload. Studio games are uploaded in Dev Login; community games from [Submit a game](/submit) and
then **My games**.

Running it on your own website or as a native app instead? See
[Your own site or app](/docs/external).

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
  see [Game settings](/docs/settings)).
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
| Zip size | {{maxUploadMb}} MB |
| Unpacked size | {{maxExtractedMb}} MB |
| Files | {{maxFiles}} |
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
[Limits and errors](/docs/limits) → *What the frame allows*.

## Testing

- **On your machine:** serve the folder with any static file server. `/__pw/sdk/v1/patchwork.js`
  exists only on game addresses, so for local work save [`/sdk/v1/patchwork.js`](/sdk/v1/patchwork.js)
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
[Leaderboards, stats and achievements](/docs/settings#leaderboards-stats-and-achievements)). Calls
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
  [content guidelines](/guidelines): no malware, phishing, tracking, ads, adult content or
  collecting credentials.
- **Studio games:** a dev makes a scanned version live. Flags must be ticked first, and a
  high-risk version needs an Admin.
