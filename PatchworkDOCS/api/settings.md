# Game settings

A hosted build (or the SDK bundle of [an app hosted elsewhere](/docs/external)) can declare
**settings** in a `patchwork.json` file at its root (next to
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
[Anti-cheat](/docs/anti-cheat)) and the `room` module for authoritative rooms (see
[Multiplayer](/docs/multiplayer)). All of it is optional.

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
| `direct` | every call, at the game's own address ([direct play](/docs/sdk#direct-play-sdk-260)); also shows the **Direct play** button | strict-tier games only |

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
| `level` | `open`, `checked` or `verified` (see [Anti-cheat](/docs/anti-cheat)) | `open` |
| `team` | `true` for a team board (see [Multiplayer](/docs/multiplayer)) | `false` |
| `anomaly`, `verifyTimeoutMs`, `rules` | anti-cheat settings, as in [Anti-cheat](/docs/anti-cheat) | the launcher's defaults |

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
