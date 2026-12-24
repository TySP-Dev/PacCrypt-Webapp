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
[Deterministic rules](/docs/determinism).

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

The example game ([download](/docs/sdk-demo.zip)) has a ranked mode with a verified board and a
verifier you can copy.
