# Limits and errors

## Errors

A failed call rejects with an `Error` whose `code` is one of:

| Code | Meaning |
|---|---|
| `unavailable` | Not running inside the Patchwork player page (or not in a preview), a feature that previews and test mode don't offer (social, multiplayer, seats, support), or a verified board whose build has no working verifier |
| `not_signed_in` | The call needs a signed-in player |
| `not_verified` | The player hasn't confirmed their email yet |
| `refused` | Not allowed here: a verified achievement sent to `unlock`, a player banned from this game's leaderboards, or a prompt the player said no to |
| `invalid` | Bad arguments (slot name, score, id…), a save that doesn't match the save schema, a used or expired run ticket, a missing record on a verified board |
| `not_found` | No such board, achievement, stat, game or run ticket (also for another player's ticket) |
| `too_large` | The save is bigger than the game's slot size, or the run record is over 2 MB |
| `too_many_slots` | Every slot is in use: delete one first |
| `rate_limited` | Too many calls: slow down and try again later |
| `busy` | Too many calls in flight at once (more than 8), or a new chat already waiting for the player's answer |
| `error` | Something went wrong on our side |
| `timeout` | The player page didn't answer within 20 seconds (raised by the SDK itself). Outside the player page calls answer `unavailable` instead |

A call that gets no answer within 20 seconds rejects with `timeout`. While the
launcher is asking the player something for a call (friends and messages, or starting a chat), that
call waits for the answer instead, up to 5 minutes.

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
| External apps | 300 calls per minute per connected player; 10 new connections per minute per address; poll every 2 seconds; 10 connections per player per app; 5 websites per app |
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
pointer lock, fullscreen, gamepads and autoplay. Apart from that:

- **No form submission.** A `<form>`'s `submit` event never fires, even with `preventDefault()`.
  Handle a button's `click` and Enter in the field (`keydown`) instead. The example game's chat
  boxes do this.
- **No popups, new tabs or top-level navigation.** Use `pw.player.openProfile()` and the other SDK
  calls that open launcher pages.
- **Downloads: studio games and apps only.** `<a download>` works for a `blob:` URL you make or a file
  in your build. Start it from a click, or the browser may block or question it. Community
  (strict-tier) games can't download files from the player page.
- **No `alert()`, `confirm()` or `prompt()`.** Draw your own dialogs.
