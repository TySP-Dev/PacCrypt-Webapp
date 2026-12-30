# SDK reference

This reference is for SDK **2.8.0** (`pw.version`); the "Since" notes say when a call arrived.
The SDK at `/__pw/sdk/v1/patchwork.js` is always the latest 2.x, so new calls appear without
changing your build.

All calls live on `window.Patchwork` (shortened to `pw` below) and return promises. Calls that
need a player reject with `not_signed_in` for visitors and `not_verified` until the player has
confirmed their email. See [Limits and errors](/docs/limits) for every error code.

## Start

### `pw.ready()`

Resolves once with `{ framed, direct, external, signedIn, player, settings }`. Other calls wait for it, so
calling it yourself is optional. `pw.version` is the SDK version. `framed` is true whenever the
launcher answered; `direct` (since SDK 2.6.0) when that happened at the game's own address;
`external` (since 2.8.0) when it happened on [your own website](/docs/external).

### Outside Patchwork Labs (SDK 2.8.0)

An approved app can use every call on its own website, or over HTTP from a native app: see
[Your own site or app](/docs/external).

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
[Leaderboards, stats and achievements](/docs/settings#leaderboards-stats-and-achievements)), or in
the launcher, or both:

- **Studio games:** Dev Login → Entries → your game → **Game services** (Leaderboards, Stats,
  Achievements, with icons), including **Use the build's definitions**.
- **Community games:** My account → Submissions → your game → **Leaderboards and achievements**.
  They're part of the review; changes after approval are reviewed again.

The ids are the ones your code passes (`submitScore('best', …)`, `unlock('first-pop')`).

Each board has an id, a name, a direction (`desc`: highest is best, or `asc`), a
format (`number` with 0–3 decimals, or `time` in milliseconds) and an anti-cheat level: `open`
boards take scores straight from the game (shown as **Unverified**), `checked` and `verified`
boards only take them from runs (see [Anti-cheat](/docs/anti-cheat)).

| Call | Result |
|---|---|
| `pw.leaderboards.list()` | `[{ id, name, sort, format, decimals, level, team }]`, `level` is `open`, `checked` or `verified`; `team` is `true` on team boards (one row per group of players, see [Multiplayer](/docs/multiplayer)) |
| `pw.leaderboards.submitScore(board, score)` | `open` boards only: `{ best, improved, rank }`. The player's best is kept |
| `pw.leaderboards.top(board, { limit })` | `{ board, scores: [{ rank, username, displayName, score, at, unverified }] }`, `limit` 1–100 (default 10) |
| `pw.leaderboards.around(board, { range })` | `{ me, scores, held }`: the player's own row, `range` (1–25) rows either side, and their scores waiting for a moderator (`[{ score, at }]`, only they see them) |

Scores must be finite numbers; times can't be negative. `unverified` marks scores from an `open`
board, or from before a board's level was raised.

## Runs

Scores on `checked` and `verified` boards come from runs. See [Anti-cheat](/docs/anti-cheat) for
how runs are judged and [Deterministic rules](/docs/determinism) for writing a verifier.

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
[Game settings](/docs/settings).

## Social (SDK 2.0)

Declare the features your game uses (`friends`, `dm`, `rooms`, `channel`, `invites`, `support`,
and `multiplayer` for online rooms): in Dev Login → entry → Chat for studio games, under *Social
and multiplayer features* on the submission page for community games (part of the review). A call
for an undeclared feature answers `refused`; `pw.mp.*` calls answer `not_found` without
`multiplayer`. Local seats need no declaration. Every call needs a signed-in player, and blocks and privacy settings
apply exactly as in the launcher.

**Friends and messages need the player's OK.** The first `friends.*` or `chat.*` call shows a
Patchwork Labs prompt on the player page ("<Game> wants to see your friends and messages"). If
the player says no, or doesn't answer within 4½ minutes, the call answers `refused`; you can ask
again later. The call waits while the prompt is open (before SDK 2.7.1 it could answer `timeout`
after 20 seconds). Players can take it back
any time in Account → Privacy. Rooms, the channel and invites don't need it.

**Every new chat is confirmed too** (SDK 2.7.0). `pw.chat.openDm()` and `pw.chat.createGroup()` need
the `dm` feature and the OK above, then show a second prompt that names the players and the group.
`openDm()` for a DM that already exists answers at once, without a prompt.

```js
pw.chat
	.openDm('bob')
	.then((chat) => pw.chat.send(chat.id, 'Good game!'))
	.catch((e) => {
		if (e.code !== 'refused') throw e; // refused: the player said no
	});
```

- `refused`: the player said no or didn't answer within 4½ minutes, or privacy settings or a block
  don't allow it. For 10 seconds after a no, new chats are refused without a prompt.
- `busy`: a new chat is already waiting for the player's answer.
- `not_found`: no player with that username.
- At the game's own address (direct play) the player answers in a small Patchwork Labs window.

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
| `pw.chat.openDm(username)` | `{ id }` of the player's DM with `username`. If there isn't one yet, the launcher asks the player to confirm first. Since SDK 2.7.0 |
| `pw.chat.createGroup(title, usernames)` | `{ id }` of a new group chat with 1–9 other players, once the player confirms it. `title` is plain text, up to 40 characters. Since SDK 2.7.0 |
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
| `pw.invites.onInvite(callback)` | `{ from, payload, room }` when the game was opened from an invite (once, at start; an app on your own site also gets those accepted while it runs); `room` is the sender's multiplayer room code, or `null` |
| `pw.report({ player?, message?, reason, note? })` | Reports a player (username) or a message (id): `pw.report({ player: 'bob', reason: 'spam_or_ads' })` |
| `pw.block(username)` | Blocks a player for the signed-in player, everywhere |

Reasons for `report`: `hate_or_harassment`, `spam_or_ads`, `adult_or_violent`,
`malware_or_phishing`, `impersonation`, `other`.

Limits are the launcher's: 6 messages per 12 seconds, 500 characters, rooms of up to the game's
room size (16 by default), 5 pending invites to one player. Game creators can make them stricter
for their own game.

## Multiplayer

Full guide: [Multiplayer](/docs/multiplayer). Online rooms need the `multiplayer` feature declared.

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
