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
[Anti-cheat](/docs/anti-cheat)).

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

Besides the [usual codes](/docs/limits): `busy` (the room is full, or the game has too many rooms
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
