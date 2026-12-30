# Your own site or app

Use the full SDK outside Patchwork Labs: on **your own website**, or in a **native app** (desktop,
mobile, a game engine). Players connect their Patchwork Labs account to it, and saves, leaderboards,
achievements, friends, chat and multiplayer work as they do for hosted games.

## Getting access

Your app is a normal entry in the library, with a link to where it runs.

- **Community:** on [Submit a game](/submit) (or your game's page in **My games**), fill in **Use the
  SDK outside Patchwork Labs**: your websites, and whether you have a native app. It works once a
  reviewer approves it, and a later change to that list is reviewed again.
- **Studio:** Dev Login → your entry → **Use outside the launcher**. It works as soon as you save.

A website is an exact address such as `https://game.example.com`: `https`, no path, no wildcards, up
to 5. Native apps and websites are switched on separately.

### Boards, achievements and server code

Define leaderboards, stats and achievements as for a hosted game. If your app isn't hosted here, you
can upload an **SDK bundle** in place of a build: a zip with `patchwork.json` (settings, boards,
stats, achievements, features), your [verifier or room module](/docs/anti-cheat), and achievement
icons. Only `json`, `js`, `mjs`, `png`, `jpg`, `webp`, `gif` and `svg` files, and no `index.html`. It's
scanned and reviewed like a build. An app that is also hosted here uses its live build instead.

## Websites

Load the SDK from Patchwork Labs with your slug. There's no build step, and every call in the
[SDK reference](/docs/sdk) works the same:

```html
<script src="https://patchworklabs.app/sdk/v1/patchwork.js" data-app="my-game"></script>
<script type="module">
	const pw = window.Patchwork;
	const { external, signedIn } = await pw.ready();
	if (!signedIn) connectButton.onclick = () => pw.player.signIn();
	pw.player.onChange((player) => updateUi(player));
</script>
```

- `external` is `true` when the launcher answered on an approved website.
- `pw.player.signIn()` shows a card with a short code. The player continues to a Patchwork Labs tab,
  checks the code and connects. Your page then gets `player.onChange`.
- Questions for the player (friends and messages, starting a chat, adding a second player) open a
  Patchwork Labs tab too. The call waits for the answer, up to 5 minutes.
- Your page never gets a token or a password. The connection lives in a small Patchwork Labs frame the
  SDK adds over the page; it's invisible unless it has something to show.
- If your site sends a Content Security Policy, allow Patchwork Labs in `script-src` and `frame-src`.
- When a browser blocks storage in frames from other sites, players connect again on each visit.

### Trying it before approval

A page on `http://localhost` (any port) or `http://127.0.0.1` always runs in **test mode**, for the
app's creator and the studio only. It uses your draft's boards, achievements and settings, and keeps
all data in the browser tab. Social features, multiplayer, seats and support answer `unavailable`
there. Native apps have no test mode.

## Native apps

Call the HTTP API from your app:

- Send `Content-Type: application/json` with every request except `GET`, also a `DELETE` without a
  body.
- Send a `Content-Length` with every body (most HTTP libraries do). Chunked bodies get a `413`.
- In Electron, Capacitor and other web views, call it from the native side: requests from another
  website's page are refused.

### Connect a player

1. `POST /api/v1/apps/<slug>/connect` with `{ "platform": "native" }`:

   ```json
   {
   	"deviceCode": "…",
   	"userCode": "BCDF-2345",
   	"url": "https://patchworklabs.app/connect?code=BCDF-2345",
   	"interval": 2,
   	"expiresIn": 600
   }
   ```

2. Show `userCode` and open `url` in the player's browser. They check the code and connect. (They can
   also type the code at `/connect` on another device.)
3. Every `interval` seconds, `POST /api/v1/apps/<slug>/connect/token` with `{ "deviceCode": "…" }`. It
   answers `{ "pending": true }`, then `{ "token": "…" }` once. `refused` means the player said no;
   `not_found` means it expired.

Keep the token in the system's keychain and send it as `Authorization: Bearer <token>`. It works for
this player in your app only. It ends after 30 days without use, 90 days at most, or when the player
disconnects your app, changes their password or signs out everywhere. A `401` means it's over: connect
again. To disconnect, send `DELETE /api/v1/apps/<slug>/session`.

### Call the SDK

`POST /api/v1/apps/<slug>/call` with an operation and its arguments:

```json
{ "op": "saves.save", "args": { "slot": "main", "kind": "json", "data": "{\"level\":3}" } }
```

The answer has exactly one of these:

| Answer | Meaning |
|---|---|
| `{ "result": … }` | Done |
| `{ "error": { "code", "message" } }` | Refused, with a code from [Limits and errors](/docs/limits) |
| `{ "ask": { "id", "url" } }` | The player has to decide. Open `url`, then poll `GET …/asks/<id>`: `{ "pending": true }`, then the operation's own answer. `DELETE …/asks/<id>` gives up. |
| `{ "open": url }` | A Patchwork Labs page to show the player (profile, support, chat, moderation) |

Start with `hello`, which returns `{ sdk, player, settings, invite }` and counts the play.

| Operation | `args` |
|---|---|
| `hello` | `{ sdk }`: your client's version |
| `player.get`, `settings.get` | none |
| `player.openProfile` | `{ username? }` |
| `saves.list` | none |
| `saves.load`, `saves.delete` | `{ slot }` |
| `saves.save` | `{ slot, kind, data }`: `kind` is `json` or `string`, `data` is text |
| `leaderboards.list` | none |
| `leaderboards.top` | `{ board, limit? }` |
| `leaderboards.around` | `{ board, range? }` |
| `leaderboards.submit` | `{ board, score }` |
| `runs.start` | `{ board }` |
| `runs.finish` | `{ runId, score, … }` as in [Anti-cheat](/docs/anti-cheat); `record` is base64 gzip |
| `runs.get` | `{ runId }` |
| `achievements.list`, `achievements.unlock` | none, `{ id }` |
| `stats.get`, `stats.add`, `stats.set` | `{ key? }`, `{ key, value }`, `{ key, value }` |
| `friends.list`, `friends.request`, `block` | none, `{ username }`, `{ username }` |
| `presence.set`, `presence.clear` | `{ status, joinable? }`, none |
| `chat.conversations`, `chat.history`, `chat.send` | none, `{ id, before? }`, `{ id, text }` |
| `chat.openDm`, `chat.createGroup` | `{ username }`, `{ title, usernames }` |
| `chat.open`, `chat.share` | none, `{ type, … }`: both answer `open` |
| `rooms.list`, `rooms.create` | none |
| `rooms.join`, `rooms.leave`, `rooms.get`, `rooms.send` | `{ code }`, plus `before?` or `text` |
| `channel.get`, `channel.join`, `channel.leave`, `channel.send` | `{ before? }`, none, none, `{ text }` |
| `invites.send` | `{ username, payload? }` |
| `report` | `{ player }` or `{ message }`, with `{ reason, note? }` |
| `support.open`, `moderation.open` | `{ category?, context? }`, `{ player?, message? }`: both answer `open` |
| `local.open` | none: answers `ask` (see below) |

Without a token you can call `hello`, `player.get`, `player.openProfile`, `settings.get`,
`leaderboards.list`, `leaderboards.top`, `achievements.list` and `support.open`.

**More players on one device:** `local.open` lets another player sign in on a Patchwork Labs page.
Its result is `{ token, player }`. Send that token as `"seat"` beside `op` to make a save, score, run,
stat or achievement call as that player. For a team board, send the others' tokens as `"team": […]`
with `runs.start`. `DELETE …/session` with `{ "seat": token }` signs one out.

### Live events

`GET /api/v1/apps/<slug>/events` with your token is a stream of server-sent events:

| Event | Data |
|---|---|
| `achievement` | `{ id, name, description, icon, unlocked, total }`: show your own toast |
| `friends` | `{}`: something changed, call `friends.list` again |
| `chat_message` | `{ conversation, message }` |
| `room_message`, `room`, `room_closed` | `{ code, message }`, `{ code }`, `{ code }` |
| `channel_message` | a message |
| `invite` | `{ from, payload, room }`: the player accepted an invite to your app |
| `bye` | `{ reason }`: closed. Don't reconnect after `signed_out` |

Reconnect after a few seconds when it drops. Friends and messages arrive only if your app declares
those features and the player allowed it.

### Multiplayer

Open a WebSocket to `/api/v1/games/<slug>/mp` with the same `Authorization` header and no `Origin`.
Messages are JSON. Requests carry your own `id` and are answered with
`{ "t": "re", "id", "ok", "result" | "error" }`:

| Send | |
|---|---|
| `{ t: "create", id, mode, … }` | The options of [`pw.mp.create`](/docs/multiplayer) |
| `{ t: "join", id, code }`, `{ t: "quick", id, mode }` | |
| `{ t: "resume", id, code, token }` | Back into your seat after a drop, within 60 seconds. `token` came with the room |
| `{ t: "leave", id }`, `{ t: "close", id }`, `{ t: "kick", id, member }` | |
| `{ t: "send", data, to? }`, `{ t: "input", data }` | No answer |
| `{ t: "time", id }`, `{ t: "ping", id }` | |

You receive `hello` (server time), `msg`, `state`, `inputs`, `members`, `closed` and `kicked`. Close
code `4001` means the connection to the player ended, `4003` that they were removed.

## Invites

When a player accepts an invite to your app, Patchwork Labs opens your website with
`?pw_invite=<id>` and the SDK hands it to `pw.invites.onInvite`. A running app gets the `invite` event.
A native app that was opened with an id sends it as `"invite"` beside `hello`.

## Fair scores

Anyone can copy a native app's requests, and a website's code can be changed in the browser. Use
[checked or verified boards](/docs/anti-cheat) for scores that matter.

## Example

[Download the example](/docs/external-demo.zip): one web page and one small Node client.
