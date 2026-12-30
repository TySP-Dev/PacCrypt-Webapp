# PacCrypt Plan: a self-hosted React + Rust app, with Patchwork optional

## 1. Goal

PacCrypt is a **React front end over a Rust core compiled to WebAssembly**, served by **its own Rust server**. All cryptography a user sees happens on their device. The server stores ciphertext, and it hands out PacCrypt accounts, hosted PacShares, chat between PacCrypt users, and an API.

**Patchwork Labs stays supported** through its external SDK (2.8): someone can use PacCrypt with only a Patchwork account, or link one to a PacCrypt account for its friends, scores and achievements.

Up to 1.x PacCrypt was hosted inside Patchwork and had no server. §2 to §9 describe the encrypted profile, sharing and chat, which work the same in both; §13 describes everything the server added.

## 2. Platform constraints

PacCrypt runs at its own address. These rules come from its own security policy (`crates/paccrypt-server/src/lib.rs`) and from [Patchwork's external SDK](PatchworkDOCS/api/external.md).

| Constraint | Consequence for PacCrypt |
|---|---|
| **Strict Content Security Policy:** own files only, no inline script | Fonts, icons and QR rendering are bundled. No CDNs, analytics or external APIs |
| The Patchwork SDK script runs with full access to the page, and is always the latest version, so it can't be pinned | It is loaded only once someone chooses Patchwork or has linked it, never for others, and never on the admin and approval pages |
| Patchwork's web SDK gives the page no proof of who the player is | Linking goes through Patchwork's connect flow from our server (§13.3), so **website and native access** must both be on in Dev Login |
| Patchwork settings **reach every player's browser**, and so does our `/config` | They only tune defaults and never hold secrets |
| No `<form>` submit, `alert`, `confirm`, `prompt` or `window.open` (`web/scripts/guard-dist.mjs`) | Actions run from `click` and `Enter` handlers, and dialogs are drawn in the page |

## 3. Feature list

### Tools
- **Text encryption and decryption** with AES-GCM, AES-CBC + HMAC-SHA256, XChaCha20-Poly1305 and RSA-4096 hybrid (OAEP + AES).
  - **Stable formats:** existing ciphertext must always open. That means PBKDF2-HMAC-SHA256 at 200,000 iterations by default, a 16-byte salt, and these base64 layouts:
    - AES-GCM: `salt‖iv(12)‖ct‖tag`
    - AES-CBC: `salt‖iv‖ct‖hmac(32)`
    - XChaCha: `salt‖nonce(24)‖ct‖tag`
- **File encryption and decryption** in single and bulk modes, handled in a web worker, with drag & drop.
- **Password generator** with length and character sets, in Tools, in the vault's login form and beside PacShare's two passwords. It can fill the encrypt fields (§5.6).
- **RSA key management:** generate, import and export PEM keys, and store them in the vault.
- **Arcade: Bit Heist**, PacCrypt's own maze-chase game (a key collecting bits, glitches guarding the vault) with a leaderboard. The maze and sprites are original.

### Accounts, sharing and sync
- **PacCrypt accounts, an API, official apps and an admin page:** §13.
- **⏱️ TOTP generator**
  - RFC 6238 codes from a base32 secret or an `otpauth://` URI.
  - SHA1, SHA256 or SHA512; 6 or 8 digits; a 30 or 60 second period.
  - Live countdown and one-tap copy.
  - Generates a new secret and draws its QR code in-app, so a PacCrypt secret can be added to any authenticator.
  - Keeps multiple saved accounts, with search and labels.
  - A one-off code in Tools, from a pasted secret or `otpauth://` link, that is never saved (§5.6).
- **👤 Encrypted PacCrypt profile tied to the Patchwork account**
  - Every player gets a personal profile: home screen, chosen design, presets, pinned tools and drafts.
  - It is encrypted with a key that **combines a random account key kept in the account's private save slot with the user's passphrase**, and is bound to the account's username. It syncs to every device. Design in §5.
  - Supports quick unlock with a PIN on trusted devices, a recovery code, device management, encrypted backup and restore, and guest mode with an upgrade to an account.
- **🔐 Encrypted vault**
  - TOTP accounts, RSA keys, chat identity keys and saved logins, plus **secure notes**, **contacts** and an opt-in **private activity history**, each in its own encrypted save slot (§5.4).
  - Patchwork only ever stores ciphertext.
- **📦 PacShare: share with anyone, no account needed**
  - Two passwords: a **pickup password** and an **encryption password**. Plus a **sender-held release code**, on by default: it is kept only in the sender's cloud saves, is part of the decryption key and can be revoked. An **authenticator code** stays available as an option.
  - Delivered as a **PacShare link** (the encrypted payload sits in the URL fragment) or a **`.pacshare` file**.
  - Recipients open it through **direct play**, PacCrypt's own public address, in any browser, signed out.
  - Design in §7.
- **💬 Secure Chat Share**
  - Send encrypted text or files straight to another player in **Patchwork chat**.
  - Uses **account-tied identity keys**: each Patchwork account has a key pair, its private key is kept in that account's encrypted vault, and its public key is shared through chat.
  - Only the recipient's PacCrypt can decrypt the message. Patchwork only ever relays ciphertext.
  - Design in §6.
- **🏆 Achievements and leaderboards** through Patchwork.
- **🛟 In-app "Report a bug"** through Patchwork support.

### Removed
- The first web app's REST API, admin panel and pickup links (version 2.0 has new ones, §13), GitHub auto-update, dev/prod control scripts, and the sitemap and robots routes.

## 4. Patchwork SDK integration

All of this is for people who use PacCrypt with Patchwork. Someone with only a PacCrypt account never loads the SDK. PacCrypt's `player`, `saves` and `chat` counterparts are in §13.

| SDK | Use in PacCrypt |
|---|---|
| `pw.ready()` | Boot: read `framed`, `direct`, `signedIn`, `player` and `settings`, and choose between the cloud and local backends. On our own site `external` is set and `framed` is not |
| `pw.player.get / onChange / signIn` | Greeting and avatar on the personal home. `username` and `memberSince` **bind** the encrypted profile to the account (§5.1). `onChange` to another account locks immediately and clears keys from memory. Signed out, it offers sign-in or guest mode |
| `pw.saves.save / load / list / delete` | The 8-slot encrypted layout in §5.4 (`keyring`, `profile`, `vault`, `notes`, `contacts`, `history`, `inbox`, `staging`). `list()` detects changes from other devices. Writes are combined to stay under 30 per minute. Deleting every slot is "delete all my data" |
| `pw.leaderboards.submitScore / top / around` | `open` board `pacman-high-score` (desc, number) |
| `pw.achievements.list / unlock / onUnlock` | See the achievements below. Unlocks are idempotent, and the launcher draws its own toast |
| `pw.stats.add` | `items_encrypted` and `totp_codes_copied`, batched so the 60/min limit is never reached |
| `pw.settings.get / onChange` | Not used since 2.0: app defaults come from our server's `/config` (§8) |
| `pw.support.open({ category, context })` | "Report a bug" button, when the admin has set no support link. Context is the app version, the active tool and the algorithm, **never user data** |
| `pw.friends.list / onChange` | Recipient picker for Secure Chat Share, with presence ("online in PacCrypt" lets a live file transfer start) |
| `pw.chat.conversations / history / send / onMessage / openDm` | Secure Chat Share: sends key cards and encrypted messages, and reads and decrypts the inbox (§6) |
| `pw.invites.send / onInvite` | Secure Chat Share: an encrypted file offer (≤ 1 KB payload) that opens PacCrypt on the recipient's side straight into the transfer room |
| `pw.mp.create / join / send / onMessage / onMembers` | Secure Chat Share: a private 2-player `relay` room that streams encrypted file chunks |

**Error handling:**
- `unavailable`: use local mode.
- `not_signed_in`: show the sign-in prompt.
- `not_verified`: show "confirm your email to sync".
- `rate_limited` and `busy`: back off and retry.
- `too_large`: warn that the vault is full.

**Achievements, as a draft:**
- `first-encrypt`: first successful encryption.
- `first-totp`: first TOTP account added.
- `vault-created`: master passphrase set and vault saved.
- `profile-secured`: recovery code confirmed.
- `backup-made`: first encrypted `.pacbackup` exported.
- `key-master`: first RSA key pair generated.
- `pacshare-sent`: first `.pacshare` package created.
- `secure-message`: first encrypted message sent through Patchwork chat.
- `verified-contact`: first contact whose safety number was confirmed.
- `pacman-1000`: score at least 1,000. This is a best-score trigger on `pacman-high-score`.
- `completionist`: every other achievement unlocked.

## 5. Accounts, encrypted profile and saves

This section describes the profile for a **Patchwork** user, whose saves hold it. A **PacCrypt account** uses the same keys, slots and rules with our server as the store; §13.2 lists the differences.

The Patchwork account is that user's PacCrypt identity: every signed-in player gets a personal, encrypted PacCrypt profile that follows them to every device. Their tools, secrets, contacts and preferences live in it.

### 5.1 What "encrypted with something from the account" can mean

`pw.player.get()` only returns **public** data: `username`, `displayName`, `avatar` and `memberSince`. Patchwork never gives a game a secret, an id, a token or an email. Anyone can read those fields, so a key derived only from them would protect nothing.

PacCrypt combines **three** things instead:

| Ingredient | Where it comes from | What it gives |
|---|---|---|
| **Account Key (AK)** | 32 random bytes generated on first sign-in and stored in the account's private `keyring` save slot | *Something you have*: the slot can only be read through the signed-in account. Your passphrase is useless on another account |
| **Passphrase** (or a device PIN, see 5.3) | The user, stretched with Argon2id (64 MiB, t=3, per-account salt) | *Something you know*: someone with your Patchwork session or Patchwork's database still can't decrypt |
| **Account binding** | `username` and `memberSince` from `pw.player.get()` | Mixed into HKDF `info` and every AAD. A profile copied into another account, or a slot swapped for another one, fails to decrypt |

### 5.2 Key hierarchy

```
AK (keyring slot) ─┐
                   ├─ HKDF-SHA256(info = "paccrypt/pmk/v1|" + username + "|" + memberSince) ─▶ PMK (profile master key)
Argon2id(pass) ────┘
DK (random data key) ── wrapped by PMK ............... stored in keyring
                     ── wrapped by Recovery Key ....... stored in keyring (recovery code shown once)
                     ── wrapped by Device Key ......... stored in this device's IndexedDB only (quick unlock)
DK ─ HKDF ─▶ k_profile, k_vault, k_notes, k_contacts, k_history, k_inbox   (one sub-key per slot)
```

- **Changing the passphrase** re-wraps DK only. Nothing else is re-encrypted.
- **Every slot** is encrypted with XChaCha20-Poly1305 under its own sub-key. The AAD is `slot ‖ username ‖ schema version ‖ rev`.
- **Recovery code:** 128 bits shown as 8 groups of words or characters when the profile is created. Together with the account, it resets a forgotten passphrase.
- **Revoking devices, changing the passphrase, and making a new recovery code all re-key the account:** a new MK, a new DK and a new recovery code (shown once). Every slot is re-sealed, and every device wrap is dropped. So an old copy of the keyring plus a leaked passphrase, recovery code or device secret opens nothing written afterwards. Up to 3 earlier DKs stay wrapped under the new MK, so a re-key that stops partway loses nothing: slots still sealed under an old DK open and are re-sealed. A slot that won't open on a device is read-only there and is never sealed over.
- **Tombstones** in `vault` and `contacts` are kept for good, so an old backup or a stale device can't bring back a revoked share's release code or an old contact key. Other slots drop tombstones after 90 days.
- **Keys in memory** are `zeroize`d on lock, on sign-out, and on `pw.player.onChange` to a different account.

**What it protects against:**
- **Passphrase leaked, account not:** no AK, so nothing can be decrypted.
- **Account session hijacked, or a shared computer:** no passphrase, so nothing can be decrypted.
- **Patchwork database leak or insider:** has AK and the ciphertext, so the only option is offline Argon2id guessing. A strength meter and a minimum score are enforced.
- **Exported backup leaked:** the backup needs the passphrase or the recovery code.

**What it does not protect against:**
- a compromised build or browser
- keyloggers
- a weak passphrase combined with a database leak

### 5.3 Unlocking

- **Passphrase:** always available.
- **Quick unlock on a trusted device:**
  - DK is wrapped by a **non-extractable WebCrypto key** stored in IndexedDB, which the frame's same-origin storage allows, plus a 6-digit PIN.
  - 5 wrong PINs delete the device wrap.
  - The device wrap expires after 30 days, or a period the user picks.
- **Auto-lock:** after N idle minutes (the user's choice), when the tab is hidden, or with a panic hotkey.
- **Guest mode:** when the app runs unframed or no one is signed in, the same scheme runs with AK in `localStorage`. **Upgrade to Patchwork** moves the guest profile into the account's saves.

### 5.4 Save slot layout

The game needs more than the default 3 slots × 1 MB. **Ask a dev for 8 slots × 2 MB** (the cap is 20 × 5 MB). Writes are combined over 5 s to stay under 30 writes per minute.

| Slot | Encrypted | Contents |
|---|---|---|
| `keyring` | header only | Format version, KDF parameters, salt, AK, DK wrapped by PMK and by the recovery key, chat identity **public** keys, device list (name, added, last unlock) |
| `profile` | ✔ | Nickname, avatar (Patchwork avatar or emoji), **theme** (Arcade Pocket by default), accent, density, language, pinned and ordered tools, default algorithm and KDF strength, presets, auto-lock time, privacy toggles, onboarding progress, encrypted drafts |
| `vault` | ✔ | TOTP accounts, RSA keys, chat identity **private** keys, saved logins (site, username, password, notes) |
| `notes` | ✔ | Secure notes and snippets: markdown, tags, small attachments |
| `contacts` | ✔ | Chat Share contacts: pinned keys, verified flag, nickname, last message |
| `history` | ✔ (opt-in) | Activity log of up to 500 entries: tool, time, algorithm, file name hash, recipient. **Never plaintext or passwords** |
| `inbox` | ✔ | Chat Share items kept for later, re-encrypted under the user's own key |
| `staging` | ✔ | Write-ahead copy that makes keyring and DK rotations atomic: write staging, then swap, then clear |

**Fewer slots than sections:** PacCrypt must not lose data when the game has fewer slots (the default is 3). A section that gets no slot is stored inside another section's slot, as its own encrypted envelope under `packed.parts`. A slot of its own always wins, and sections move out on their next save once there is room (`CloudBackend` in `web/src/account/storage.ts`). 8 slots is still better: more space, and fewer rewrites.

Every slot uses the same envelope: `{ v, kind, rev, nonce, ct }`. That lets `patchwork.json` declare one **save schema**, which rejects malformed writes.

### 5.5 Sync across devices

- **Detecting changes:** each slot's encrypted payload carries `rev`, `updatedAt` and `deviceId`. `pw.saves.list()` (reads: 240/min) is polled on focus and every 60 s.
- **Merging:**
  - Item collections (`vault`, `notes`, `contacts`, `inbox`) merge per item, with ids, `updatedAt` and tombstones. The newest write wins per item, so two devices editing different items never conflict.
  - `profile` merges per field.
- **Offline:** an IndexedDB cache keeps the encrypted slots. Writes are queued and sent once the app is framed and online again.

### 5.6 User-focused features this unlocks

- **Personal home:** "Welcome back, *displayName*" with the Patchwork avatar, pinned tools, recent activity, **continue where you left off** (encrypted drafts), and the sync state per device.
- **Personal look:** PacCrypt ships the **Arcade Pocket** design (mock 7). Accent colour, density and reduced motion are personal settings that sync. The profile already stores a theme id, so alternate themes can come later.
- **Secure notes and snippets**, plus **saved logins**: the password generator can save straight into the vault, and the login form can generate a password itself. The Wi-Fi form and PacShare's pickup and encryption passwords have it too: a finished share offers to show and copy the generated ones, and saves both in the vault (§7.3). They all share one generator, whose options (never a password) are the profile field `passwordOptions`. **Fill** puts the generated password into the encrypt text and files fields.
- **Wi-Fi networks** (`vault` items of `type: 'wifi'`): name, security, password, hidden and a note. **QR code** shows the standard `WIFI:` text, built and escaped in Rust (`wifi.rs`). The code contains the password, so it is only drawn when asked for.
- **Sharing a vault entry:** **Share** on a login, a Wi-Fi network or a 2FA code asks how: encrypted chat (§6.6) or PacShare (§7.7).
- **Vault search** covers codes, logins, Wi-Fi networks, notes and keys at once, from any vault tab (`features/vault/search.ts`). It looks at names, usernames, websites, notes and tags, never at passwords or secrets, which stay in WASM.
- **Quick 2FA code** in Tools: the pasted secret goes straight to a WASM handle (`totp_open`). The handle is dropped on Clear, on leaving Tools and on lock, and nothing is written to any slot.
- **Quick codes:** the desktop side panel shows up to 4 starred codes, or the 4 newest when none are starred. The starred ids are the profile field `quickCodes`.
- **Import** from other password managers and authenticator apps: CSV with a header row, Bitwarden JSON, unencrypted Aegis, 2FAS, andOTP and Raivo exports, or a list of `otpauth://` links. The file is parsed in WASM (`import.rs`), which shows JS names only and saves nothing until the player confirms. Duplicates are skipped, and an import that doesn't fit the slot changes nothing. Zip and 1PUX files, encrypted exports and Google Authenticator transfer codes are refused with advice.
- **Presets:** encryption presets (for example "Work: XChaCha20 + strong KDF") and password presets.
- **Private activity and stats:** a personal dashboard that only the user can decrypt, next to the Patchwork achievements.
- **Devices:** list them, rename them, revoke all others.
- **Backup and restore:** an encrypted `.pacbackup` export that works outside Patchwork, and import.
- **Privacy controls:** history on or off, auto-lock, panic lock, **wipe this device**, and **delete all my PacCrypt data**, which deletes every slot.

## 6. Secure Chat Share (end-to-end encrypted sharing)

**Two networks, no bridge** (`web/src/features/share/chat/networks.ts`). Patchwork players chat with Patchwork players through Patchwork chat. PacCrypt accounts chat with PacCrypt accounts through our server. The envelopes, key cards and safety numbers below are the same in both. What differs:

- Each network has its **own identity key** in the vault (`network` on the item; none means Patchwork).
- A PacCrypt friend is `pc:<username>` in contacts, key cards and signatures. `@fox` in one network is never taken for `@fox` in the other, and a message can't be replayed across.
- PacCrypt's server takes only lines that start with `PCKEY1.` or `PCMSG1.`, up to 64 at once, between friends. Live transfers use a relay room on the same WebSocket.
- A Patchwork vault that moves to a PacCrypt account brings its Patchwork identity along, so friends there see no key change.

The rest of this section was written for Patchwork chat.

Send encrypted text or files to another Patchwork player from inside PacCrypt. The message goes through Patchwork chat, but only the recipient's PacCrypt can decrypt it.

### 6.1 Platform limits that shape the design

These come from the SDK docs, "Social" and "Multiplayer":

| Limit | Value | Consequence |
|---|---|---|
| Chat message | **500 characters** of plain text | RSA-4096 public keys (~740 base64 chars) don't fit, so chat uses **X25519 + Ed25519** keys (32 bytes each). Long payloads are split into chunks |
| Chat rate | 6 messages per 12 s | Chunked sends go through a queue; text is capped at a few KB |
| Consent | The first `pw.friends`/`pw.chat` call shows a Patchwork prompt | If the player refuses, the call answers `refused`; explain why and offer to ask again later |
| `pw.invites.send` payload | JSON ≤ 1 KB, and it opens the game for the recipient | Carries an encrypted **file offer**, so accepting it drops the recipient straight into the transfer |
| `pw.mp` relay room | 16 KB per message, 30 msg/s, 512 KB/s, idle close after 10 min, needs a confirmed email | Carries live **file transfers** between two online players |
| Features | `friends`, `dm`, `invites`, `multiplayer` need a dev to turn them on | Add them to the manifest's `features` and enable them in Dev Login |

### 6.2 Account-tied identity keys

- **Generation:** on first use, PacCrypt generates an **identity key pair** for the signed-in Patchwork account: X25519 for encryption and Ed25519 for signatures.
- **Storage:** the private keys live in that account's encrypted `vault` save slot. They are encrypted with the master passphrase, so they follow the account to every device. Patchwork never sees them unencrypted.
- **Binding to the account:** the public key is published as a **key card**, a chat message the app sends from the player's account:
  - Format: `PCKEY1.` followed by base64url of `ver ‖ x25519_pub ‖ ed25519_pub ‖ created ‖ sig`, about 190 characters.
  - `sig` is an Ed25519 signature over `"paccrypt-keycard-v1" ‖ username ‖ keys ‖ created`.
  - Patchwork authenticates `from.username` on every message, so the card is bound to that account.
  - The recipient's app pins it (trust on first use) in their own vault's **contacts**.
- **Key exchange:** a card is sent automatically before the first encrypted message to a contact who hasn't received one yet, or by hand with **Share key** on the friend's card. The button shows only while that friend doesn't have the current card. A new identity key is saved before its card goes out.
- **First contact:** if the two have no direct message yet, **Share key**, opening the friend or sending starts one with `pw.chat.openDm()` (SDK 2.7). Patchwork asks the player to confirm. A no leaves the **Share key** button in place.
- **Word filter:** Patchwork can star out or hold a line that happens to contain a listed word. `pw.chat.send` returns the stored text, so PacCrypt compares it and reports the message as not sent.
- **Safety number:** a 60-digit number derived from SHA-256 of both identity keys. Players compare it out of band and mark the contact **verified**.
- **Key change:** a new card for a pinned contact triggers a blocking warning. The new key is not used until the player accepts it.
- **Rotation:** a new card can be signed by the old key, which lets contacts accept it silently. Without the old key (passphrase lost), the card goes out unsigned and contacts see the warning.

### 6.3 Encrypted text in chat

- **Envelope:**
  - Fields: `ver | type | msg_id(8) | eph_x25519(32) | nonce(24) | wrapped content key per recipient (key_id 8 + 48) | XChaCha20-Poly1305(deflate(plaintext + meta)) | Ed25519 sig(64)`.
  - The content key is wrapped for the **recipient and the sender**, so the sender can read their own history. This works the same way for group conversations.
  - Wrapping key: X25519(eph, recipient) → HKDF-SHA256 (`info = "paccrypt-chat-v1"`, salt = both public keys).
  - AAD binds the sender and recipient usernames, so a message replayed into another conversation fails.
- **Chunking:** each chunk is one chat message, `PCMSG1.<msg_id>.<i>/<n>.<base64url>`. The header is about 28 characters, which leaves ~350 bytes per chunk. A one-chunk message holds about 200 bytes of compressed text. The default cap is 8 chunks (~2.5 KB compressed), set by the `chatMaxChunks` setting.
- **Inbox:**
  - New messages arrive through `pw.chat.onMessage`; older ones come from `pw.chat.history`.
  - Patchwork returns 50 messages at a time. **Show older messages** loads the page before, and an encrypted message split across two pages still joins up.
  - PacCrypt collects the `PCMSG1` and `PCKEY1` lines, puts the chunks back together, checks the signature, decrypts, and removes duplicates by `msg_id`.
  - Decrypted text is always shown **as text, never as HTML**.
  - In the Patchwork chat dock, these messages appear as their raw `PCMSG1…` lines.
- **Normal messages:**
  - Every other line in the conversation is shown in the same timeline with a dashed border and a **Not encrypted** label, so it can't pass for an encrypted one whatever its text says. This includes chats with friends who have no PacCrypt key.
  - A message that was removed, is waiting for a moderator, or holds only a card says so.
  - They are read only: PacCrypt always sends encrypted. They are shown as text, stay in memory, are cleared on lock, and don't trigger a PacCrypt notification, because Patchwork already sends one.

### 6.4 Encrypted files

| Path | When | How |
|---|---|---|
| **Inline** | The file fits the chunk cap (≤ ~2.5 KB) | The same envelope as text with `type = file`, plus the filename and MIME in the encrypted meta |
| **Live transfer** | Both players are online | 1. The sender opens a private 2-player `relay` room with `pw.mp.create({ private: true, max: 2 })`.<br>2. The sender posts an encrypted **file offer** in chat: a normal `PCMSG1` envelope of kind `offer` carrying the name, size, room code, a transfer id and a fresh 32-byte transfer key. A `pw.invites.send` nudge (no secrets in it) tells the recipient to look.<br>3. The recipient accepts and joins with `pw.mp.join`. An offer older than 10 minutes is shown as expired.<br>4. The file streams as XChaCha20-Poly1305 segments (8 KiB plaintext, ~11 KB base64, under the 16 KB limit). The nonce binds the transfer id, the index and a last-segment flag, and the AAD is the transfer id. A window of 4 unacknowledged segments, and at most 20 segments a second, because `send` drops messages over the limits (30 a second) without reporting it.<br>5. The offer's message holds the controls on both sides: **Accept** and **Deny** for the friend, **Cancel transfer** for the sender, and the progress bar. A cancel or a deny is an `offer-end` note in the encrypted chat (one chat message, never shown), so it arrives even if the friend never joined the room. A player can be in one room, so one transfer at a time. If the other side is silent for 70 s, it fails.<br>6. **Resume is not built yet:** a dropped room fails the transfer and it is sent again.<br>Size cap: the `liveTransferMaxMB` setting |
| **Offline** | The recipient isn't online | A **recipient-targeted `.pacmsg`** package (`PCMSG1` + the same signed envelope as chat), wrapped to the recipient's and the sender's identity keys instead of passwords. It is shared outside Patchwork and opened from Share → Open. It currently carries text; files go by live transfer or a password PacShare |

### 6.5 Security notes

- **Metadata:** Patchwork can still see who messaged whom, when, and roughly how large each message was. Only the content is end-to-end encrypted.
- **Forward secrecy:** a fresh ephemeral key per message protects past messages if the **sender's** key leaks, but not if the **recipient's** identity key leaks. A ratchet (X3DH/Double Ratchet) is a possible later upgrade.
- **Moderation:** Patchwork moderators can't read encrypted content. Usernames can still be reported (`pw.report`) and blocked (`pw.block`), and rate limits still apply. Confirm with Patchwork that E2EE payloads in chat are within policy (see §11).

### 6.6 Shared vault entries

- **Kinds:** `item` (a login or a Wi-Fi network) and `code` (a timed 2FA code). They are content kinds inside the normal envelope of §6.3, so its layout and keys don't change.
- **Building:** Rust makes the payload from the entry's id and seals it (`item.rs`, `chat_seal_item`). JavaScript never handles the secret. Only the fields the recipient needs go in: never ids, dates or a 2FA secret.
- **Timed 2FA codes** (`timed.rs`): the sender picks 5 minutes, 15 minutes, 1 hour, 4 hours or a number of minutes. The message carries only the codes for that period, so the time limit can't be bypassed: later codes were never sent. A modified client could read the period's codes ahead of time. The maximum is 4 hours, set by the size of a message.
- **A login with its 2FA code:** the sender can add a timed code to a login, off by default. Both travel in one `item` (field `code`). The code ends on its own and is dropped from memory. The login stays, and saving it never saves the code. A login without one is sent as before, so older versions still open it.
- **Receiving:** the opened entry stays behind a WASM handle, and the page gets a redacted view with **Show** and **Copy**. Logins and Wi-Fi networks can be saved to the vault as a new entry. A timed code can't be saved, and is dropped from memory when it ends.
- **Checks:** unknown types and fields are refused, lengths are capped, everything is shown as text, and a website is never a link.
- **No recall:** a sent entry can't be taken back. The Share panel says so.

### 6.7 The conversation panel

The messages scroll inside a panel of one size (420 px, or half the screen on phones), whatever is in it. It opens at the newest message and follows new ones, unless the player has scrolled up. Then **New messages** takes them down. Loading older messages keeps their place.

## 7. PacShare: sharing with people who have no account

Secure Chat Share (§6) only works between friends. **PacShare** covers everyone else, and the recipient needs **no account**. It uses **two passwords** and a **sender-held release code** by default, with an optional authenticator code.

### 7.1 How a share travels

| Way | What it is | Who can make it |
|---|---|---|
| **Hosted link** `https://<site>/#ps2.<id>` | The encrypted file is on our server, under a random 128-bit id. The server enforces the end date and download limit, which the admin caps (§13.4) | PacCrypt accounts, API keys and integrations |
| **Self-contained link** `#ps1.<payload>` | Small shares: the encrypted payload is the link | Everyone, also without the server |
| **`.pacshare` file** | Handed over any other way | Everyone |

A visitor who opens a link gets **pickup mode**: only the PacShare opener, no vault and nothing stored. The fragment is read once and removed from the address bar. Someone with an open vault gets the opener inside the app.

### 7.2 The three gates

| Gate | Default | Who holds it | Enforced by | What it does |
|---|---|---|---|---|
| **Pickup password** | always | The recipient, given by the sender | Encryption | Opens the metadata: file name, size, note, expiry and the **share ID** |
| **Encryption password** | always | The recipient, given by the sender | Encryption | Half of the payload key |
| **Release code** | **on** | **Only the sender's cloud saves** (encrypted `vault` slot) | **Encryption**: it is the other half of the payload key, so it can't be bypassed | The sender approves each pickup when asked, and can **revoke** a share before releasing the code |
| **Authenticator code** (TOTP) | off | The sender's authenticator app, or PacCrypt's own TOTP tool | The recipient's browser only, so it **can be bypassed** by someone with both passwords and a modified client | A convenience check that rotates every 30 s. The UI labels it as browser-checked |

**How the release code is built:**
- PacCrypt draws 50 random bits and shows them as 10 **Crockford base32** characters, for example `K7P2Q-X9MDA`. Crockford leaves out I, L, O and U, and treats input case-insensitively, so codes are easy to read aloud and type.
- Payload key = HKDF(Argon2id(encryption password, salt) ‖ Argon2id(release code, salt₂), info = "paccrypt/pacshare/v2" ‖ share ID).
- The code is stored **only** in the sender's encrypted `vault` slot, keyed by share ID. It is **never** in the link or the package.
- Without it, even both passwords open only the metadata. Guessing it means about 2⁵⁰ memory-hard Argon2id runs.
- A sender can turn the release code off for a share, which leaves the two passwords.

### 7.3 Sender flow (signed-in PacCrypt user)

1. Choose files (up to 100, 256 MB together), write a text, or press **Share** on a vault entry. Chosen files are listed at once, with **Remove** on each. Set a **pickup password** and an **encryption password**, or press **Generate** in the field. One **Settings** panel holds the rest: file or text, the release code (on by default), the authenticator code, the expiry, saving the passwords and the password generator. These choices are the profile field `pacshareOptions`, which never holds a password.
2. PacCrypt builds the `.pacshare` envelope:
   - **Metadata** (file name, size, algorithm, note, expiry, share ID, sender display name, which gates are on, and the TOTP secret if the authenticator code is used) is encrypted under the **pickup password** (Argon2id).
   - The **payload** is encrypted with the chosen algorithm under the payload key from 7.2.
   - The **release code** and the TOTP secret go into the sender's `vault` save slot. They sync to all of the sender's devices.
3. Output, chosen by size:
   - **PacShare link** for text and small files (≤ ~6 KB after compression and encryption): `https://<slug>.<games domain>/#ps1.<base64url envelope>`. The payload lives in the URL **fragment**, which browsers never send to the server, so Patchwork never sees it. A QR code is offered when the link is short enough.
   - **`.pacshare` file** for anything larger. The sender sends it any way they like: email, a USB stick, cloud storage.
4. **Saved passwords:** both passwords can be saved as one entry under Logins (`type: 'login'`, `source: 'pacshare'`, with `shareId`, `pickupPassword` and `password`). The setting is *If generated* (the default: when at least one came from **Generate**), *Always* or *Never*. Rust writes the entry together with the share record, so one never exists without the other. The entry can be renamed and deleted, but its passwords can't be edited and it can't be shared. It ends with the share: `drop_ended_passwords` in `account/profile.rs` deletes it once the share has expired (it carries the same `expires`) or was revoked. A revoke does both in one step. An entry that runs out while PacCrypt is closed or locked goes at the next unlock (`web/src/features/share/ended.ts`). Entries of shares that never expire stay until the player deletes them.
   - This means the vault can hold everything but the link or file itself. The vault is encrypted like every slot, and *Never* keeps the old behaviour: the passwords stay in memory until a new share, leaving the tab or a lock.
5. The finished share takes the form's place and lists what to hand over, in order: the link, QR code or file, then the passwords, then the release code. The passwords should go **over a different channel** than the link.

**Several files** use the kind `files`. The payload is one bundle (`bundle.rs`): `PCB1`, a length, a JSON list of names, types and sizes, then the contents, encrypted as one. The metadata only says "3 files", so the names stay hidden until everything is decrypted. On opening, the sizes must add up exactly, folder parts are removed from names, and duplicate names get a number. A single file is still sent as kind `file`, which older versions open too.

### 7.4 Recipient flow (no account)

The recipient never needs the sender's saves. Everything they need is in the link or file, or comes from the sender in person.

1. Open the link, or open PacCrypt's address and drop in the `.pacshare` file.
2. Enter the **pickup password**. The metadata shows the file name, size, note, expiry, and *"Ask Pixel Fox for the release code for share **PS-4F2A**."*
3. The recipient asks the sender by any channel: message, call, in person.
4. Enter the **release code**, plus the **authenticator code** if the sender turned it on. The authenticator code is checked with ±1 window.
5. Enter the **encryption password**, then decrypt. A single file **downloads** by itself, several files come as a list with **Save** and **Save all**, and a message can be copied.
6. Nothing is saved. Closing the tab clears everything.

The pickup page (`PickupScreen.tsx`) has the app's header, with the skull and its easter egg, and one card. The Share tab's **Open** pane uses the same steps.

### 7.5 "My shares" (sender, synced through saves)

A list in the sender's PacCrypt, kept in the encrypted `vault` and `history` slots. Each share shows:
- share ID, label, recipient note, created, expiry, size
- **Show release code** (with copy, and a large display for reading aloud)
- the **live authenticator code**, if that option is on
- **Revoke**, which deletes the release code from saves for good, so the share can never be opened
- **Mark released**, a reminder for the sender

The expiry can't be extended: it is sealed inside the link or file that was already sent. The sender makes a new share instead.

Because it lives in cloud saves, the sender can release or revoke from any device: the player page, direct play, or their phone.

### 7.6 Limits (be upfront about these in the UI)

- **Nobody hosts the data:** it travels in the link or the package file.
- **The release code** is part of the key, so it can't be skipped, and the sender can revoke a share before releasing it. The optional **authenticator code** is checked in the browser only.
- **Expiry** is in the encrypted metadata and honoured by PacCrypt. Once a release code is given out, the sender can't take it back from someone who kept a copy. **Revoke works only before release**, and "one-time" can't be offered.
- Release codes and TOTP secrets are kept in the sender's synced vault under **My shares**.

To send to **another Patchwork player**, PacCrypt suggests **Secure Chat Share** instead (§6). It needs no passwords to hand over and is authenticated by account keys.

### 7.7 Sharing a vault entry

- A login or a Wi-Fi network is shared like a file, with the same passwords, settings and finished screen. Its kind is `item`.
- A **timed 2FA code** (kind `code`, §6.6) is **link only**, for up to 8 hours. The share expires when the codes end. The release code starts off for these, and Settings can turn it on.
- A **login with a 2FA code** follows the normal settings for its expiry and release code. Only the code ends early, after up to 8 hours.
- In pickup mode there is no vault, so an entry can be viewed and copied. A signed-in player can also save a login or a Wi-Fi network.

## 8. App settings

Since 2.0 an **admin sets the app's defaults** in the admin page (Settings). They have the keys below and reach every visitor through `/api/v1/config`, so they are never secret. `patchwork.json` keeps the same list, because Patchwork reads its boards, stats and achievements from it. It is uploaded as an SDK bundle (`pnpm sdk-bundle`).

Manifest:

```json
{
  "version": 1,
  "features": ["saves", "leaderboards", "achievements", "stats", "support", "friends", "dm", "invites", "multiplayer", "direct"],
  "settings": [
    { "key": "defaultAlgorithm", "label": "Default algorithm", "type": "select", "default": "aes_gcm", "group": "Encryption",
      "options": [
        { "value": "aes_gcm", "label": "AES-GCM" },
        { "value": "aes_cbc", "label": "AES-CBC" },
        { "value": "xchacha", "label": "XChaCha20-Poly1305" },
        { "value": "rsa_hybrid", "label": "RSA Hybrid" }
      ] },
    { "key": "pbkdf2Iterations", "label": "PBKDF2 iterations", "type": "integer", "default": 200000, "min": 100000, "max": 2000000, "step": 50000, "group": "Encryption" },
    { "key": "totpDefaultPeriod", "label": "Default TOTP period", "type": "select", "default": "30", "group": "TOTP",
      "options": [ { "value": "30", "label": "30 seconds" }, { "value": "60", "label": "60 seconds" } ] },
    { "key": "totpDefaultDigits", "label": "Default TOTP digits", "type": "select", "default": "6", "group": "TOTP",
      "options": [ { "value": "6", "label": "6" }, { "value": "8", "label": "8" } ] },
    { "key": "passwordDefaultLength", "label": "Default password length", "type": "integer", "default": 20, "min": 8, "max": 128, "group": "Passwords" },
    { "key": "argon2MemoryMiB", "label": "Profile KDF memory (MiB)", "type": "integer", "default": 64, "min": 16, "max": 256, "group": "Accounts" },
    { "key": "autoLockMinutesDefault", "label": "Default auto-lock (minutes)", "type": "integer", "default": 10, "min": 1, "max": 120, "group": "Accounts" },
    { "key": "historyDefaultOn", "label": "Activity history on by default", "type": "boolean", "default": false, "group": "Accounts" },
    { "key": "chatShareEnabled", "label": "Enable Secure Chat Share", "type": "boolean", "default": true, "group": "Chat Share" },
    { "key": "chatMaxChunks", "label": "Max chat messages per encrypted text", "type": "integer", "default": 8, "min": 1, "max": 20, "group": "Chat Share" },
    { "key": "liveTransferMaxMB", "label": "Max live file transfer (MB)", "type": "integer", "default": 100, "min": 1, "max": 500, "group": "Chat Share" },
    { "key": "enablePacman", "label": "Enable the arcade (Bit Heist)", "type": "boolean", "default": true, "group": "Arcade" },
    { "key": "accent", "label": "Accent colour", "type": "color", "default": "#ffd400", "group": "Theme" }
  ]
}
```

Leaderboards, stats and achievements are defined in the same file, in the format from the SDK docs' "Leaderboards, stats and achievements" section. The app reads these values at boot and on `pw.settings.onChange`. Unframed, it uses the same defaults compiled in.

## 9. Architecture

**React front end over a Rust/WASM core.** Every key, password and plaintext is handled in Rust. React only receives what it has to display. The crypto runs in a **web worker**, so Argon2id, RSA keygen and file encryption never freeze the UI.

```
PacCrypt/
├── Cargo.toml                      # workspace
├── crates/
│   ├── paccrypt-core/              # pure Rust, no web deps, fully unit-tested
│   │   ├── src/{aes_gcm,aes_cbc,xchacha,rsa_hybrid,kdf,totp,vault,password}.rs
│   │   ├── src/account/{keyring,keys,slots,sync,merge,backup,device}.rs   # profile and saves (§5)
│   │   ├── src/pacshare/{envelope,link,release,otp}.rs                     # PacShare + direct play (§7)
│   │   ├── src/chat/{identity,keycard,envelope,chunk,stream}.rs           # Secure Chat Share (§6)
│   │   └── tests/known_vectors.rs  # fixed ciphertext that must always open
│   └── paccrypt-wasm/              # wasm-bindgen bindings over paccrypt-core (built with wasm-pack --target web)
│       └── src/lib.rs              # small, typed API: opaque handles for keys, no raw key bytes cross into JS
│   └── paccrypt-server/            # axum + PostgreSQL: accounts, vault slots, shares, chat, API, admin (§13)
├── packages/client/                # the on-device library for official apps (WASM + TypeScript)
├── docs/api/openapi.yaml           # the API contract, checked against the server's routes by a unit test
├── web/                            # React 18 + TypeScript + Vite; separate pages for admin and app approval
│   ├── index.html
│   ├── vite.config.ts              # base './', sourcemap: false, wasm as asset
│   ├── src/
│   │   ├── app/                    # shell, tabs or dock, lock screen, guest and direct-play pickup modes
│   │   ├── features/{encrypt,files,vault,totp,share,pacshare,chat,profile,arcade}/
│   │   ├── crypto/                 # worker.ts (loads paccrypt-wasm) + client.ts (Comlink-style typed RPC)
│   │   ├── patchwork/              # typed TS wrapper over window.Patchwork, with error-code mapping and unframed fallback
│   │   ├── state/                  # Zustand stores (no secrets in persisted state)
│   │   └── theme/                  # Arcade Pocket design tokens, <PixelText>, motion settings (from mock 7)
│   ├── public/                     # bundled icons (the game's sprites and sounds are drawn and synthesized in code)
│   └── dev/__pw/sdk/v1/patchwork.js  # local SDK copy for `vite dev` only, never in dist
├── web/patchwork.json              # manifest (copied into dist/)
├── mockups/                        # mock 7, Arcade Pocket: the chosen design reference
└── .gitea/workflows/build-web-zip.yml
```

**Design direction: Arcade Pocket ([mock 7](mockups/mock-7-arcade-pocket.html)).** Mock 7 is the reference for the UI. It puts the Neo-Arcade look on the mobile-first Pocket layout. Build to match it, and treat the mock as the visual spec.

- **Layout:**
  - The lock screen comes first, then the Home, Vault, Share, Tools and Me tabs.
  - **Phones:** a bottom tab bar.
  - **1120px and up:** a floating dock and three columns: quick codes, contacts and notes on the left, the app in the centre, and profile, auto-lock, sync, waiting shares and achievements on the right.
  - **Header:** at 1120px and up it holds only the logo, the bug button and the settings button, because the profile card shows the player, the sync status and one padlock button: open while unlocked, closed under the pointer, and it locks when pressed. Below that, the lock button and the player and sync chips are in the header (`app/useWide.ts`).
  - **Settings** (`features/settings/`) is its own page, opened from the header or from Me, with one tab per section: Account, General, Security, Data, API keys (PacCrypt accounts only) and Privacy. Me keeps the nickname, avatar and activity log. The dock stays at five tabs and marks Me.
  - Keyboard: keys 1–5 switch tabs, and Esc three times locks.
  - **Icons:** anything with an icon in the navigation or header uses that line icon everywhere (`LINE` in `components/Pix.tsx`). Everything else is pixel art.
  - **One of each:** settings buttons, value and secret rows, live codes and QR codes are each one shared component (`components/SettingsButton.tsx`, `SecretRow.tsx`, `LiveCode.tsx`, `features/vault/Qr.tsx`), so they look the same everywhere.
  - **QR codes** are neon on dark. Some older cameras only read dark on light, so pressing a code swaps its colours.
  - **Easter egg:** a click on the skull logo makes it look around and shake, harder each time. The fifth quick click pops the lock open while the name scrambles and decrypts (`Mascot.tsx`). Reduced motion gets only the message.
- **Tokens:** these are the `theme/` defaults, copied from the mock's `:root`.

  | Token | Value |
  |---|---|
  | Background, background 2, panel | `#05060f`, `#0a0d22`, `#0d1130` |
  | Lines | `#1d2a6b`, `#141c4d` |
  | Accents | yellow `#ffd400` (primary), cyan `#22f3ff`, magenta `#ff3ea5`, orange `#ff9a3c`, red `#ff4d5e`, green `#39ff88` |
  | Text, muted, dim | `#e8ecff`, `#aab3e0`, `#7f8bc4` |
  | Radii | 20, 14, 10 px |
  | Easing | spring `cubic-bezier(.34,1.56,.64,1)`, in-out `cubic-bezier(.65,0,.35,1)` |
  | Monospace font | `ui-monospace, "SF Mono", Menlo, Consolas, monospace` |

- **Surfaces and type:**
  - Surfaces are dark, slightly see-through panels with neon edges over a faint maze grid, with a neon glow and scanlines behind. The background stands still and nothing blurs what is behind it: both would make the browser redraw every card on every frame.
  - Display text uses a **5×7 pixel font** drawn as SVG: the logo, section titles, TOTP codes and release codes. This is a `<PixelText>` component covering A–Z and 0–9. It is not a font file, so nothing needs licensing or loading.
  - The mascot is a padlock that is also a skull (`art/pixels.py`), with keys, bits and glitches as the motifs. Nothing borrows from Pac-Man: no wedge, ghosts or power pellets. A TOTP countdown is a key eating bits.
- **Motion:** every animated effect turns off under `prefers-reduced-motion`. Endless animations may only move `transform`, `opacity` or `offset-distance`, and state changes take 0.2 s at most (`web/e2e/speed.spec.ts` checks the first).
- **Reverse UI component map.** The mock re-implements these 21 components and tags each one with `data-rui`. All 21 are in the local `reverse-ui` copy.

  | Area | Components |
  |---|---|
  | Lock screen | GlowingOrb (behind the avatar), MultifactorAuthentication (PIN boxes), FingerprintScan (hold-to-unlock on a trusted device), BarsLoader (Argon2id progress) |
  | Shell | ShinyText (logo), CloudSyncing (sync status), NavigationIndicator (dock and tab bar), SMSAlert (toasts), GradientBadge |
  | Tools (password generator first) | ShinyButton, RandomSequence (cipher stream behind Encrypt), TextScrambleEffect (encrypt and decrypt output, password generator) |
  | Vault | StackedCards (swipeable TOTP cards) |
  | Share | Radar (friends online), RainbowShineButton (create share), TimelineProgress and InteractiveEnvelope (recipient pickup) |
  | Me and achievements | OrbitRings (key hierarchy and save slots), LogsExplorer (private activity log), AwardBadge, CoolBadge |

**Front-end stack:**
- React 18.3 (Reverse UI is built against it), TypeScript, Vite.
- Reverse UI components, with `framer-motion`, `@emotion/react`, `@emotion/styled` and `@mui/system`. The local copy uses the Emotion variant.
- Zustand for state. Vitest and React Testing Library for unit tests, Playwright for end-to-end tests.

**Front-end rules:**
- **No URL router.** Tabs are app state. On load the app reads a `#ps1.…` PacShare fragment once, then removes it from the address bar with `history.replaceState`, so the payload doesn't stay in history.
- Decrypted text is always rendered as text (no `dangerouslySetInnerHTML`).
- Every action uses `onClick` or `onKeyDown`, never `<form onSubmit>`, because forms don't submit in the Patchwork sandbox.

**Reverse UI in a public repo:** the license covers commercial use but doesn't clearly allow publishing the **source**, and this repo is mirrored publicly. So:
- Reverse UI stays in the **private** `TySS-Dev/reverse-ui` repo. It is consumed as a workspace package (`@reverse-ui/react`) that CI checks out with a read-only token. Its source is never committed here.
- `web/src/components/rui/` holds only thin wrappers and re-exports. Local dev needs the private repo checked out next to `web/`.
- Production builds ship **compiled, minified** components with **no sourcemaps**. That is distribution inside a commercial app, which the license allows.
- Newer components on the site (Dock, Liquid Glass, Radial Menu, Exclusion Tabs, Retro Matrix) need the private repo updated first.

Candidate crates (RustCrypto first):
- Ciphers: `aes-gcm`, `aes` + `cbc`, `hmac`, `sha1`/`sha2`, `chacha20poly1305` (XChaCha), `rsa`.
- Key derivation: `pbkdf2` (text and AES-CBC files), `hkdf`, `argon2` (profile and vault KDF).
- Serialisation: `ciborium` (CBOR), `serde`, `serde-wasm-bindgen`.
- Chat identity: `x25519-dalek`, `ed25519-dalek`; `miniz_oxide` for deflate.
- Utilities: `rand` + `getrandom` (feature `js`), `base64`, `data-encoding` (base32, Crockford), `qrcode`, `zeroize`.
- Bindings: `wasm-bindgen`, `js-sys`, `wasm-bindgen-test`.

## 10. CI: smoke checks only

`.gitea/workflows/smoke.yml` runs on pushes to `main`, pull requests and by hand. It builds the server, WASM and web app, runs the dist guards, starts PostgreSQL, and runs the two smoke suites: one without a server and one against the real one. Nothing is published, and there is no `web.zip` any more.

The full suites (listed in CLAUDE.md) are run by hand before a release. `pnpm guard` fails the build on an external URL other than Patchwork's SDK, `<form>`, dialogs, `window.open`, `eval`, a source map, the dev SDK mock, or a bundle over 3 MB gzipped.

## 11. Risks and open questions

- **Running a server:** its owner must update it, back up the database, the share files and `PACCRYPT_SECRET`, and keep HTTPS working. Losing the secret locks every account out of signing in.
- **The web app comes from the server.** Whoever controls it could serve a changed app that steals passwords. That is true of every web app, and it is why the extension and the phone app, which ship their own code, matter.
- **Accounts are for one server.** There is no federation: people on two PacCrypt servers can use PacShare but not chat.
- **Usernames can't change** in this version, because chat signatures include them.
- **A Patchwork username that changes** breaks the link, since Patchwork gives no permanent id. The user links again.

The points below are from the Patchwork-hosted version. Those about its frame and scanner no longer apply.


- **Scanner flags:** "password fields" are flagged for review, and community builds that capture passwords are declined automatically. PacCrypt needs password inputs by design, so it ships as a **studio** game and the reviewer is given a note. UI wording must avoid anything like "log in" or "verify your account".
- **Downloads in the sandboxed frame:** the frame's allow-list does not mention downloads. Test early whether `blob:` download links work for encrypted files and `.pacshare` packages. Possible fallbacks:
  - copy as base64
  - a studio sandbox exception
  - a hand-off through a `pw.saves` slot
- **Clipboard access is flagged:** it is needed for copying codes and passwords. Explain it in the review note.
- **Save limits:** the default is 3 slots × 1 MB and 30 writes per minute. Ask a dev for **8 slots × 2 MB** (§5.4). Use compact serialisation (CBOR + compression before encryption).
- **Profile key strength:** the account fields are public, so the passphrase or PIN is the real secret against a Patchwork-side leak. Enforce a strength meter, Argon2id with 64 MiB (a browser slowed down about 15 times unlocks in 3.4 s), and a PIN attempt limit.
- **Account deletion and transfer:** if the Patchwork account is deleted, its saves go with it. The encrypted `.pacbackup` and the recovery code are the only way out, so onboarding must push users to make them.
- **E2EE in Patchwork chat:**
  - Confirm with Patchwork that encrypted payloads in DMs are allowed, since moderators can't read them, and that the social features (`friends`, `dm`, `invites`, `multiplayer`) will be turned on for PacCrypt.
  - Ask whether a `pw.chat.share` card type for app payloads, or a higher character limit, is possible. Either would make messages friendlier than raw `PCMSG1…` lines in the dock.
- **PacShare without a server:** the **release code** (default) is enforced cryptographically. The optional **authenticator code** is only checked in the browser, so label it that way (§7.2). Expiry is advisory, revoke works only before the code is released, and there is no one-time download.
- **Release code availability:** the recipient depends on the sender being reachable. If the sender loses their vault (passphrase and recovery code both gone), unreleased shares can never be opened. Say so when creating a share.
- **PacShare link size:** URLs carrying ~6 KB of fragment are fine in browsers, but some chat apps and email clients cut long links. Offer **Copy link**, a **QR** (small items only) and **Download .pacshare** side by side.
- **Direct play availability:** studio (open-tier) games have it. Confirm that `direct` is listed and that the public address is stable, because shared links depend on it. If the slug or domain changes, old links break, though `.pacshare` files keep working.
- **Chat rate limits:** 6 messages per 12 s means an 8-chunk text takes about 16 s to send. Show a progress indicator and keep the queue going across reloads.
- **Reverse UI licensing:** confirm with Reverse UI (Maji Labs) that shipping compiled components in a publicly downloadable build is covered, and that keeping the source in a private repo is enough. Until then, never commit `reverse-ui/` or sourcemaps.
- **Two runtimes:** React plus Framer Motion plus WASM makes a heavier bundle than a pure-Rust UI. Code-split per tab, lazy-load the arcade game and the heavy effects, honour `prefers-reduced-motion`, and keep the bundle budget in CI.
- **Secrets crossing into JS:** keep keys inside WASM behind opaque handles. JS strings can't be zeroized, so passphrases are handed to WASM straight away and the input fields are cleared.
- **Master passphrase recovery:** there is none by design. The UI must say so clearly and offer an encrypted export.

## 12. Milestones

The detailed, phased checklist, including the outside blockers, is in [CHECKLIST.md](CHECKLIST.md).

- [ ] **M0: Scaffold.** Cargo workspace (`paccrypt-core`, `paccrypt-wasm`), React + Vite app loading WASM in a worker, private `reverse-ui` wiring, `patchwork.json`, and a working Gitea Action that produces `web.zip` with all guards.
- [ ] **M1: Core crypto.** Port the four engines and PBKDF2 to `paccrypt-core`, and pass the fixed test vectors.
- [ ] **M2: UI shell and SDK wrapper.** The Arcade Pocket layout from [mock 7](mockups/mock-7-arcade-pocket.html) with its 21 Reverse UI components (§9), the typed `web/src/patchwork/` wrapper, the framed/unframed fallback and the player chip.
- [ ] **M3: Accounts and profile.** Key hierarchy (AK + Argon2id + binding, DK, sub-keys), the 8-slot layout and save schema, unlock, quick unlock, recovery code, devices, sync and merge, guest mode and upgrade, backup and restore, personal home.
- [ ] **M3b: TOTP and vault.** TOTP engine checked against RFC 6238 test vectors, account list, QR generation, saved logins, secure notes.
- [ ] **M4: Files and PacShare.** Worker-based file crypto, bulk mode, the `.pacshare` envelope (pickup and encryption passwords, release code, optional authenticator code, expiry), **My shares**, `#ps1` links and QR, **direct-play pickup mode** for signed-out visitors, and the download-path decision for the framed app.
- [ ] **M5: Secure Chat Share.** Identity keys in the vault, key cards and contacts with safety numbers, the chunked text envelope, the inbox, inline files, live transfer over `pw.mp` with invites, and recipient-targeted `.pacmsg` packages. Includes cross-device tests with two accounts.
- [ ] **M6: Arcade.** Bit Heist (canvas, original maze and sprites), the `pacman-high-score` board (id kept), achievements and stats.
- [ ] **M7: Ship.** Support button, accessibility and mobile pass, review notes, Patchwork submission.
- [x] **M8: Self-hosted (2.0).** Everything in §13, chat on two networks, and WCAG 2.2 AA work.

## 13. The server, accounts and API

### 13.1 Principles

- The server holds **ciphertext and proofs**. It never receives a master password, a vault key or a recovery code. `web/e2e-server/privacy.spec.ts` uses the real app, then searches every request, the database, the share files and the log for them.
- **Official apps encrypt on the device.** Only API keys can use the encrypt and decrypt calls, where the server sees the content in memory.
- It logs no bodies, passwords, tokens or email addresses.

### 13.2 Accounts

| | Patchwork profile (§5) | PacCrypt account |
|---|---|---|
| Binding | `username`, `memberSince` | `pc:<random 128-bit account id>`, creation date |
| Store | `pw.saves` | `/vault/{slot}`, with a revision check: a stale write gets 409, and the app merges and tries again |
| Reading the keyring | The Patchwork session | A sign-in: password proof, and 2FA if it is on |

One Argon2id run (64 MiB, t=3; the app refuses less) gives `pass_key`. From it come the PMK as in §5.2, and `auth_key = HKDF(pass_key, "paccrypt/auth/v1")`, which proves the password to the server. The server keeps only a peppered Argon2id hash of it. `recovery_auth` does the same for the recovery code.

- `/auth/prelogin` gives the salt. An unknown name gets a stable made-up one.
- **A new password, a new code or a recovery is one transaction:** keyring, proofs and the end of every other session are saved together or not at all.
- **Nobody can reset a password**, admins included. An email address is optional and only gets security notices.
- Two-factor sign-in (TOTP, backup codes), a session list, and a fresh password proof for risky changes.
- The website uses an `HttpOnly`, `Secure`, `SameSite=Strict` cookie plus a required header. Apps use 15-minute tokens with single-use refresh tokens; reusing one ends the session.

### 13.3 Linking with Patchwork

One vault, whose home is the PacCrypt account. The server runs Patchwork's connect flow, learns the username and member-since date, and throws the token away. Linking starts from either side:

- **From PacCrypt:** Settings → Account, *Link a Patchwork account*.
- **From Patchwork:** Settings → Account, *Create or connect a PacCrypt account*. The vault moves: opened in WASM, saved to the account, read back and checked, and only then marked as moved in Patchwork's `staging` slot. The old copy stays until the user deletes it.

*Continue with Patchwork* then finds the linked account by name. It is a shortcut and not a proof, so the master password is always needed. Unlinking keeps the vault in PacCrypt.

### 13.4 API, official apps and PacShare hosting

The contract is [docs/api/openapi.yaml](docs/api/openapi.yaml).

- **API keys:** a user asks, saying why and for which permissions. An admin approves all or some of them. The user collects the key once. Only its hash is kept. The vault permission reaches only the owner's vault, as ciphertext.
- **Official apps** are a list the admin keeps. An app (extension, phone) signs in with the master password on the device. An integration, such as a PDF signer, sends the user to `/authorize` (authorization code with PKCE) and gets PacShare only. Both use `packages/client`.
- **Hosted shares:** the admin sets the default and longest stay, size, storage per user and download limits. A background job deletes what has ended.
- **Email:** links can go to recipients through the admin's SMTP server, never with a password or the release code. Every email has a link to stop them.
- The server offers no RSA (RUSTSEC-2023-0071).

### 13.5 Admin page

`/admin` is a separate page, in the app's design. It needs an admin account with two-factor sign-in, and asks for the password again for risky changes. It covers key requests, users, shares, settings and mail, official apps, and an audit log. Admins can suspend, sign out and delete accounts, and can't read anything encrypted. The first admin is made on the server: `paccrypt-server admin grant <username>`.
