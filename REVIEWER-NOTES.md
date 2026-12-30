# PacCrypt: notes for Patchwork reviewers

PacCrypt is a privacy toolkit with a small arcade game. All cryptography runs in your browser, in a WebAssembly module inside a web worker.

**Since 2.0, PacCrypt runs at its own address** and uses Patchwork through the external SDK, from the website and from its server (native connect, only to learn which player is linking). It has its own accounts and server, which get ciphertext only. The Patchwork SDK is loaded once a visitor chooses Patchwork, and never for others.

This page explains each scanner flag you will see, what data goes where, and how to test the build in about 10 minutes.

## Scanner flags, and why each one is there

### Password fields

PacCrypt has password and secret inputs in these places:

| Where | What the password is for |
|---|---|
| Start screen, and the admin and approval pages | The master password of a **PacCrypt account**. It stays in the browser; PacCrypt's server gets a proof derived from it. |
| Lock screen (create, unlock, recovery) | The player's **PacCrypt passphrase**. It derives the key (Argon2id) that encrypts their profile. |
| Encrypt / Decrypt and Files | The password that encrypts **this text or file**. |
| Share → PacShare | The **pickup and encryption passwords** of a share. **Generate** fills them with random ones and shows them. Generated ones are also saved in the player's own encrypted vault, unless they turn that off in Settings, and deleted again when the share expires or is revoked. |
| Share → Open | The same two passwords, typed by the recipient. |
| Vault → Logins | An entry in the player's own **password vault**, stored encrypted. **Generate** fills it with a random password and shows it. |
| Vault → Wi-Fi | The password of a **Wi-Fi network** the player saves, stored encrypted. PacCrypt never connects to a network. It only shows a QR code that a phone can scan. |
| Tools → Quick 2FA code | An **authenticator secret** the player pastes to see its current code. It is never saved. |
| Settings → Data | The password of an **encrypted backup file**. |

None of these passwords is sent anywhere. None is a Patchwork password, and nothing asks for one. PacCrypt has its own sign-in, always labelled as a PacCrypt account; signing in to Patchwork happens only in Patchwork's own window. A password typed into PacCrypt goes straight to the WebAssembly worker, and the input field is cleared.

What leaves the browser is only ciphertext, in the player's own private Patchwork saves or in their PacCrypt account. Without the passphrase, it can't be read by Patchwork, by us, or by anyone else.

### Clipboard access

The **Copy** buttons (TOTP codes, saved usernames and passwords, Wi-Fi names and passwords, entries a friend shared, generated passwords, PacShare links, ciphertext) write to the clipboard.

For secrets, PacCrypt clears the clipboard after 30 seconds, and only if it still holds what PacCrypt wrote. It reads the clipboard once for that comparison. If the browser denies the read, nothing is cleared, and nothing else happens. PacCrypt never reads the clipboard at any other time.

### Importing passwords

Vault → Logins → **Import** reads a file the player exported from their old password manager. It is parsed in the browser, the player confirms what was found, and the logins are saved encrypted in their own vault. The file is never uploaded.

### Sharing passwords

**Share** on a login, a Wi-Fi network or a 2FA code sends that one entry to a friend the player picks, in an end-to-end encrypted chat message, or puts it in a PacShare protected by two passwords. Nothing is shared without the player pressing Send or Create share. A 2FA code is shared as a list of codes for a limited time, never as the secret. It can also go along with a login, in the same message or share.

### File downloads

Encrypted files, decrypted files, PacShare packages and backups are saved with a normal `<a download>` link. A share with several files has **Save all**, which starts one download per file. Downloads are always served as `application/octet-stream`, so a decrypted file is never shown inside the page.

There is no `window.open` and no popup, and the only external script is Patchwork's SDK.

## SDK features used

| Feature | Used for |
|---|---|
| `saves` | The encrypted profile, split across 8 private slots: keyring, profile, vault, notes, contacts, history, inbox, staging. Every slot is an AEAD envelope (`{v, kind, rev, nonce, ct}`), and the save schema in `patchwork.json` enforces that shape. If the game has fewer slots, the extra envelopes travel inside another slot (`packed`). |
| `leaderboards`, `achievements`, `stats` | The arcade game (Bit Heist) posts to the `open` board `pacman-high-score`. Feature milestones unlock 11 achievements. Two counters (`items_encrypted`, `totp_codes_copied`) are batched well under the rate limits. |
| `support` | "Report a bug" sends the app version and the current tab. It never sends any player data. |
| `friends`, `dm`, `invites`, `multiplayer` | **Secure Chat Share**, end-to-end encrypted sharing with friends (see below). |
| `direct` | Used by version 1.x, for PacShare pickup. Its old links need that build until they end. |

`patchwork.json` holds only tuning values. Since 2.0 the app takes its defaults from its own server instead. Settings reach every player, so **none of them is secret**.

## End-to-end encrypted chat (Secure Chat Share)

Players can send each other encrypted text and files over Patchwork chat. Here is what crosses Patchwork's chat and relay rooms:

- **Key cards** (`PCKEY1.…`): a player's public keys (X25519 for encryption, Ed25519 for signing), signed and bound to their Patchwork username. A key card is posted once per conversation.
- **Messages** (`PCMSG1.<id>.<i>/<n>.…`): ciphertext only. Each chat line stays within the 500-character limit, and sending stays within 6 messages per 12 seconds.
- **Live file transfers**: a private two-person `pw.mp` relay room carries encrypted segments of about 11 KB. The offer, including the transfer key, travels inside an encrypted chat message. Cancelling or denying a transfer sends one more encrypted chat message. The invite nudge contains no secrets.

The conversation also shows the player's **normal Patchwork messages** with that friend, read from `pw.chat.history` and `pw.chat.onMessage`. Each one is marked **Not encrypted**. They are shown as text, kept in memory only and cleared on lock. PacCrypt never sends normal messages. Messages removed by a moderator show only a notice.

What this means for moderation:

- Patchwork sees ciphertext and metadata (who talked to whom, when, and how big).
- The recipient sees the plaintext, inside PacCrypt only. If a player reports a conversation, the report contains the ciphertext lines.
- PacCrypt's makers have no access to plaintext either: Patchwork chat doesn't pass through PacCrypt's server, and there is no escrow key.

The first friends or chat call shows Patchwork's consent prompt. If the player refuses, PacCrypt explains why the feature needs it and offers "Ask again". Guests (not signed in) don't get Chat Share at all.

## How to test (about 10 minutes, as `@patchwork_tester`)

1. **Create a profile:** open the site, choose **Continue with Patchwork** and connect. Type a passphrase of four or more words, twice, then press **Create**. Note the recovery code, type its last four characters, and press **Done**.
2. **Encrypt:** on Tools → Encrypt, type some text and a password (or press **Fill** to use the generated one, after copying it from the generator above), then press **Encrypt**. Copy the ciphertext, switch to **Decrypt**, paste it, and decrypt it with the same password.
3. **Authenticator:** on Vault → Codes, press **Enter secret**, paste `JBSWY3DPEHPK3PXP` and press **Add**. A 6-digit code appears and refreshes every 30 s.
4. **Quick 2FA code:** on Tools, paste the same secret into **Quick 2FA code** and press **Get code**. It shows the same code as the vault.
5. **PacShare:** on Share → Send, open **Settings** and choose **Text**. Type some text, press **Generate** in both password fields, then **Create share**. Copy the link, the passwords and the release code from the finished screen. Open it in a private window, or with Share → Open, and enter them. "My shares" also shows the release code, and Vault → Logins has the two passwords.
6. **Lock:** press the padlock in the profile card (on small screens, at the top), or press Esc three times quickly. Unlock with the passphrase.
7. **Arcade:** on Tools → Arcade, press **Play**. Use the arrow keys, swipe, or the on-screen pad. Press **End run** to post a score.
8. **Chat Share** needs two accounts that are friends. It can be skipped in a single-account review.

## Checks we run

- `scripts/guard-dist.mjs` fails the build if any of these show up:
  - an external URL other than the Patchwork SDK
  - `<form>`
  - `alert`, `confirm`, `prompt` or `window.open`
  - `eval` or `new Function`
  - a source map
  - the dev SDK mock
  - an invalid `patchwork.json`, checked against the SDK rules
- Automated accessibility checks (axe, WCAG 2.2 A/AA) run on every tab, on phone and desktop.
- Security invariants are listed in [SECURITY.md](SECURITY.md).
