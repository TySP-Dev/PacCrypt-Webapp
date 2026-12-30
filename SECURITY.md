# PacCrypt security

PacCrypt is a React front end over a Rust/WebAssembly core, served by its own Rust server, with Patchwork as an option. The full design is in [PLAN.md](PLAN.md): §5 covers the profile and its keys, §6 chat, §7 PacShare and §13 the server.

## Reporting a vulnerability

Open a private issue on the main repository, or use the support link of the site you use. Don't post details publicly until a fix is out.

## What PacCrypt protects, and from whom

| Who | What they get | What protects you |
|---|---|---|
| A PacCrypt server, or someone with its database | Usernames, optional email addresses, session times, sizes, who chats with whom, and ciphertext. The keyring needed to guess a password offline is in there too | Your master password. The server gets only proofs derived from it, and keeps a hash of those. Guessing costs an Argon2id run (64 MiB, t=3) each, and a minimum strength is enforced |
| Someone who takes over a PacCrypt server | The above, and they could serve a **changed web app** that steals what you type | Nothing in a web app can prevent this. The admin page can't read vaults, but whoever runs the server must be trusted to serve the real app |
| Someone who steals your Patchwork session, with a linked account | Your Patchwork name, scores and friends | Signing in to PacCrypt still needs the master password, and 2FA if it is on |
| Someone with a leaked API key | What its permissions allow, until it is revoked. From the vault, only ciphertext | Permissions, an end date, rate limits and Revoke |
| Patchwork, or someone with its database (Patchwork-only use) | Your account key (AK) and every save slot, all as ciphertext | Your passphrase. Without it, they can only guess offline against Argon2id (64 MiB, t=3), and a minimum strength is enforced |
| Someone who learns your passphrase *or* your recovery code, and has an old copy of your keyring | Everything, until you act | **Change the passphrase, make a new recovery code, or press "Revoke all".** Each of these re-keys the account: new master key, new data key and new recovery code. Old keyrings, codes and device wraps stop working |
| Someone with your unlocked device | Whatever is open | Auto-lock, panic lock (Esc three times), and keys wiped from memory on lock |
| Someone with your device, your Patchwork session and a PIN guess | The profile, if the PIN falls to an offline search | PIN unlock is labelled as a convenience for a device only you use |
| A chat or relay eavesdropper | Ciphertext and metadata (who, when, how big) | Signed, per-recipient envelopes; trust on first use with safety numbers; key-change warnings that pause sending |
| Whoever receives a PacShare link or file | Nothing, without both passwords and the release code | The release code lives only in the sender's vault, never in the link or file. The authenticator check runs in the recipient's browser only, and is labelled that way |

## Invariants

These are checked in code review, and in tests where they can be:

- Keys, passphrases and plaintext stay inside WebAssembly, behind opaque handles. Input fields are cleared once read.
- The chat identity's private keys can't be read through `reveal`, and can't be set from JavaScript.
- Every save slot is an AEAD envelope whose additional data binds the slot, username, member-since date, schema and revision.
- An imported password export is parsed in WebAssembly. JavaScript gets names and usernames for the preview, never passwords or 2FA secrets, and the staged data is wiped on cancel and on lock.
- The password generator runs in WebAssembly. Its settings are saved in the encrypted profile, but a generated password is only saved when the player saves a login, and the one on screen is dropped on lock. The finished PacShare screen keeps generated passwords in memory so they can be copied, until a new share, leaving the tab or a lock.
- By default, a PacShare's two passwords are also saved in the encrypted vault when one of them was generated. A setting makes that always or never. The vault then holds the passwords and the release code, but not the link or file itself. The saved entry is deleted when the share expires or is revoked; if PacCrypt is closed or locked at that moment, at the next unlock. JavaScript gets the saved passwords only on Show or Copy.
- Several files in one PacShare are listed in a bundle that is checked in WebAssembly: count, name lengths and sizes must add up exactly, and folder parts are removed from names.
- A secret pasted into **Quick 2FA code** goes straight to a WebAssembly handle and is never saved. The handle is dropped on Clear, on leaving Tools and on lock.
- Vault search looks at names, usernames, websites, notes and tags. It never sees passwords or 2FA secrets.
- A shared login or Wi-Fi network is built, encrypted and opened in WebAssembly. JavaScript gets a redacted view, and a password only when the player presses Show or Copy. Received entries are checked for type, fields and length, and shown as text.
- Sharing a 2FA code never sends its secret. Only the codes for the chosen period are sent, so nothing works after it ends. The same goes for a 2FA code added to a shared login, and saving that login never saves the code.
- Normal chat messages are always marked **Not encrypted**, whatever their text says. They are kept in memory only and cleared on lock. PacCrypt never sends one.
- Decrypted content is rendered as text, never as HTML, and downloads are always `application/octet-stream`.
- Argon2 parameters from untrusted headers are capped at 256 MiB and t ≤ 8.
- The server never receives a master password, a recovery code, a key or readable content from PacCrypt's own apps. `web/e2e-server/privacy.spec.ts` checks every request, the database, the share files and the log.
- The server refuses a vault section that isn't an envelope, a share that isn't in the PacShare format, and a chat line that isn't PacCrypt ciphertext.
- A changed keyring is only accepted together with new proofs, in one transaction that also ends every other session. Open chat connections and unused app approvals end with them.
- Encrypting on the server is for API keys only. A signed-in PacCrypt app is refused, so a bug in one can't quietly move encryption off the device.
- Emails never contain a password or a release code.
- Patchwork's script loads only after someone chooses Patchwork, and never on the admin or approval page.
- The build has no external URLs except Patchwork's SDK, and no `eval`, popups or source maps (`web/scripts/guard-dist.mjs`).

## Independent review (2026-12)

Before submission, a separate reviewer read the key hierarchy, the envelopes, PacShare, STREAM and the chat formats. These findings were fixed:

1. **Re-keying.** A passphrase change, a new recovery code or a revoke used to re-wrap the same master key, so an old keyring copy plus an old secret still opened everything. All three now generate a new master key, data key and recovery code. A test, `a_stolen_old_keyring_is_useless_after_rekey`, covers this.
2. **Interrupted re-keys and unreadable slots.**
   - Up to 3 previous data keys stay wrapped under the new master key, so slots that haven't been re-sealed yet still open, and are then re-sealed.
   - A slot that fails to open becomes read-only. It is never sealed over the stored copy.
3. **Resurrected deletes.** Tombstones in the `vault` and `contacts` slots are kept for good, so an old backup or a stale device can't bring back a revoked share's release code or an old contact key.
4. **Live transfer.**
   - A segment delivered twice is counted once.
   - Completion checks that every segment is present.
   - The last-segment flag comes from the signed offer, not from the relay.
   - Offer metadata (size, segment count, ids) is validated.
   - Unused transfer key handles are dropped.
   - Only the sender's signed note can cancel an offer, and only the receiver's can deny it.
5. **Chat.**
   - Chunks are reassembled per sender.
   - Older key cards replayed from history no longer raise a key-change warning.
6. **Key exposure:** the identity secrets can't be revealed to, or planted from, JavaScript.
7. **Untrusted KDF costs** are capped (see above).

## Attack tests (2026-12)

`crates/paccrypt-core/tests/attacks.rs` and `web/e2e/{cyber,security}.spec.ts` attack the formats and the running app. They are run before each release; CI runs only smoke checks. These problems were found and fixed:

1. **Outage at startup.** If Patchwork didn't answer and the device had no offline copy, PacCrypt treated the account as new. Creating a profile then would have replaced the real keyring. It now shows a retry screen, and never creates a profile over an existing keyring.
2. **Malformed `otpauth` links** could crash the parser.
3. **Share links opened while PacCrypt was running** were ignored and stayed in the address bar and history. They are now read once and removed.
4. **"Delete all data"** claimed success even when Patchwork refused. It now removes the keyring first and reports anything left behind.
5. **Copied secrets** stayed on the clipboard if another window had focus when the timer ran out. They are now cleared when PacCrypt gets focus back. If the player never returns, the browser doesn't allow it.
6. **A new chat key** wasn't sent to a friend whose own key card hadn't arrived yet, so they kept using the old key.
7. **Failed saves.** An edit whose save failed was never retried, and the status said "Synced" before a save had finished. Unsaved edits are now kept and retried, the status only says "Synced" once Patchwork has confirmed, and the lock screen says if changes couldn't be saved.
8. **Deleting items, revoking a share and making a new recovery code** took a single tap. They now need a press and hold.

## The server (2026-12)

PacCrypt 2.0 added a server. It has been tested by its authors, and **has not had an independent review**. `crates/paccrypt-server/tests` and `web/e2e-server` cover sign-up, sign-in, recovery, a password change that fails midway, tokens used twice, permissions of keys and apps, access to other people's data, limits, the vault move with a failure at each step, and the privacy check above.

How it is protected:

- Strict Content Security Policy, `HttpOnly` and `SameSite=Strict` cookies, and a header that other sites can't send.
- Rate limits per address and per account. Password hashing runs a few at a time, so it can't use up the memory.
- Two-factor secrets and the mail password are encrypted with `PACCRYPT_SECRET`, which must not be stored with the database backup.
- The container runs without root, with a read-only file system, and the database has no way out.

## Known limitations

- **An app can claim to be an official one.** A client id isn't a secret. Only type your master password into PacCrypt's own apps. Integrations never see it: they send you to PacCrypt's approval page.
- **Server-side encryption with an API key** means that server sees the text and password while it works. Use `packages/client` to avoid that.
- **A name lookup by Patchwork username** only finds an account. Someone who takes over a renamed Patchwork name can start a sign-in, but not finish it.
- **Rate limits are kept in memory**, so they start over with the server and don't add up across several servers.
- **Dependency advisories** (`cargo audit`), neither reachable here: RUSTSEC-2023-0071 (`rsa`, timing) needs an attacker who can time many decryptions, and RSA runs only on the user's device and the server doesn't offer it. RUSTSEC-2026-0620 (`curve25519-dalek`) affects an AVX-512 backend that the WebAssembly build doesn't use.
- **Rollback of a whole slot.** Someone who controls storage could serve an older envelope. The client doesn't yet keep a per-slot revision high-water mark. Deletes in `vault` and `contacts` can't come back, but other edits made since that envelope could be hidden.
- **PIN quick unlock** limits tries only in the browser, and "forget this device" is bookkeeping. Use "Revoke all" (a re-key) to shut a device out cryptographically.
- **Metadata** (who talks to whom, sizes, timing) is visible to the network that carries the chat: PacCrypt's server or Patchwork.
- **Shared entries can't be recalled.** Someone who received a login or a Wi-Fi password keeps it, so change the password if that matters. With a modified app, someone who received a timed 2FA code could read all the codes of its period at once, but none after it.
- **A Wi-Fi QR code contains the password** in plain form, as the standard requires. Anyone who can see or photograph the screen can join. It is only drawn when the player opens it.
- **Live transfers don't resume.** A dropped transfer is sent again.
