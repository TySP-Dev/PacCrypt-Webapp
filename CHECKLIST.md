# PacCrypt Checklist

The phased build checklist for PacCrypt: a React front end over a Rust/WASM core. It was hosted on Patchwork up to 1.x (Phases 0 to 9) and has its own server since 2.0 (Phase 10). The design behind each item is in [PLAN.md](PLAN.md); `§` numbers point there. Phase N maps to milestone M(N−1) in PLAN §12.

**How to use it:**
- Tick items as they land.
- A phase is finished when its **Done when** line is true, not just when every box is ticked.
- Phases can overlap. Items marked ⛔ are blocked on an outside decision (see [Blockers](#blockers-outside-confirmations)).

**Status:** 2.0.0 is built. What is left needs someone outside the code: the items marked **You:** in Phase 10.

---

## Phase 0: Planning and design

- [x] Write the plan, [PLAN.md](PLAN.md)
- [x] Write the README and SECURITY.md
- [x] Design the accounts, encrypted profile and saves (§5)
- [x] Design Secure Chat Share (§6)
- [x] Design PacShare with direct play, release code by default and an optional authenticator code (§7)
- [x] Choose the stack: React front end over a Rust/WASM core (§9)
- [x] Explore design mocks 1–6. They were removed after mock 7 was chosen
- [x] Build mock 7, Arcade Pocket (Neo-Arcade × Pocket with Reverse UI-style effects)
- [x] **Pick the design direction:** [mock 7, Arcade Pocket](mockups/mock-7-arcade-pocket.html) (PLAN §9)
- [ ] Review mock 7 in a real browser at phone and desktop widths. Headless Chromium screenshots are already done

**Done when:** ~~a design direction is chosen~~ ✅, and each blocker below has an owner.

---

## Phase 1: Scaffold and CI (M0)

- [x] Cargo workspace with `crates/paccrypt-core` and `crates/paccrypt-wasm`
- [x] `paccrypt-wasm` builds with `wasm-pack --target web` and exposes a hello-world call
- [x] `web/` app with React 18 + TypeScript + Vite (`base: './'`, `sourcemap: false`)
- [x] Crypto web worker that loads the WASM, plus a typed RPC client
- [ ] ⛔ Private `reverse-ui` wiring: workspace package, read-only CI token `REVERSE_UI_TOKEN`, no source committed. CI already checks it out when the secret exists. Until B5 is answered the app uses its own re-implementations in `web/src/components/rui/` (tagged `data-rui`)
- [x] `web/patchwork.json` with the draft features and settings (§8), plus the board, stats and 11 achievements
- [x] Local SDK at `web/dev/__pw/sdk/v1/patchwork.js`, used by `vite dev` and e2e only. It is a **mock written from the docs** (framed, unframed, signed out, direct; chat and rooms between tabs), not a copy of the real SDK
- [x] Lint, format and test tooling: `cargo fmt`, `clippy`, ESLint (sandbox rules: no `<form>`, no `alert`, no `dangerouslySetInnerHTML`), Prettier, Vitest, Playwright
- [x] Gitea Action `.gitea/workflows/build-web-zip.yml` (§10): Rust checks → wasm-pack → web build → guards → e2e → `web.zip`
- [x] CI guards (`web/scripts/guard-dist.mjs`): no `__pw/`, no `*.map`, no Reverse UI source, no absolute or external URLs, valid `patchwork.json`, bundle budget
- [ ] **You:** upload `web.zip` to Patchwork Dev Login and confirm it loads, framed and through direct play. It builds locally with `pnpm build && pnpm guard && pnpm zip`. The Gitea run has not been seen yet either

**Done when:** tagging `v0.0.1` produces a `web.zip` that runs on Patchwork.

---

## Phase 2: Core crypto (M1)

- [x] Fixed test vectors (text, files and RSA, every algorithm) that must always open: `crates/paccrypt-core/tests/vectors/known.json`
- [x] AES-GCM (`salt‖iv‖ct‖tag`, PBKDF2-SHA256 at 200k)
- [x] AES-CBC + HMAC-SHA256 (`salt‖iv‖ct‖hmac`)
- [x] XChaCha20-Poly1305 (`salt‖nonce‖ct‖tag`). Its PBKDF2 takes the password as **Latin-1** where it can, not UTF-8: existing text depends on it
- [x] RSA-4096 hybrid (OAEP + inner engine), with PEM import and export (the AES key's hex string is the inner password)
- [x] Argon2id and HKDF helpers, and `zeroize` on every key type
- [x] Password generator in Rust: sets, exclusions, entropy estimate, plus a strength meter for passphrases
- [x] `paccrypt-wasm` API with opaque key handles, so no raw key bytes reach JavaScript (`keys_clear` on lock; private PEM only through an explicit export)
- [x] File encryption streamed in chunks inside the worker: new **PCF2** format (Argon2id + chunked AEAD with counter and last-chunk flag). AES-CBC files use the simple one-piece layout

**Done when:** `cargo test` passes every fixed vector, and the web app can encrypt and decrypt text with all four algorithms.

---

## Phase 3: UI shell and Patchwork wrapper (M2)

- [x] Arcade Pocket shell from mock 7: lock screen, Home / Vault / Share / Tools / Me, bottom tab bar on phones, floating dock + 3 columns at 1120px and up
- [x] Design tokens in `web/src/theme/`: palette, radii, easing, glass, maze grid and scanlines (PLAN §9). `arcade.css` is mock 7's stylesheet; `app.css` holds the React additions
- [x] `<PixelText>` component: the 5×7 pixel font (A–Z, 0–9) drawn as SVG
- [x] Keyboard: keys 1–5 for tabs, Esc three times to lock (the command palette was removed before 1.0)
- [x] Typed `web/src/patchwork/` wrapper: `ready`, `player`, `saves`, `settings`, `support`, error-code mapping, retry with backoff for `rate_limited` and `busy`
- [x] Framed, unframed (`unavailable` → local fallback) and direct-play detection. A different account in `player.onChange` locks the app
- [x] Player chip, sync indicator, and Report a bug (`pw.support.open`)
- [x] The mock 7 component map (PLAN §9) as **our own re-implementations** in `web/src/components/rui/`, tagged `data-rui`, starting with the shell: ShinyText, CloudSyncing, NavigationIndicator, SMSAlert, GradientBadge, ShinyButton, TextScrambleEffect, RandomSequence, BarsLoader, GlowingOrb
- [ ] ⛔ Swap in the licensed `@reverse-ui/react` components where they fit (blocked on B5)
- [x] No `<form>` submits (click and Enter handlers only), no `alert`/`confirm`/`prompt`, decrypted text never rendered as HTML (enforced by ESLint)
- [x] Encrypt and Decrypt tool wired to the worker
- [x] Respect `prefers-reduced-motion`, and load each tab only when it opens

**Done when:** the shell runs framed and unframed on Patchwork, and text encryption works end to end.

---

## Phase 4: Accounts, profile and saves (M3)

- [ ] ⛔ Dev sets the game's saves to **8 slots × 2 MB** (recommended, no longer required: with fewer slots, sections share one)
- [x] Key hierarchy: account key (AK) in `keyring`, Argon2id(passphrase), bound to `username` and `memberSince`, PMK, data key (DK), per-slot sub-keys (§5.2)
- [x] Slot envelope `{ v, kind, rev, nonce, ct }`, plus the save schema in `patchwork.json`
- [x] The 8 slots: `keyring`, `profile`, `vault`, `notes`, `contacts`, `history`, `inbox`, `staging` (§5.4)
- [x] Lock screen: passphrase, auto-lock, panic lock, and lock on account switch (`player.onChange`)
- [x] Quick unlock: non-extractable device key + PIN, 5-try limit, expiry
- [x] Decide whether mock 7's **hold-to-unlock** (FingerprintScan) on a trusted device also needs the PIN, or only the device key. That is a convenience versus security trade-off
- [x] Recovery code, shown once, that resets a forgotten passphrase
- [x] Devices list, and "revoke all others" (rotates DK)
- [x] Sync: `saves.list()` polling, per-item merge with tombstones, combined writes (30 per minute), offline queue
- [x] Guest mode (local only) and "Upgrade to Patchwork account"
- [x] Encrypted `.pacbackup` export and import
- [x] Personal home: greeting, pinned tools, drafts, opt-in history
- [x] Privacy controls: history toggle, wipe this device, delete all my data

**Notes (Phase 4):**
- Hold-to-unlock **decided: it still needs the PIN.** The sandbox has no biometric API, and the device key alone would drop the "something you know" factor. Holding the FingerprintScan opens the PIN pad.
- A PIN unlock gives the data key only, not the master key. Changing the passphrase, the recovery code or the devices needs the passphrase.
- Auto-lock: the user's idle minutes, 30 s after the tab is hidden, and the panic lock (Esc three times within 1 s). Switching account locks without writing.
- The save schema in `patchwork.json` checks the `{ v, kind, rev, nonce, ct }` shape (the keyring shares `v` and `kind`).
- Downloads of `.pacbackup` may be blocked in the frame (B3). The app says where to look if nothing saves.
- The e2e tests cover two "devices" (browser contexts) merging edits, but only through the dev mock. Check on real Patchwork once the build is uploaded (**You:** Dev Login).

**Done when:** one account can create a profile on device A, unlock it on device B, edit on both, and end up with merged results. Guest mode upgrades into the account without losing data.

---

## Phase 5: TOTP and vault (M3b)

- [x] TOTP in Rust (SHA1/256/512, 6 or 8 digits, 30 or 60 s), passing the RFC 6238 test vectors
- [x] Import from a base32 secret or an `otpauth://` URI, generate a new secret, and draw its QR in-app
- [x] Account list with live codes, countdown, copy, search and labels
- [x] Saved logins (the password generator can "Save to vault")
- [x] Generate a password inside the login form, with the generator settings shared with Tools
- [x] Starred Quick codes
- [x] Import logins and 2FA codes from other apps' exports (`crates/paccrypt-core/src/import.rs`, `ImportFile.tsx`)
- [x] Secure notes and snippets
- [x] Wi-Fi networks, with a QR code to join (`wifi.rs`, `Wifi.tsx`)
- [x] RSA key management in the vault

**Notes (Phase 5):**
- Codes are computed in WASM (`vault_totp_codes`). TOTP secrets and private keys reach JS only when the user asks to see a QR, reveal a password or copy one.
- The RFC 6238 vectors (SHA1/256/512) pass in `cargo test`. The e2e tests check the codes against an independent Node implementation.
- If a code has 3 s or less left, copying it copies the next one. The clipboard clears after 30 s.
- **You:** import a real export from the password managers you use. The tests use hand-written samples of each format.
- **You:** check one real account against your phone's authenticator app once the build is on Patchwork.

**Done when:** codes match a reference authenticator, and the vault syncs across two devices.

---

## Phase 6: Files and PacShare (M4)

- [ ] ⛔ Find out whether file downloads work inside the sandboxed player frame, and choose a fallback if they don't
- [x] Single and bulk file encryption in the worker, with progress
- [x] `.pacshare` envelope: metadata under the pickup password, payload under the encryption password + release code (§7.2)
- [x] Release code: 50-bit Crockford base32, stored only in the sender's `vault`, revocable
- [x] Optional authenticator code (browser-checked, labelled as such)
- [x] Expiry and note fields
- [x] Output as a `#ps1` link (≤ ~6 KB, payload in the URL fragment), a QR, or a `.pacshare` file
- [x] **My shares**: show release code, live authenticator code, mark released, revoke (extend was dropped: the expiry is sealed in the sent share)
- [ ] ⛔ `direct` feature turned on, with a stable public address
- [x] **Direct-play pickup mode** for signed-out visitors: link or file → pickup password → release code → encryption password → download
- [x] Remove the `#ps1` fragment from history after reading it
- [x] Warn senders that unreleased shares are lost if their vault is lost

**Notes (Phase 6):**
- Downloads (⛔ above): the app uses normal `<a download>` saves. Every place that saves a file says what to do if nothing appears ("open PacCrypt with Direct play"). In direct play PacCrypt is the top-level page, so pickup downloads work. **You:** try a save inside the real player frame.
- Format `PSv2`: Argon2id (the profile KDF setting) for the metadata, both payload key halves, HKDF with info `paccrypt/pacshare/v2‖shareID`, and XChaCha20 STREAM with the whole header as AAD. Text is deflated first. Shares are capped at 256 MB.
- Links are `<origin>/#ps1.<base64url>` when the fragment is 6 KB or less, otherwise a `.pacshare` file. A QR is offered for links under 1,500 characters.
- Any `#ps1.` link is read at startup and removed with `history.replaceState`, before React renders. A signed-in player sees the share first, then "Continue to PacCrypt".
- Expiry is checked by PacCrypt when a share is opened (soft, as PLAN §7.6 says).
- "Save all" saves the files one by one. There is no .zip yet, so as not to add a zip dependency.

**Done when:** someone without a Patchwork account can open a share in a normal browser, and a revoked share can't be opened.

---

## Phase 7: Secure Chat Share (M5)

- [ ] ⛔ `friends`, `dm`, `invites` and `multiplayer` turned on, and Patchwork confirms E2EE messages are within policy
- [x] Identity keys (X25519 + Ed25519) generated per account and stored in the vault (`crates/paccrypt-core/src/chat.rs`, `crates/paccrypt-wasm/src/chat.rs`). Two devices that each made one settle on the oldest
- [x] Key cards (`PCKEY1`, signed and bound to the username), contacts with trust on first use, safety numbers (12×5 digits), key-change warnings that pause sending, rotation (hold for a new chat key)
- [x] Text envelope with per-recipient wrapped keys (including self), signatures and usernames bound into the AAD (§6.3)
- [x] Chunking (`PCMSG1`, up to `chatMaxChunks`) and a send queue that respects 6 messages per 12 s
- [x] Inbox: `onMessage` and `history`, reassembly, de-duplication, signature checks; "Keep" re-encrypts into the `inbox` slot
- [x] Inline small files (too big for `chatMaxChunks` → offered as a live transfer)
- [x] Live transfer: private `pw.mp` relay room, encrypted offer (in chat, plus an `invites` nudge), chunked stream with acknowledgements. Accept, Deny, Cancel and the progress bar are in the chat message itself. **Resume is not built:** a dropped transfer is sent again (PLAN §6.4)
- [x] Recipient-targeted package for recipients who are offline: `.pacmsg` (text), opened from Share → Open
- [x] Consent prompt handling (`refused` → explain and "Ask again")
- [ ] Test with two accounts on two devices. Done in the dev mock (`e2e/chat.spec.ts`: two personas, key exchange, text, safety numbers, live transfer, key change, refused consent). **You:** repeat on real Patchwork with two accounts, including a 50 MB transfer

**Done when:** two players can exchange encrypted text and a 50 MB file, and a key change triggers the warning.

---

## Phase 8: Arcade (M6)

- [x] Arcade game on canvas with bundled assets: **Bit Heist**, an original maze-chase game (own maze, sprites drawn in code, synthesized sound). Lazy-loaded; keyboard, swipe and on-screen pad; pauses when hidden or locked
- [x] `pacman-high-score` leaderboard (`open` board; id kept, shown as "Bit Heist high score")
- [x] Achievements (11, see PLAN §4) and stats (`items_encrypted`, `totp_codes_copied`). `pacman-1000` is the board's score trigger and `completionist` is the platform's `all` event
- [x] `enablePacman` setting respected

**Done when:** scores post to the leaderboard and achievements unlock on the live build. **You:** confirm on the live build (dev mock: `e2e/arcade.spec.ts`).

---

## Phase 9: Ship (M7)

- [x] Accessibility pass: keyboard, screen reader, contrast, reduced motion. `e2e/a11y.spec.ts` runs axe (WCAG 2.1 A/AA) on every tab, the create, unlock and lock screens and guest mode, on phone and desktop. Fixes: the strength meter role, a focusable Patchwork strip, and the game's focus ring. **You:** a manual pass with VoiceOver or TalkBack
- [x] Mobile and low-end device pass. The phone layout is covered by every e2e test (Pixel 7). Unlocking at the default 64 MiB was timed with the page and its crypto worker held to a fraction of the processor: 0.3 s at full speed, 2.6 s about 10 times slower, 3.4 s about 15 times slower, 5.4 to 5.9 s about 24 times slower. The limit was 5 s, so `argon2MemoryMiB` stays at 64. This is a simulation, not a real phone
- [x] Security review of the key handling, envelopes and the PacShare and chat formats. An independent review found 9 issues; the fixes are listed in [SECURITY.md](SECURITY.md). Re-keying on passphrase change, new code and revoke; previous DKs kept for interrupted re-keys; read-only unreadable slots; permanent vault and contacts tombstones; the transfer race; offer validation; replayed key cards; reveal and put guards; KDF caps. Still open: a per-slot rollback high-water mark
- [x] Smoke, feature, cyber, security and UI audit suites (`web/e2e/{smoke-all,features,cyber,security,ui-audit}.spec.ts`, `crates/paccrypt-core/tests/attacks.rs`). The bugs they found are fixed; the security ones are listed in [SECURITY.md](SECURITY.md)
- [x] Polish before 1.0: uniform header buttons, new share icon, generator first in Tools with **Fill**, generator in the login form, starred Quick codes, the skull easter egg (`web/e2e/polish.spec.ts`)
- [x] Review round before 1.0 (`web/e2e/round.spec.ts`): one search for the whole vault, the generator beside PacShare's passwords, one-off 2FA codes in Tools, normal messages in the chat marked as not encrypted, lock and sync in the profile card on wide screens, one icon per thing, a new easter egg, no command palette
- [x] Second review round before 1.0 (`web/e2e/share-items.spec.ts`): one PacShare settings panel, the finished share screen, neon QR codes, Wi-Fi networks, sharing vault entries and timed 2FA codes (also together with a login) by chat or PacShare, a chat panel of one size, the padlock in the profile card
- [x] Third review round before 1.0 (`web/e2e/pickup.spec.ts`): a clear list of chosen files with Remove, up to 100 files in one PacShare, a share's passwords saved as a login, the pickup page in the app's own look with the easter egg, Bit Heist filling its card at every window size, 2FA codes chosen on cards with a search instead of a drop-down
- [x] Speed round before 1.0 (`web/e2e/speed.spec.ts`): saves fetched together while the passphrase is checked, a still background, no layout work while idle, long lists drawn only where they are looked at, past shares behind a button
- [x] A share's saved passwords are deleted when it expires or is revoked (`drop_ended_passwords`, `web/src/features/share/ended.ts`)
- [x] **You:** look through the whole app. Now v1.0.0: the beta label and note are gone, and the workflow publishes a full release for a version without `-beta`
- [x] Reviewer notes for Patchwork: password fields, clipboard use, E2EE chat ([REVIEWER-NOTES.md](REVIEWER-NOTES.md)). The dist guard now fails on `alert`/`confirm`/`prompt`/`window.open`/`eval`/`new Function`/`document.cookie`
- [x] Final `patchwork.json` with settings, boards, achievements and save schema, validated against the SDK 2.7 rules by `web/scripts/manifest.mjs` on every build
- [x] **You:** submit to Patchwork (upload `web.zip` in Dev Login, pick the SDK features, attach REVIEWER-NOTES.md), then publish
- [ ] **You:** choose a license. The repo has none, and the crates declare none

**Done when:** PacCrypt is live on Patchwork.

## Phase 10: Self-hosted (M8, PLAN §13)

- [x] Server: Rust and PostgreSQL, migrations, Docker Compose with HTTPS, `smoke.yml` instead of `web.zip`
- [x] PacCrypt accounts: sign-up, sign-in, recovery, atomic re-key, sessions, two-factor, optional email
- [x] Patchwork through the external SDK 2.8, linking both ways, and the vault move with a failure tested at every step
- [x] Hosted PacShares with admin limits, and links by email without passwords
- [x] API keys (request, approve, collect, revoke), the encrypt, decrypt and PacShare API, official apps, the approval page, `packages/client`, [openapi.yaml](docs/api/openapi.yaml)
- [x] Admin page
- [x] Chat between PacCrypt accounts, with live transfers. Patchwork chat stays separate
- [x] Accessibility (WCAG 2.2 AA): skip link, focus follows the tab, arrow keys, press twice instead of holding, a warning before auto-lock, number keys can be turned off, 320 px width, a statement page. Axe covers every page
- [x] Settings page for users, and one look on every new screen: the layout and wording audit (`web/e2e/audit.ts`) runs on the account, chat, admin and public pages too
- [x] Privacy test: nothing readable is sent to or kept by the server
- [ ] **You:** Dev Login → Use outside the launcher: add the site's address, turn on **native apps** too, and upload `sdk-bundle.zip` (`pnpm sdk-bundle`)
- [ ] **You:** choose the domain, fill in `.env`, start it, and make the first admin (README)
- [ ] **You:** set up SMTP in the admin page and send the test email, if you want email
- [ ] **You:** one check against the real Patchwork: sign in, link, move a vault, chat. The tests use a stand-in
- [ ] **You:** keep the old Patchwork build up until its share links have ended, and ask guests there to export a backup. Browsers keep their data per address, so it can't be moved for them
- [ ] **You:** a pass with a screen reader (VoiceOver, NVDA or TalkBack). Automatic checks can't prove ADA compliance
- [ ] An independent security review of the server
- [ ] Later: the browser extension and the phone app, on `packages/client`

**Done when:** the site is live and the live Patchwork check has passed.

---

## Blockers (outside confirmations)

| # | Needs | From | Blocks |
|---|---|---|---|
| B1 | Saves set to **8 slots × 2 MB** | Patchwork dev settings | Phase 4 |
| B2 | `direct` feature on, with a stable public address | Patchwork | Phase 6 |
| B3 | Whether downloads work in the sandboxed player frame | Patchwork / testing | Phase 6 |
| B4 | `friends`, `dm`, `invites`, `multiplayer` turned on, and E2EE chat allowed by policy | Patchwork | Phase 7 |
| B5 | Shipping compiled Reverse UI in a public build is allowed, and keeping the source in a private repo is enough | Reverse UI (Maji Labs) | Phase 1 |
| B6 | Reviewer acceptance of password fields and clipboard use | Patchwork review | Phase 9 |
