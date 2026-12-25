# CLAUDE.md

Guidance for Claude Code in this repo. Keep it short and current: when a phase lands, update the **Current state** and **Commands** sections.

## What this is

PacCrypt encrypts text and files, generates passwords and TOTP codes, and shares files securely. Its arcade game, Bit Heist, is an original maze-chase game (don't copy Pac-Man's maze, characters or art: Pac-Man isn't public domain, so no yellow wedge, ghosts or power pellets anywhere).

It is a **React front end over a Rust core compiled to WebAssembly**, running entirely inside **Patchwork Studios** as a hosted app. There is no server, API or admin panel. Patchwork's SDK provides accounts, cloud saves, chat, leaderboards and achievements.

## Current state (update as phases land)

- **Phases 0–8 are done, and Phase 9 is done apart from the steps outside the code:** plan and scaffold, core crypto with fixed vectors, the Arcade Pocket shell, and the encrypted profile (keyring, slot envelopes, sync, lock screen, PIN quick unlock, recovery, backup, guest mode), the vault (TOTP, logins, Wi-Fi, notes, RSA keys), and files plus PacShare (`crates/paccrypt-core/src/pacshare.rs`, pickup mode in `web/src/features/share/`), and Secure Chat Share (`crates/paccrypt-core/src/chat.rs`, `web/src/features/share/chat/`: key cards, TOFU contacts, chunked envelopes, live transfer over `pw.mp`), and the arcade (`web/src/features/arcade/`: Bit Heist, posting to the `pacman-high-score` board).
- The profile lives in WASM (`crates/paccrypt-wasm/src/account.rs`). JS drives it through `web/src/account/profile.ts`, which only moves ciphertext and redacted views. Read secret fields with `reveal`.
- One password generator (`web/src/features/passwords/generator.ts`) serves Tools, the **Fill** buttons, the login and Wi-Fi forms and PacShare's passwords (the forms through `PasswordField.tsx`). Its options are the profile field `passwordOptions`; starred Quick codes are the profile field `quickCodes` (`features/vault/favourites.ts`). The skull logo's easter egg is `web/src/app/Mascot.tsx`. Sharing vault entries: `item.rs` and `timed.rs` in the core (the 2FA secret is never sent, only codes), `features/vault/ShareItem.tsx`, `features/share/ItemCard.tsx`. PacShare's choices are the profile field `pacshareOptions`. Several files travel as one bundle (`bundle.rs`, kind `files`); one file stays kind `file`. A share's passwords are saved as a login with `source: 'pacshare'` and `pickupPassword`, and deleted when the share expires or is revoked (the rule is in Rust, `features/share/ended.ts` times it). Use the shared parts (`SettingsButton`, `SecretRow`/`ValueRow`, `LiveCode`, `Qr`, `FileDrop`, `FileRow`, `ReadyHead`, `AppBrand`), never a one-off. Vault search (`features/vault/search.ts`) covers every pane, and never passwords or secrets. The one-off code in Tools (`QuickCode.tsx`) keeps its secret in a WASM handle and saves nothing.
- The lock button, sync chip and player chip are in the header below 1120px and in the profile card (the lock is its padlock) from there up (`app/useWide.ts`), so each id exists once. Chat also shows normal Patchwork messages, always marked **Not encrypted**; PacCrypt never sends one.
- Re-keying (passphrase change, new recovery code, revoke) makes a new MK, DK and recovery code. Earlier DKs are kept in `prev_dk`. Unreadable slots are read-only in JS (`blocked` in `profile.ts`). See SECURITY.md for the review and its open items.
- Progress is tracked in [CHECKLIST.md](CHECKLIST.md). Items marked **You:** or ⛔ need someone outside the code (Patchwork Dev Login, blockers B1–B6).
- **Design direction: mock 7, Arcade Pocket** (`mockups/mock-7-arcade-pocket.html`). It is the visual spec for the UI. Tokens and the 21-component Reverse UI map are in PLAN §9.

## Source-of-truth docs (read before changing behaviour)

| File | Use |
|---|---|
| [PLAN.md](PLAN.md) | The design. `§` numbers are referenced everywhere: §5 accounts and profile, §6 Secure Chat Share, §7 PacShare + direct play, §8 `patchwork.json`, §9 architecture, §10 CI, §11 risks |
| [CHECKLIST.md](CHECKLIST.md) | Phased build checklist (Phase N = milestone M(N−1)) and the outside blockers B1–B6. Tick items when they're done |
| [PatchworkDOCS/api/](PatchworkDOCS/api/) (start with [sdk.md](PatchworkDOCS/api/sdk.md) and [limits.md](PatchworkDOCS/api/limits.md)) | Patchwork SDK 2.7 reference. **Check limits and semantics here before using any `pw.*` call.** Don't guess |
| [mockups/mock-7-arcade-pocket.html](mockups/mock-7-arcade-pocket.html) | **The chosen design**, Arcade Pocket. Match it when building the UI. Its RUI button shows which Reverse UI component goes where |

When editing PLAN.md:
- If you add or renumber sections, update every `§` cross-reference in PLAN.md, CHECKLIST.md and here.
- Keep PLAN §12 and CHECKLIST.md consistent.

## Repo map

```
PLAN.md, CHECKLIST.md, README.md, SECURITY.md, REVIEWER-NOTES.md (for Patchwork review)
PatchworkDOCS/        Patchwork SDK docs + OpenAPI (reference only)
mockups/              mock 7, Arcade Pocket: the chosen design (mocks 1–6 were explored and removed)
art/                  original pixel art and the scripts that draw it: cover.gif/png, achievement badges (SVG), README screenshots. Not shipped, except the badge PNGs it writes to web/public/icons/
reverse-ui/           PRIVATE licensed component library: a separate git repo. Never commit it (see below)
```

## Stack and commands (PLAN §9–§10)

Tools: Rust stable with `wasm32-unknown-unknown` (pinned by `rust-toolchain.toml`), `wasm-pack`, Node 22+ and pnpm.

```bash
cargo test --workspace --release                 # core tests, including the fixed vectors (release: PBKDF2/Argon2 are slow in debug)
cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
cd web
pnpm install
pnpm wasm                                        # wasm-pack build → web/src/crypto/pkg (needed before anything else in web/)
pnpm dev                                         # http://localhost:5173/?pw=framed  (also ?pw=off, signedout, direct, direct-signedout, &as=ghostbyte, &set.<setting>=<value>)
pnpm lint && pnpm format:check && pnpm typecheck && pnpm test
pnpm build && pnpm guard && pnpm zip             # dist/ → guards → ../web.zip
uv run --with pillow --with numpy python ../art/make_cover.py   # redraws the cover; art/make_icons.py redraws the badges and logo
pnpm e2e                                         # Playwright against the built app, phone + desktop
pnpm test:smoke | test:features | test:cyber | test:security | test:ui   # one suite at a time (run pnpm build first)
```

- `crates/paccrypt-core`: pure Rust crypto with no web dependencies (RustCrypto, `argon2`, `x25519-dalek`/`ed25519-dalek`, `zeroize`).
- `crates/paccrypt-wasm`: wasm-bindgen bindings. Keys stay behind opaque handles.
- `web/`: React 18.3 + TypeScript + Vite (`base: './'`, `sourcemap: false`), Zustand, Vitest, Playwright.
- `web/dev/__pw/sdk/v1/patchwork.js` is a **dev mock** of the SDK. The docs leave the social and `pw.mp` shapes vague, so the mock follows the launcher (`with` is an object, message `id`/`at` are numbers, a friend in a game is `playing`); check there before trusting a shape. `?dm=none` starts with no chats (`openDm` makes one), `&newchat=no` refuses new ones. Two tabs with `?as=pixelfox` and `?as=ghostbyte` can chat through it. e2e tests inject it with `page.route`.
- New worker calls go in `web/src/crypto/handlers.ts`; the UI calls them through the typed `crypto` client.
- Crypto runs in a **web worker**. React receives only display data.
- **No emojis in the UI.** Use `<Pix id="…" />` (12×12 grids in `web/src/components/pix-art.ts`; a unit test fails on any emoji). Things with an icon in the nav or header (`LINE` in `Pix.tsx`: share, vault, lock…) always draw that line icon, so don't add a pixel version. Saved avatars keep their old emoji as the key. Chat lines start with `PCKEY1.` (key card) or `PCMSG1.` (message chunk): wire format, set in both `chat.rs` and `chat/service.ts`.
- **Speed:** endless animations only on `transform`, `opacity` or `offset-distance`, no `backdrop-filter` on cards, and nothing that asks the worker every second (`e2e/speed.spec.ts`). Vault rows are `memo`: pass them stable handlers. Which shares are active is decided in `features/share/active.ts`.
- **Hover tips:** use `data-tip`, not `title` (`web/src/components/Tips.tsx`).
- Give `useEffect` a block body: newer Chromium returns a Promise from `scrollIntoView`, and React then crashes calling it as a cleanup. Zustand selectors must not return a fresh `[]`/`{}` (use a constant).
- CI is `.gitea/workflows/build-web-zip.yml`. It produces `web.zip` for Patchwork Dev Login, with guards (PLAN §10). A push to `main` publishes a release only when the version is new, so raise it in `web/package.json`, `Cargo.toml` and `Cargo.lock` together (`x.y.z-beta` makes a pre-release for every push).

## Hard rules

**Patchwork platform (sandboxed frame, strict network policy):**
- Use relative paths only. Load the SDK from `/__pw/sdk/v1/patchwork.js` and never bundle it: `web/dev/__pw/` is for dev only and must not be in `dist/`.
- No external URLs, CDNs, web fonts or analytics. Bundle everything.
- No `<form>` submit, because it never fires: use click and Enter handlers. No `alert`, `confirm`, `prompt` or popups.
- Handle every SDK error code (`unavailable`, `not_signed_in`, `not_verified`, `refused`, `rate_limited`, `busy`, `too_large`). Unframed means fall back to local mode.
- Respect the limits: saves (30 writes per minute, slot size), chat (500 characters, 6 messages per 12 s), `pw.mp` (16 KB messages).

**Security invariants (don't weaken without updating PLAN):**
- Keys, passphrases and plaintext stay in Rust/WASM behind opaque handles. Hand passphrases to WASM straight away and clear the input fields.
- Render decrypted content **as text, never as HTML** (no `dangerouslySetInnerHTML`).
- **Stable formats:** existing ciphertext must always open (PBKDF2-SHA256 at 200k, 16-byte salt, the layouts in PLAN §3). `tests/known_vectors.rs` checks it. Strings such as `paccrypt/pmk/v1` are part of the keys: never rename them.
- The account fields Patchwork exposes (`username`, `memberSince`) are **public**. They bind keys to the account but are never secret. The secret is the passphrase plus the account key in the private `keyring` slot (§5).
- PacShare **release codes** live only in the sender's `vault` slot, **never** in a link or `.pacshare` file. Use 50-bit **Crockford base32**. The authenticator code is browser-checked only, so label it that way (§7).
- Read the `#ps1.` PacShare fragment once, then remove it with `history.replaceState`.
- `patchwork.json` settings reach every player, so never put secrets in them.

## Reverse UI (licensed, private) — strict

- `reverse-ui/` is the user's **licensed** copy of Reverse UI (React + Framer Motion + Emotion/MUI). It is a separate git repo with its own `.env` files.
- **Never commit `reverse-ui/`** or copy its source or assets (SVG paths, masks) into this repo. The repo is mirrored **publicly** on GitHub, and redistributing the source isn't clearly allowed (blocker B5).
- Consume it as a private workspace package that CI checks out with `REVERSE_UI_TOKEN`. Ship only compiled, minified output, never sourcemaps.
- In mocks, **re-implement** effects in vanilla CSS/JS and tag each spot with `data-rui="<ComponentName>"`.
- The local copy (about 46 components) is older than the site (72). Newer components such as Dock, Liquid Glass and Radial Menu need `git -C reverse-ui pull`.

## Mocks conventions (`mockups/`)

- Each mock is one self-contained HTML file: inline CSS, JS and SVG, with **no external resources, no `<form>`, no alert/confirm/prompt**.
- Sample persona: Pixel Fox (`@pixelfox`), member since 2025-06-02. Never use real people's names.
- TOTP demo secrets are `JBSWY3DPEHPK3PXP` and similar, computed live with Web Crypto.
- Write PacShare links without a scheme (`paccrypt.<games-domain>/#ps1.…`).
- Checks before finishing a mock:
  - `grep -nE "<form|https?://" file | grep -v otpauth` must print nothing.
  - Extract the inline script to the scratchpad and run `node --check` on it.
  - Make sure every `#id` the script looks up exists.
- Mocks 1–6 and `mockups/index.html` were removed once mock 7 was chosen. Update mock 7 when the design changes, rather than starting new mocks, unless asked.

## Git

- One branch, `main`. `origin` is Gitea (`git.tysstech.com/Patchwork_Labs/PacCrypt-Webapp`), mirrored **publicly** to GitHub.
- [.gitignore](.gitignore) excludes:
  - `reverse-ui/`
  - secrets: `.env*`, `*.key`, `*.pem`
  - macOS, VS Code and Claude local files: `.claude/settings.local.json`, `CLAUDE.local.md`
  - Python, Node and Rust caches, plus build output: `dist/`, `target/`, `web/src/crypto/pkg/`, `*.zip`
- Shared `.vscode/{settings,extensions,launch,tasks}.json` and `.claude/settings.json` **are** committed.
- If you add a new kind of generated or secret file, add it to `.gitignore` in the same change.
- Before committing, check that `git status` doesn't show `reverse-ui/`.
- Commit only when asked.
