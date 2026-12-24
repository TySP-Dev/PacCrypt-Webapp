<div align="center">

[![Main Repo](https://img.shields.io/badge/Main%20Repo-git.tysstech.com-blue?logo=gitea)](https://git.tysstech.com/Patchwork_Labs/PacCrypt-Webapp)
[![Mirror Repo](https://img.shields.io/badge/Mirror%20Repo-github.com-blue?logo=github)](https://github.com/TySP-Dev/PacCrypt-Webapp)

</div>

# PacCrypt 🔐

PacCrypt encrypts text and files, keeps an authenticator and an encrypted vault, and shares secrets safely, with friends in chat or with anyone through a link. It also has a small arcade game.

**v2** is a full rewrite. It's a React front end over a **Rust crypto core compiled to WebAssembly**, and it runs entirely in the browser as a hosted game on **Patchwork Studios**. It has no server, no API and no admin panel: Patchwork provides accounts, cloud saves, chat, leaderboards and achievements, and PacCrypt encrypts everything before any of it leaves the browser.

> [!NOTE]
> v2 is feature-complete and in pre-release testing. It hasn't been submitted to Patchwork yet. The legacy Flask app (v1) is archived in [`v1/`](v1/README.md).

## Features

- 🔒 **Encrypt and decrypt** text and files with AES-GCM, AES-CBC + HMAC, XChaCha20-Poly1305 or RSA-4096 hybrid. Ciphertext from v1 still decrypts.
- 👤 **Encrypted profile** tied to your Patchwork account. It needs your passphrase plus a random account key from your private saves, and it syncs to all your devices. It comes with a recovery code, optional PIN quick unlock, device management, encrypted backups, auto-lock and a panic lock (Esc three times).
- 🗝️ **Vault**: an authenticator (TOTP, RFC 6238, with QR codes), saved logins, secure notes and RSA keys.
- 💬 **Secure Chat Share**: end-to-end encrypted text and files in Patchwork chat. It uses account-tied identity keys (X25519 + Ed25519), trust on first use, safety numbers and key-change warnings. Small files go inline. Big ones go as a live transfer through a private relay room, or as an offline `.pacmsg` package.
- 📦 **PacShare**: share with anyone, account or not. A share has two passwords plus a **release code** that only you hold (it lives in your vault), and an optional authenticator code. Recipients open the link or `.pacshare` file in their browser through Patchwork direct play.
- 🔑 **Password generator** with a strength estimate.
- 🕹️ **Arcade: Bit Heist**, an original maze-chase game with a Patchwork leaderboard and achievements.
- 🎨 The **Arcade Pocket** design ([mock](mockups/mock-7-arcade-pocket.html)) works on phone and desktop, by keyboard and with screen readers. It honours reduced motion.

## How it stays private

- Keys, passphrases and plaintext stay inside the WebAssembly module, which runs in a web worker. The UI only ever holds opaque handles and display text.
- Your profile is split across 8 private Patchwork save slots, and each slot is an authenticated envelope. Patchwork stores only ciphertext.
- Decrypted content is always rendered as text, never as HTML, and downloads are never shown inside the page.
- PacCrypt makes no network requests beyond its own files and the Patchwork SDK. A build guard checks for this.

The design is in [PLAN.md](PLAN.md): §5 covers accounts and the profile, §6 Secure Chat Share and §7 PacShare. Security notes are in [SECURITY.md](SECURITY.md), and notes for Patchwork reviewers are in [REVIEWER-NOTES.md](REVIEWER-NOTES.md).

## Develop

You need Rust stable with the `wasm32-unknown-unknown` target (`rust-toolchain.toml` pins it), `wasm-pack`, Node 22+ and pnpm.

```bash
cargo test --workspace --release        # crypto core, including the v1 test vectors
cd web
pnpm install
pnpm wasm                               # builds the Rust core into web/src/crypto/pkg
pnpm dev                                # http://localhost:5173/?pw=framed
```

The dev server serves a **mock of the Patchwork SDK**, so the app works without Patchwork. You can change its mode with the query string:

- `?pw=framed`: signed in. This is the default.
- `?pw=off`: not framed, so the app runs as a local guest.
- `?pw=signedout`
- `?pw=direct-signedout`: PacShare pickup.

To try chat between two players, open two tabs with `?as=pixelfox` and `?as=ghostbyte`.

Checks:

```bash
pnpm lint && pnpm format:check && pnpm typecheck && pnpm test
pnpm build && pnpm guard && pnpm zip    # dist/ → guards → ../web.zip for Patchwork
pnpm e2e                                # Playwright, phone and desktop, including accessibility
```

The Gitea workflow `.gitea/workflows/build-web-zip.yml` runs the same steps and uploads `web.zip`.

## Repository layout

```
crates/paccrypt-core/   Rust crypto: v1 formats, profile and keyring, TOTP, PacShare v2, chat envelopes
crates/paccrypt-wasm/   wasm-bindgen bindings; secrets stay behind handles
web/                    React app, Patchwork wrapper, dev SDK mock, Playwright tests, patchwork.json
mockups/                mock 7, Arcade Pocket: the visual spec
PatchworkDOCS/          Patchwork SDK reference
v1/                     the legacy Flask app and its docs (archived)
```

Progress and the remaining outside steps are tracked in [CHECKLIST.md](CHECKLIST.md).

## License

The license for v2 isn't settled yet. v1 ships with [v1/LICENSE](v1/LICENSE).
