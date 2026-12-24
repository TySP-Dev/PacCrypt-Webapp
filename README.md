<div align="center">

![PacCrypt: a golden padlock skull in a torch-lit crypt. Lock it. Keep it. Share it.](art/cover.gif)

### Your secrets deserve a better crypt.

Encrypt anything. Keep your codes, logins and notes in a vault only you can open.<br>
Share secrets that stay locked until **you** say so. Then go raid a vault in **Bit Heist**.

<img src="art/icons/stick.svg" width="24" alt=""> **[Play it on Patchwork](https://patchworklabs.app/games/paccrypt)** · [Releases](https://git.tysstech.com/Patchwork_Labs/PacCrypt-Webapp/releases) · [Security](SECURITY.md) · [Build it](#develop)

</div>

> [!NOTE]
> **PacCrypt is in beta.** Keep your recovery code and a backup file somewhere safe. New builds and what changed in each are on the [releases page](https://git.tysstech.com/Patchwork_Labs/PacCrypt-Webapp/releases).

## <img src="art/icons/lock.svg" width="24" alt=""> Why you'll want it

- **It opens for you and nobody else.** Everything is encrypted on your device before it's saved. Patchwork only stores scrambled data.
- **It follows you.** Your vault syncs to every device you sign in on.
- **It locks fast.** Auto-lock, an optional PIN, and a panic lock: press Esc three times.
- **It doesn't look like a spreadsheet.** Neon, pixels, 11 achievements and an arcade game.

## <img src="art/icons/image.svg" width="24" alt=""> See it

### A vault for the things you can't lose

Sign-in codes, logins, private notes and RSA keys in one place. Watch the key eat the bits as each code runs out.

![The vault, with a large sign-in code and a pixel key counting down the seconds](art/screenshots/vault.webp)

### Share it, and keep the last key

**PacShare** sends a file or message to anyone, with no account needed to open it. It takes two passwords and a **release code** that only you hold. Changed your mind before handing the code out? Revoke it, and the share stays shut.

![A PacShare waiting for release, with its release code and a revoke button](art/screenshots/pacshare.webp)

### Chat that only two people can read

**Secure Chat Share** puts end-to-end encrypted messages and files inside Patchwork chat. Compare safety numbers with your friend once, and PacCrypt warns you if their key ever changes.

![An encrypted conversation with a friend whose safety number has been matched](art/screenshots/chat.webp)

### Bit Heist

You're the key. Grab every bit, dodge the glitches, and use a decryptor to turn the tables. Post your best run to the leaderboard.

![Bit Heist: a key collecting bits in a circuit-board maze while glitches close in](art/screenshots/bit-heist.webp)

### Everything one tap away

![The home screen, with sign-in codes, pinned tools and recent activity](art/screenshots/home.webp)

### Made for your phone, too

![PacCrypt on a phone: the home screen, the vault and the lock screen](art/screenshots/phone.webp)

## <img src="art/icons/trophy.svg" width="24" alt=""> Eleven badges to earn

<div align="center">
<table>
<tr>
<td align="center" width="25%"><img src="art/achievements/first-encrypt.svg" width="96" alt=""><br><b>First encrypt</b><br><sub>Encrypt something for the first time.</sub></td>
<td align="center" width="25%"><img src="art/achievements/first-totp.svg" width="96" alt=""><br><b>Two factors</b><br><sub>Add your first authenticator account.</sub></td>
<td align="center" width="25%"><img src="art/achievements/vault-created.svg" width="96" alt=""><br><b>Vault keeper</b><br><sub>Set a passphrase and save your vault.</sub></td>
<td align="center" width="25%"><img src="art/achievements/profile-secured.svg" width="96" alt=""><br><b>Profile secured</b><br><sub>Confirm your recovery code.</sub></td>
</tr>
<tr>
<td align="center" width="25%"><img src="art/achievements/backup-made.svg" width="96" alt=""><br><b>Belt and braces</b><br><sub>Export an encrypted backup.</sub></td>
<td align="center" width="25%"><img src="art/achievements/key-master.svg" width="96" alt=""><br><b>Key master</b><br><sub>Generate your first RSA key pair.</sub></td>
<td align="center" width="25%"><img src="art/achievements/pacshare-sent.svg" width="96" alt=""><br><b>Special delivery</b><br><sub>Create your first PacShare.</sub></td>
<td align="center" width="25%"><img src="art/achievements/secure-message.svg" width="96" alt=""><br><b>For your eyes only</b><br><sub>Send an encrypted message in chat.</sub></td>
</tr>
<tr>
<td align="center" width="25%"><img src="art/achievements/verified-contact.svg" width="96" alt=""><br><b>Trust, verified</b><br><sub>Confirm a contact's safety number.</sub></td>
<td align="center" width="25%"><img src="art/achievements/pacman-1000.svg" width="96" alt=""><br><b>Bit bandit</b><br><sub>Score 1,000 in Bit Heist.</sub></td>
<td align="center" width="25%"><img src="art/achievements/completionist.svg" width="96" alt=""><br><b>Completionist</b><br><sub>Unlock every other achievement.</sub></td>
</tr>
</table>
</div>

## <img src="art/icons/tools.svg" width="24" alt=""> What's in the crypt

| | |
|---|---|
| **Encrypt** | Text and files with AES-GCM, XChaCha20-Poly1305, AES-CBC + HMAC or RSA-4096 hybrid. Files from PacCrypt v1 still open |
| **Vault** | Authenticator codes (TOTP, with QR codes), logins, secure notes, RSA keys |
| **PacShare** | A link or a `.pacshare` file, two passwords, a release code, and an optional authenticator code |
| **Secure Chat Share** | Encrypted messages, small files in chat, live transfers for big ones, and `.pacmsg` packages for later |
| **Passwords** | A generator with a strength estimate that saves straight to your vault |
| **Safety net** | A recovery code, encrypted backups and device management |
| **For everyone** | Phone and desktop, full keyboard control, screen reader support, reduced motion |

## <img src="art/icons/shield.svg" width="24" alt=""> How it stays private

- Encryption runs in a **Rust core compiled to WebAssembly**, inside your browser. Keys and passphrases stay in there.
- Opening your profile takes your passphrase and a random key from your private Patchwork saves.
- PacCrypt has no server of its own, no ads and no analytics. It only talks to its own files and Patchwork.
- **Nobody can reset your passphrase.** If you lose both it and your recovery code, your vault is gone. Save the code.

PacCrypt hasn't had an independent security audit. The details, including known limits, are in [SECURITY.md](SECURITY.md), and the full design is in [PLAN.md](PLAN.md).

---

# For developers

[![Main repo](https://img.shields.io/badge/Main%20Repo-git.tysstech.com-blue?logo=gitea)](https://git.tysstech.com/Patchwork_Labs/PacCrypt-Webapp)
[![Mirror](https://img.shields.io/badge/Mirror%20Repo-github.com-blue?logo=github)](https://github.com/TySP-Dev/PacCrypt-Webapp)

PacCrypt is a React front end over the Rust core, hosted entirely by Patchwork, which provides accounts, saves, chat, leaderboards and achievements. Notes for Patchwork reviewers are in [REVIEWER-NOTES.md](REVIEWER-NOTES.md).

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

The Gitea workflow `.gitea/workflows/build-web-zip.yml` runs the same steps, then publishes a `v1.0.0-beta.N` release with `web.zip` and a dev log.

## Repository layout

```
crates/paccrypt-core/   Rust crypto: v1 formats, profile and keyring, TOTP, PacShare v2, chat envelopes
crates/paccrypt-wasm/   wasm-bindgen bindings; secrets stay behind handles
web/                    React app, Patchwork wrapper, dev SDK mock, Playwright tests, patchwork.json
art/                    the cover, badges and screenshots, with the scripts that draw them
mockups/                mock 7, Arcade Pocket: the visual spec
PatchworkDOCS/          Patchwork SDK reference
v1/                     the legacy Flask app and its docs (archived)
```

Progress and the remaining outside steps are tracked in [CHECKLIST.md](CHECKLIST.md).

## Credits

The padlock-skull mascot, the badges, the cover and Bit Heist are original to PacCrypt. PacCrypt isn't affiliated with Pac-Man or Bandai Namco.

## License

The license for the rewrite isn't settled yet. The legacy v1 ships with [v1/LICENSE](v1/LICENSE).
