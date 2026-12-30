<div align="center">

![PacCrypt: a golden padlock skull in a torch-lit crypt. Lock it. Keep it. Share it.](art/cover.gif)

### Your secrets deserve a better crypt.

Encrypt anything. Keep your codes, logins, Wi-Fi and notes in a vault only you can open.<br>
Share secrets that stay locked until **you** say so. Then go raid a vault in **Bit Heist**.

<img src="art/icons/stick.svg" width="24" alt=""> **[Run your own](#run-your-own)** · [API](docs/api/openapi.yaml) · [Security](SECURITY.md) · [Build it](#develop)

</div>

> [!TIP]
> Keep your recovery code and a backup file somewhere safe: nobody can reset your master password for you, not even an admin.

## <img src="art/icons/lock.svg" width="24" alt=""> Why you'll want it

- **It opens for you and nobody else.** Everything is encrypted on your device before it's saved. The server only stores scrambled data.
- **It follows you.** Your vault syncs to every device you sign in on, with a PacCrypt account, a Patchwork account, or both linked together.
- **It locks fast.** Auto-lock, an optional PIN, and a panic lock: press Esc three times.
- **It doesn't look like a spreadsheet.** Neon, pixels, 11 achievements and an arcade game.

## <img src="art/icons/image.svg" width="24" alt=""> See it

### A vault for the things you can't lose

Sign-in codes, logins, Wi-Fi networks, private notes and RSA keys in one place. Star the codes you use most, and they stay one click away in **Quick codes** on desktop.

![The vault, with a large sign-in code, a pixel key counting down the seconds, and starred codes in the Quick codes panel](art/screenshots/vault.webp)

One search covers all of it, whichever tab you're on. It never looks inside your passwords.

![Searching the vault, with a matching code, login and note in one list](art/screenshots/search.webp)

Moving in? **Import** your logins and 2FA codes from the password manager or authenticator app you use now.

### Guests want the Wi-Fi? Show them a code

Save a network once. When someone visits, open its QR code and they scan it to join. Nobody has to spell out the password.

![A saved Wi-Fi network with its neon QR code open](art/screenshots/wifi.webp)

### Strong passwords, right where you need them

Generate a password while you add a login, and set its length and characters on the spot. Your settings follow you to every device.

![Adding a login, with a generated password and the generator's settings open](art/screenshots/logins.webp)

The same generator sits inside the password boxes of a Wi-Fi network and a share. In Tools it comes first, and **Fill** drops its password straight into the text and file tools.

Just need a sign-in code once? Paste the secret into **Quick 2FA code**. It's never saved.

![The Tools tab, with the password generator first, then the quick 2FA code](art/screenshots/tools.webp)

### Share it, and keep the last key

**PacShare** sends files or a message to anyone, with no account needed to open it. The encrypted file gets a short link, which you can also send by email. It takes two passwords and a **release code** that only you hold. Changed your mind before handing the code out? Revoke it, and the share stays shut.

Everything about a share is behind one **Settings** button. When it's ready, you see what to send, in order: the link or QR code, the passwords, then the release code. Generated passwords are saved in your vault while the share lasts, and deleted when it expires or you revoke it.

![A finished PacShare: the link with its QR code, the two passwords, and the release code to hand out last](art/screenshots/pacshare.webp)

Whoever you send it to opens it in their browser, step by step. Several files arrive as a list, ready to save.

![The pickup page, with three opened files ready to save](art/screenshots/pickup.webp)

### Lend a login, not your notebook

Press **Share** on a login, a Wi-Fi network or a 2FA code, and choose how: encrypted chat to a friend, or a PacShare for anyone. Your friend can copy a login or save it to their own vault.

A **2FA code** is shared for as long as you choose, from a few minutes to a few hours. They see the live code and a countdown, and then it's over. The secret behind it never leaves your vault. Lending an account that needs both? Add its 2FA code to the login and send them together.

![An encrypted chat with a shared login and a live 2FA code that counts down](art/screenshots/shared.webp)

### Chat that only two people can read

**Secure Chat Share** sends end-to-end encrypted messages and files to your friends: between PacCrypt accounts, or inside Patchwork chat. Compare safety numbers with your friend once, and PacCrypt warns you if their key ever changes. Big files go as a live transfer, with accept, deny and progress right in the conversation.

Your normal Patchwork messages show up too, clearly marked **Not encrypted**. Whatever you send from PacCrypt is always encrypted.

![A conversation with a friend whose safety number has been matched: two normal messages marked not encrypted, then encrypted ones](art/screenshots/chat.webp)

### Bit Heist

You're the key. Grab every bit, dodge the glitches, and use a decryptor to turn the tables. Post your best run to the leaderboard.

![Bit Heist: a key collecting bits in a circuit-board maze while glitches close in](art/screenshots/bit-heist.webp)

### Everything one tap away

Psst: try poking the skull. Five times.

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
| **Encrypt** | Text and files with AES-GCM, XChaCha20-Poly1305, AES-CBC + HMAC or RSA-4096 hybrid. |
| **Vault** | Authenticator codes (TOTP, with QR codes) with starred favourites, logins, Wi-Fi networks with a QR code to join, secure notes, RSA keys, one search for all of them, and import from other password managers |
| **Sharing from the vault** | Logins, Wi-Fi networks and time-limited 2FA codes, through encrypted chat or PacShare |
| **PacShare** | One or many files, or a message, as a link, a QR code or a `.pacshare` file, with two passwords, a release code, and an optional authenticator code |
| **Secure Chat Share** | Encrypted messages, small files in chat, live transfers for big ones, and `.pacmsg` packages for later |
| **Passwords** | A generator with a strength estimate and synced settings, in Tools, in the login and Wi-Fi forms and in a share's password boxes |
| **Quick 2FA code** | A code from a pasted secret or `otpauth://` link, without saving it |
| **Your account** | Two-factor sign-in, a list of sessions, a recovery code, encrypted backups and device management |
| **For other services** | An API with keys that an admin approves, and an on-device library for official apps |
| **For everyone** | Phone and desktop, full keyboard control, screen reader support, reduced motion |

## <img src="art/icons/shield.svg" width="24" alt=""> How it stays private

- Encryption runs in a **Rust core compiled to WebAssembly**, inside your browser. Keys and passphrases stay in there.
- The server gets proofs of your master password, never the password or a key. It has no ads and no analytics, and Patchwork's code loads only if you choose Patchwork.
- The exception is the encrypt and decrypt **API** for other services: there the server works on the text in memory, and keeps nothing.
- **Nobody can reset your master password.** If you lose both it and your recovery code, your vault is gone. Save the code.

PacCrypt hasn't had an independent security audit. The details, including known limits, are in [SECURITY.md](SECURITY.md), and the full design is in [PLAN.md](PLAN.md).

---

# For developers

[![Main repo](https://img.shields.io/badge/Main%20Repo-git.tysstech.com-blue?logo=gitea)](https://git.tysstech.com/Patchwork_Labs/PacCrypt-Webapp)
[![Mirror](https://img.shields.io/badge/Mirror%20Repo-github.com-blue?logo=github)](https://github.com/TySP-Dev/PacCrypt-Webapp)

PacCrypt is a React front end over a Rust core, with a Rust and PostgreSQL server. [Patchwork Labs](https://patchworklabs.app) accounts, scores and achievements are optional. Notes for Patchwork reviewers are in [REVIEWER-NOTES.md](REVIEWER-NOTES.md).

## Run your own

You need a server with Docker, and a domain that points to it.

```bash
cp .env.example .env                    # fill in the domain and the two secrets, as described there
docker compose up -d --build            # the site, its database, and HTTPS through Caddy
```

Create an account on your site, turn on two-factor sign-in in **Settings → Account**, and make yourself an admin:

```bash
docker compose exec paccrypt paccrypt-server admin grant <username>
```

The admin page is at `/admin`. There you set limits, sign-ups and SMTP, approve API keys, and list official apps.

**Back up** the `db` and `shares` volumes, and keep `PACCRYPT_SECRET` somewhere else. Without that secret nobody can sign in.

To support Patchwork accounts, open your app in Patchwork's Dev Login, choose **Use outside the launcher**, add your site's address and turn on native apps. `pnpm sdk-bundle` packs the boards and achievements to upload there.

## Use the API

Ask for a key under **Settings → API keys**. Once an admin approves it, collect it there.

```bash
curl https://<your site>/api/v1/encrypt/text \
  -H "Authorization: Bearer $PACCRYPT_KEY" -H "Content-Type: application/json" \
  -d '{"text": "hello", "password": "a long password"}'
```

Everything else is in [openapi.yaml](docs/api/openapi.yaml). A browser extension, a phone app or an integration should use [packages/client](packages/client/src/index.ts) instead, which encrypts on the device.

## Develop

You need Rust stable with the `wasm32-unknown-unknown` target (`rust-toolchain.toml` pins it), `wasm-pack`, Node 22+ and pnpm.

```bash
cargo test -p paccrypt-core -p paccrypt-wasm --release   # crypto core, including fixed test vectors
cd web
pnpm install
pnpm wasm                               # builds the Rust core into web/src/crypto/pkg
pnpm dev                                # http://localhost:5173
```

For accounts, also start the server. It needs a database, such as the test one below:

```bash
docker run -d --rm --name paccrypt-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test -e POSTGRES_DB=paccrypt postgres:18-alpine
export DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/paccrypt PACCRYPT_ORIGIN=http://localhost:5173
export PACCRYPT_SECRET=$(cargo run -q -p paccrypt-server -- secret)
cargo run -p paccrypt-server            # port 8080; `pnpm dev` passes /api on to it
```

Without the server, PacCrypt works as a guest or with the dev server's **mock of the Patchwork SDK**, whose player you can change with the query string:

- nothing, or `?pw=framed`: signed in to Patchwork once you choose it
- `?pw=signedout`: Patchwork asks you to connect first
- `?pw=off`: Patchwork can't be reached

To try chat between two players, open two tabs with `?as=pixelfox` and `?as=ghostbyte`.

Checks:

```bash
pnpm lint && pnpm format:check && pnpm typecheck && pnpm test
pnpm build && pnpm guard
pnpm e2e                                # Playwright without a server, phone and desktop
cargo test -p paccrypt-server           # with the test database running
pnpm client && cargo build -p paccrypt-server --profile server && pnpm e2e:server
```

The Gitea workflow `.gitea/workflows/smoke.yml` runs only the smoke tests. Run the rest before a release. The version is in `web/package.json`, `packages/client/package.json`, `Cargo.toml` and `Cargo.lock`.

## Repository layout

```
crates/paccrypt-core/   Rust crypto: text and file formats, profile and keyring, TOTP, Wi-Fi codes, PacShare, chat envelopes, shared vault entries
crates/paccrypt-wasm/   wasm-bindgen bindings; secrets stay behind handles
crates/paccrypt-server/ the server: accounts, encrypted storage, shares, chat, API, admin
packages/client/        on-device library for official apps
docs/api/               the API contract
web/                    React app, admin page, Patchwork wrapper, dev SDK mock, tests, patchwork.json
art/                    the cover, badges and screenshots, with the scripts that draw them
mockups/                mock 7, Arcade Pocket: the visual spec
PatchworkDOCS/          Patchwork SDK reference
```

Progress and the remaining outside steps are tracked in [CHECKLIST.md](CHECKLIST.md).

## Credits

The padlock-skull mascot, the badges, the cover and Bit Heist are original to PacCrypt. PacCrypt isn't affiliated with Pac-Man or Bandai Namco.

## License

The license isn't settled yet.
