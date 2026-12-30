# PacCrypt on Quilt

A test port of PacCrypt to [Quilt](https://git.tysstech.com/TySS-Dev/Quilt), on the branch `quilt-port`. It uses the same `paccrypt-core` as the web app, so what one encrypts the other can open. Pages and styles are written for Quilt, and there is no JavaScript.

**It is a test.** Quilt has had no security review, so don't keep real secrets in it.

| Works | Left out, because it needs a server or an account |
|---|---|
| Password generator, text and file encryption, quick 2FA codes, and the vault: logins, 2FA codes, Wi-Fi with QR codes, notes, RSA keys, import and backup. PacShare: sharing files, text and things from the vault, and opening what others share. The arcade game, Bit Heist | Shares that a PacCrypt server holds, sync, encrypted chat, leaderboards and achievements |

Making an RSA key takes a few seconds, sometimes many more, and longer than Quilt gives a page for one step. So the browser asks first, and the page doesn't answer until the key is done. With Quilt Lite in an app that only interprets code, it can take longer than the 2 minutes that are allowed. Import a key there.

The vault is the web app's guest profile, with the same encryption, and backups work both ways. Some things are different:

- It stays on this device, in Quilt's storage for sites, which holds 1 MB for each site. The browser asks before the page may use it.
- It locks after 10 minutes without use, or after 1, 5 or 30. Quilt doesn't tell pages whether they are on screen, so it can't lock because you look elsewhere. There is no panic key and no PIN.
- Without the time of day everything but 2FA codes works.
- What you copy stays on the clipboard until you copy something else.
- Turning the passphrase into a key takes 64 MB of memory. The browser allows a page 256 MB, but an app with Quilt Lite allows 128 unless it says otherwise, and should allow 256 for this.

Shares work both ways with the web app too:

- A share is a link to this page when it fits in one, which is about 700 bytes of encrypted data. Up to a few KB it is text to paste, in either app. Everything else is a `.pacshare` file.
- Links that begin with `#ps2.` have their share on a PacCrypt server, which a page in Quilt can't reach.
- The release code is only in the sender's vault, never in the link or the file. An authenticator code is checked by the other person's browser only, and the page says so.
- The sender is always "A PacCrypt user", because there are no accounts here.
- Sharing a login leaves out its 2FA code. That can be shared by itself, as codes for a few minutes, without the secret behind them.

Bit Heist has the same rules, pictures and sounds. It pauses when the keyboard goes elsewhere. The best score is forgotten when the page closes, unless you ask to keep it.

Files and shares are limited to 16 MB, because that is the most that Quilt lets a page read and save at once.

## Running it

This folder needs Quilt around it: clone PacCrypt into `ports/` of a Quilt checkout, so that it is at `ports/PacCrypt-Webapp`. From Quilt's folder:

```
cargo run -p quilt-build -- ports/PacCrypt-Webapp/quilt ports/PacCrypt-Webapp/quilt/site/paccrypt.wasm
cargo run -p quilt-serve -- ports/PacCrypt-Webapp/quilt/site --local
```

The second one prints the address, and how to open it.

## Tests

`cargo test` in this folder builds the page and uses it as a visitor would, in Quilt Lite.

It is a workspace of its own, so that PacCrypt builds without Quilt.
