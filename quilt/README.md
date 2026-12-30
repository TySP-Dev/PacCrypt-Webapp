# PacCrypt on Quilt

A test port of PacCrypt to [Quilt](https://git.tysstech.com/TySS-Dev/Quilt), on the branch `quilt-port`. It uses the same `paccrypt-core` as the web app, so what one encrypts the other can open. Pages and styles are written for Quilt, and there is no JavaScript.

**It is a test.** Quilt has had no security review, so don't keep real secrets in it.

| Works | Left out, because it needs a server or an account |
|---|---|
| Password generator, text and file encryption, quick 2FA codes | Sync, encrypted chat, leaderboards and achievements |

RSA keys can be imported but not made here. Making one of 4096 bits takes longer than the 5 seconds that Quilt gives a page for one step.

Files are limited to 16 MB, because that is the most that Quilt lets a page read and save at once.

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
