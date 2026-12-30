/**
 * PacCrypt for official apps: the browser extension, the phone app, and integrations. Everything is
 * encrypted and decrypted here, on the device. The server only ever gets ciphertext and proofs.
 *
 * Call `init()` once first. One module instance holds one open vault; run it in a worker, because
 * stretching a password takes around a second.
 */
import start, * as wasm from "../pkg/paccrypt_wasm.js";

export type Algorithm = "aes_gcm" | "xchacha" | "aes_cbc";
export type Section =
  "profile" | "vault" | "contacts" | "notes" | "history" | "inbox";
export type Item = { id: string; type?: string } & Record<string, unknown>;

/** `code` is one of the codes in docs/api/openapi.yaml, or one from the crypto core. */
export class PacCryptError extends Error {
  constructor(
    public code: string,
    message: string,
    public status = 0,
  ) {
    super(message);
    this.name = "PacCryptError";
  }
}

/** The core throws `Error("code: message")`. */
function core<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof PacCryptError) throw e;
    const [, code, message] =
      /^(\w+): ([\s\S]*)$/.exec(e instanceof Error ? e.message : String(e)) ??
      [];
    throw new PacCryptError(
      code ?? "error",
      message ?? "Something went wrong in PacCrypt.",
    );
  }
}

/** Loads the crypto core. In Node, or an app with its own files, pass the bytes of `paccrypt.wasm`. */
export async function init(
  source?: BufferSource | WebAssembly.Module | Response | URL,
): Promise<void> {
  await start(source === undefined ? undefined : { module_or_path: source });
}

// ---------------------------------------------------------------- encrypt and decrypt

const ITERATIONS = 200_000;
const SHARE_MIB = 32;
const CHUNK = 1024 * 1024;

export const encryptText = (
  text: string,
  password: string,
  algorithm: Algorithm = "aes_gcm",
): string =>
  core(() => wasm.encrypt_text(algorithm, text, password, ITERATIONS));

export const decryptText = (
  ciphertext: string,
  password: string,
  algorithm: Algorithm | "auto" = "auto",
) =>
  core(() =>
    wasm.decrypt_text(algorithm, ciphertext, password, ITERATIONS),
  ) as {
    algorithm: Algorithm;
    text: string;
  };

const slice = async (b: Blob, from: number, to: number) =>
  new Uint8Array(await b.slice(from, Math.min(to, b.size)).arrayBuffer());

/** Encrypts a file in pieces, in the format every PacCrypt opens (PCF2). */
export async function encryptFile(
  file: Blob,
  password: string,
  algorithm: "aes_gcm" | "xchacha" = "xchacha",
): Promise<Blob> {
  const h = core(() =>
    wasm.stream_encrypt_begin(password, algorithm, SHARE_MIB, CHUNK),
  );
  try {
    const parts: BlobPart[] = [core(() => wasm.stream_header(h)) as BlobPart];
    const n = Math.max(1, Math.ceil(file.size / CHUNK));
    for (let i = 0; i < n; i++) {
      const piece = await slice(file, i * CHUNK, (i + 1) * CHUNK);
      parts.push(
        core(() => wasm.stream_push(h, piece, i === n - 1)) as BlobPart,
      );
    }
    return new Blob(parts);
  } finally {
    wasm.stream_free(h);
  }
}

export async function decryptFile(file: Blob, password: string): Promise<Blob> {
  const head = await slice(file, 0, 128);
  if (!wasm.file_is_chunked(head))
    throw new PacCryptError("invalid", "That isn't a PacCrypt file.");
  const b = core(() => wasm.stream_decrypt_begin(password, head)) as {
    handle: number;
    headerLen: number;
    chunkLen: number;
  };
  try {
    const parts: BlobPart[] = [];
    const n = Math.max(1, Math.ceil((file.size - b.headerLen) / b.chunkLen));
    for (let i = 0; i < n; i++) {
      const from = b.headerLen + i * b.chunkLen;
      const piece = await slice(file, from, from + b.chunkLen);
      parts.push(
        core(() => wasm.stream_push(b.handle, piece, i === n - 1)) as BlobPart,
      );
    }
    return new Blob(parts);
  } finally {
    wasm.stream_free(b.handle);
  }
}

export interface PasswordOptions {
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: boolean;
  /** Leaves out characters that look alike, such as 0 and O. */
  excludeAmbiguous: boolean;
  /** More characters to leave out. */
  exclude: string;
}
export const generatePassword = (o: Partial<PasswordOptions> = {}): string =>
  core(() =>
    wasm.password_generate({
      length: 20,
      upper: true,
      lower: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: false,
      exclude: "",
      ...o,
    }),
  );

// ---------------------------------------------------------------- PacShare

export interface ShareOptions {
  /** Two different passwords. Give them to the other person outside PacCrypt, never beside the link. */
  pickupPassword: string;
  encryptionPassword: string;
  name?: string;
  mime?: string;
  note?: string;
  sender?: string;
  /** Also needs a release code, which you hold back until you want the share opened. Default true. */
  release?: boolean;
  /** When it stops opening. Leave it out to let the server's limit decide. */
  expires?: Date;
}

export interface SealedShare {
  shareId: string;
  file: Blob;
  releaseCode: string | null;
}

/** Makes an encrypted share. Upload `file` with `PacCrypt.upload`, or hand it over as a `.pacshare`. */
export async function sealShare(
  content: string | Blob,
  o: ShareOptions,
): Promise<SealedShare> {
  const isText = typeof content === "string";
  const data = isText
    ? new TextEncoder().encode(content)
    : await slice(content, 0, content.size);
  try {
    const r = core(() =>
      wasm.pacshare_seal(
        data,
        {
          kind: isText ? "text" : "file",
          name: o.name ?? "",
          mime:
            o.mime ??
            (isText
              ? "text/plain"
              : content.type || "application/octet-stream"),
          note: o.note ?? "",
          sender: o.sender ?? "",
          label: "",
          pickupPassword: o.pickupPassword,
          encryptionPassword: o.encryptionPassword,
          release: o.release ?? true,
          totp: false,
          expires: o.expires?.getTime() ?? 0,
          alg: "xchacha",
        },
        SHARE_MIB,
        Date.now(),
      ),
    ) as { shareId: string; releaseCode: string | null };
    return {
      ...r,
      file: new Blob([core(() => wasm.pacshare_take_bytes()) as BlobPart]),
    };
  } finally {
    data.fill(0);
  }
}

export interface OpenedShare {
  kind: string;
  name: string;
  mime: string;
  note: string;
  sender: string;
  content: Blob;
}

/** Opens a share from its file, or from the `#ps1.…` part of an old link. Text is UTF-8 in `content`. */
export async function openShare(
  source: Blob | string,
  o: {
    pickupPassword: string;
    encryptionPassword: string;
    releaseCode?: string;
    authenticatorCode?: string;
  },
): Promise<OpenedShare> {
  const bytes =
    typeof source === "string"
      ? core(() => wasm.pacshare_from_link(source.replace(/^.*#/, "")))
      : await slice(source, 0, source.size);
  if (!wasm.pacshare_is(bytes))
    throw new PacCryptError("invalid", "That isn't a PacShare.");
  const m = core(() => wasm.pacshare_open(bytes, o.pickupPassword)) as Omit<
    OpenedShare,
    "content"
  > & {
    handle: number;
    expires: number;
    totp: boolean;
  };
  try {
    if (m.expires && m.expires < Date.now())
      throw new PacCryptError("expired", "This share has ended.");
    if (
      m.totp &&
      !wasm.pacshare_check_totp(m.handle, o.authenticatorCode ?? "", Date.now())
    )
      throw new PacCryptError(
        "bad_code",
        "Enter the current authenticator code.",
      );
    const out = core(() =>
      wasm.pacshare_decrypt(
        m.handle,
        o.encryptionPassword,
        o.releaseCode ?? "",
      ),
    );
    const { kind, name, mime, note, sender } = m;
    return {
      kind,
      name,
      mime,
      note,
      sender,
      content: new Blob([out as BlobPart]),
    };
  } finally {
    wasm.key_drop(m.handle);
  }
}

// ---------------------------------------------------------------- the server

export interface Account {
  id: string;
  username: string;
  displayName: string;
  createdOn: string;
  twoFactor: boolean;
}
export interface HostedShare {
  id: string;
  url: string;
  bytes: number;
  expiresAt: string;
  maxDownloads: number | null;
}
interface Tokens {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
}

const b64url = (u: Uint8Array) =>
  btoa(String.fromCharCode(...u))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const random = (n: number) => b64url(crypto.getRandomValues(new Uint8Array(n)));

export interface Options {
  /** Such as `https://` and your PacCrypt's address, without a slash at the end. */
  origin: string;
  /** From the admin page, Official apps. */
  clientId: string;
  /** Shown in the user's list of sessions. */
  device?: string;
  /**
   * Called with every new refresh token. Keep it in the system's protected storage, and pass the
   * newest one to `resume`. Each works once: using an old one ends the session.
   */
  onRefreshToken?: (token: string | null) => void | Promise<void>;
}

/** One signed-in user. */
export class PacCrypt {
  account: Account | null = null;
  private tokens: { access: string; refresh: string; until: number } | null =
    null;
  private renewing: Promise<void> | null = null;
  private waiting: { username: string; authKey: string } | null = null;
  /** What the server's copy of each section was at when we last saw it. 0: it has none. */
  private revs = new Map<Section, number>();
  /** Sections with changes the server didn't confirm yet. */
  private unsaved = new Set<Section>();
  private saving: Promise<void> = Promise.resolve();

  constructor(private readonly o: Options) {}

  private async request(
    method: string,
    path: string,
    body?: unknown,
    signedIn = true,
  ): Promise<Response> {
    const headers: Record<string, string> = {};
    if (signedIn) {
      if (!this.tokens)
        throw new PacCryptError("not_signed_in", "Sign in first.", 401);
      if (Date.now() > this.tokens.until) await this.renew();
      headers.Authorization = `Bearer ${this.tokens.access}`;
    }
    const raw = body instanceof Blob;
    if (body !== undefined)
      headers["Content-Type"] = raw
        ? "application/octet-stream"
        : "application/json";
    let r: Response;
    try {
      r = await fetch(`${this.o.origin}/api/v1${path}`, {
        method,
        headers,
        credentials: "omit",
        cache: "no-store",
        ...(body === undefined
          ? {}
          : { body: raw ? body : JSON.stringify(body) }),
      });
    } catch {
      throw new PacCryptError("unavailable", "PacCrypt can't be reached.");
    }
    if (r.ok) return r;
    const e = (await r.json().catch(() => null)) as {
      error?: { code: string; message: string };
    } | null;
    throw new PacCryptError(
      e?.error?.code ?? "unavailable",
      e?.error?.message ?? "No answer.",
      r.status,
    );
  }
  private json = async <T>(
    method: string,
    path: string,
    body?: unknown,
    signedIn = true,
  ) => (await (await this.request(method, path, body, signedIn)).json()) as T;

  private async keep(t: Tokens) {
    // Renewed a minute early, so a slow request doesn't arrive too late.
    this.tokens = {
      access: t.accessToken,
      refresh: t.refreshToken,
      until: Date.now() + (t.expiresIn - 60) * 1000,
    };
    await this.o.onRefreshToken?.(t.refreshToken);
  }

  /** One at a time: a refresh token that is used twice ends the session. */
  private renew(): Promise<void> {
    this.renewing ??= (async () => {
      try {
        const refreshToken = this.tokens!.refresh;
        await this.keep(
          await this.json<Tokens>(
            "POST",
            "/auth/refresh",
            { refreshToken },
            false,
          ),
        );
      } catch (e) {
        if (e instanceof PacCryptError && e.code === "not_signed_in") {
          this.lock();
          this.tokens = null;
          await this.o.onRefreshToken?.(null);
        }
        throw e;
      } finally {
        this.renewing = null;
      }
    })();
    return this.renewing;
  }

  // ---- signing in with the master password (PacCrypt's own extension and app)

  private kdf = async (username: string) =>
    JSON.stringify(
      (
        await this.json<{ kdf: unknown }>(
          "POST",
          "/auth/prelogin",
          { username },
          false,
        )
      ).kdf,
    );

  /** Signs in and opens the vault. Throws `needs_code` with two-factor on: then call `enterCode`. */
  async signIn(username: string, password: string): Promise<void> {
    const kdf = await this.kdf(username);
    this.waiting = {
      username,
      authKey: core(() => wasm.account_sign_in(password, kdf)),
    };
    await this.finish();
  }
  enterCode = (code: string) => this.finish(code);

  private async finish(code?: string) {
    if (!this.waiting)
      throw new PacCryptError("expired", "Enter your password again.");
    const r = await this.json<{
      account: Account;
      keyring: string;
      tokens: Tokens;
    }>(
      "POST",
      "/auth/login",
      {
        ...this.waiting,
        code,
        clientId: this.o.clientId,
        device: this.o.device ?? "",
      },
      false,
    );
    this.waiting = null;
    const { id, createdOn } = r.account;
    core(() =>
      wasm.account_unlock(r.keyring, `pc:${id}`, createdOn, this.o.clientId),
    );
    this.account = r.account;
    await this.keep(r.tokens);
    await this.load();
  }

  /** Continues a session after a restart. The vault stays locked until `unlock`. */
  async resume(refreshToken: string): Promise<void> {
    this.tokens = { access: "", refresh: refreshToken, until: 0 };
    this.account = (
      await this.json<{ account: Account }>("GET", "/account")
    ).account;
  }

  async unlock(password: string): Promise<void> {
    const { id, createdOn } = this.account ?? {};
    if (!id || !createdOn)
      throw new PacCryptError("not_signed_in", "Sign in first.", 401);
    const { data } = await this.json<{ data: string }>("GET", "/vault/keyring");
    core(() =>
      wasm.profile_unlock(
        data,
        `pc:${id}`,
        createdOn,
        password,
        this.o.clientId,
      ),
    );
    await this.load();
  }

  /** Wipes the keys from memory. The session goes on. */
  lock(): void {
    wasm.profile_lock();
    wasm.keys_clear();
    this.revs.clear();
    this.unsaved.clear();
  }

  async signOut(): Promise<void> {
    this.lock();
    try {
      await this.request("POST", "/auth/logout");
    } catch (e) {
      if (!(e instanceof PacCryptError) || e.code !== "not_signed_in") throw e;
    }
    this.tokens = this.account = null;
    await this.o.onRefreshToken?.(null);
  }

  // ---- the vault

  private async load() {
    const { slots } = await this.json<{
      slots: { slot: Section | "keyring"; rev: number }[];
    }>("GET", "/vault");
    this.revs.clear();
    for (const slot of SECTIONS) {
      if (!slots.some((s) => s.slot === slot)) {
        core(() => wasm.profile_load(slot, undefined));
        this.revs.set(slot, 0);
        continue;
      }
      const s = await this.json<{ rev: number; data: string }>(
        "GET",
        `/vault/${slot}`,
      );
      core(() => wasm.profile_load(slot, s.data));
      this.revs.set(slot, s.rev);
    }
  }

  /** What a section holds. Passwords and other secrets are left out: ask for each with `reveal`. */
  items = (section: Exclude<Section, "profile">): Item[] =>
    core(() => wasm.profile_view(section)) as Item[];
  reveal = (section: Section, id: string, field: string): string =>
    core(() => wasm.profile_reveal(section, id, field));

  /** Adds an item, or changes the one with its `id`. Returns the id once it is saved. */
  async put(section: Section, item: Partial<Item>): Promise<string> {
    const id = core(() => wasm.profile_put(section, item, Date.now()));
    await this.save();
    return id;
  }
  async remove(section: Section, id: string): Promise<void> {
    core(() => wasm.profile_delete(section, id, Date.now()));
    await this.save();
  }

  /** The current codes of every authenticator entry. The secrets stay in the core. */
  codes = () =>
    core(() => wasm.vault_totp_codes(Date.now())) as {
      id: string;
      code: string;
    }[];

  /** Picks up changes from other devices, and sends any that are waiting here. */
  async sync(): Promise<void> {
    const { slots } = await this.json<{
      slots: { slot: Section | "keyring"; rev: number }[];
    }>("GET", "/vault");
    for (const s of slots)
      if (
        s.slot !== "keyring" &&
        this.revs.has(s.slot) &&
        s.rev !== this.revs.get(s.slot)
      )
        await this.merge(s.slot);
    await this.save();
  }

  private async merge(slot: Section) {
    const s = await this.json<{ rev: number; data: string }>(
      "GET",
      `/vault/${slot}`,
    );
    core(() => wasm.profile_merge(slot, s.data));
    this.revs.set(slot, s.rev);
  }

  private save(): Promise<void> {
    const job = this.saving.then(() => this.write());
    this.saving = job.catch(() => undefined);
    return job;
  }
  private async write() {
    for (const slot of core(() => wasm.profile_dirty()) as Section[])
      this.unsaved.add(slot);
    for (const slot of [...this.unsaved])
      for (let tries = 0; ; tries++) {
        const data = core(() => wasm.profile_seal(slot, Date.now()));
        try {
          const body = { baseRev: this.revs.get(slot) ?? 0, data };
          this.revs.set(
            slot,
            (await this.json<{ rev: number }>("PUT", `/vault/${slot}`, body))
              .rev,
          );
          this.unsaved.delete(slot);
          break;
        } catch (e) {
          // Another device saved first: take its changes in, then try again with both.
          if (
            !(e instanceof PacCryptError) ||
            e.code !== "conflict" ||
            tries === 4
          )
            throw e;
          await this.merge(slot);
        }
      }
  }

  // ---- hosted PacShares

  async upload(
    file: Blob,
    limits: { hours?: number; maxDownloads?: number } = {},
  ): Promise<HostedShare> {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(limits)) if (v) q.set(k, String(v));
    return (await (
      await this.request("POST", `/shares?${q}`, file)
    ).json()) as HostedShare;
  }
  shares = async () =>
    (await this.json<{ shares: HostedShare[] }>("GET", "/shares")).shares;
  endShare = async (id: string) =>
    void (await this.request("DELETE", `/shares/${id}`));
  /** Emails the link only. Pass the passwords on another way. */
  emailShare = (id: string, to: string[]) =>
    this.json<{ sent: number; failed: string[] }>(
      "POST",
      `/shares/${id}/email`,
      { to },
    );

  /** The encrypted file behind a `#ps2.…` link, for `openShare`. Counts as one download. */
  async download(link: string): Promise<Blob> {
    const id = /(?:#ps2\.|^)([\w-]{22})$/.exec(link)?.[1];
    if (!id) throw new PacCryptError("invalid", "That isn't a PacShare link.");
    return (
      await this.request("GET", `/shares/${id}/data`, undefined, false)
    ).blob();
  }

  // ---- signing in through PacCrypt's approval page (integrations; PacShare only)

  /** Send the user to `url`. Keep `verifier` and `state` until they come back. */
  async authorizeUrl(
    redirectUri: string,
  ): Promise<{ url: string; verifier: string; state: string }> {
    const [verifier, state] = [random(32), random(16)];
    const hash = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(verifier),
    );
    const q = new URLSearchParams({
      client_id: this.o.clientId,
      redirect_uri: redirectUri,
      code_challenge: b64url(new Uint8Array(hash)),
      state,
    });
    return { url: `${this.o.origin}/authorize?${q}`, verifier, state };
  }

  /** `back` is the whole address the user came back to. */
  async authorized(
    back: string,
    redirectUri: string,
    kept: { verifier: string; state: string },
  ) {
    const q = new URL(back).searchParams;
    if (!q.get("code") || q.get("state") !== kept.state)
      throw new PacCryptError("refused", "PacCrypt was not connected.");
    await this.keep(
      await this.json<Tokens>(
        "POST",
        "/oauth/token",
        {
          code: q.get("code"),
          clientId: this.o.clientId,
          redirectUri,
          codeVerifier: kept.verifier,
        },
        false,
      ),
    );
  }
}

const SECTIONS: Section[] = [
  "profile",
  "vault",
  "contacts",
  "notes",
  "history",
  "inbox",
];
