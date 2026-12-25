/** PacShare in the worker: shares travel as Blobs, so big files aren't copied through JSON. */
import * as wasm from './pkg/paccrypt_wasm';
import type { Ctx } from './ctx';
import type { SharedFile, SharedItem, ShareCreateOptions, ShareCreated, ShareMeta } from './types';

/** Link fragments up to this length (~6 KB) become `#ps1.` links; bigger shares are files. */
export const LINK_MAX = 6 * 1024;
/** The list of names at the start of several files is never longer (`bundle.rs`). */
const HEAD_MAX = 256 * 1024;

export const shareHandlers = {
  async pacshareCreate(
    ctx: Ctx,
    data: Blob | File[],
    o: ShareCreateOptions,
    mib: number,
    now: number,
  ): Promise<ShareCreated> {
    ctx.progress(0.05);
    // Several files travel as one: a list of their names and sizes, then their contents.
    const body = Array.isArray(data)
      ? new Blob([
          wasm.bundle_head(data.map((f) => ({ name: f.name, mime: f.type, size: f.size }))) as BlobPart,
          ...data,
        ])
      : data;
    const bytes = new Uint8Array(await body.arrayBuffer());
    const r = wasm.profile_pacshare_create(bytes, o, mib, LINK_MAX, now) as Omit<ShareCreated, 'blob'>;
    bytes.fill(0);
    const out = wasm.pacshare_take_bytes();
    ctx.progress(1);
    return { ...r, blob: new Blob([out as BlobPart], { type: 'application/octet-stream' }) };
  },

  /** Shares the vault entry `id`. For an authenticator account: its codes for the next `minutes`. `codeId` adds those to a login. */
  pacshareCreateItem(
    ctx: Ctx,
    id: string,
    codeId: string | null,
    minutes: number,
    o: ShareCreateOptions,
    mib: number,
    now: number,
  ): ShareCreated {
    ctx.progress(0.05);
    const r = wasm.profile_pacshare_create_item(id, codeId, minutes, o, mib, LINK_MAX, now) as Omit<
      ShareCreated,
      'blob'
    >;
    const out = wasm.pacshare_take_bytes();
    return { ...r, blob: new Blob([out as BlobPart], { type: 'application/octet-stream' }) };
  },

  /** Opens a link fragment (`#ps1.…`) or a `.pacshare` file with the pickup password. */
  async pacshareOpen(ctx: Ctx, source: Blob | string, pickup: string): Promise<ShareMeta> {
    ctx.progress(0.1);
    const bytes =
      typeof source === 'string'
        ? wasm.pacshare_from_link(source)
        : new Uint8Array(await source.arrayBuffer());
    if (!wasm.pacshare_is(bytes)) throw new Error("invalid: this isn't a PacShare link or file");
    return wasm.pacshare_open(bytes, pickup) as ShareMeta;
  },

  pacshareCheckTotp: (_: Ctx, handle: number, code: string, nowMs: number) =>
    wasm.pacshare_check_totp(handle, code, nowMs),

  pacshareDecrypt(ctx: Ctx, handle: number, encryption: string, release: string, mime: string): Blob {
    ctx.progress(0.2);
    const out = wasm.pacshare_decrypt(handle, encryption, release);
    ctx.progress(1);
    return new Blob([out as BlobPart], { type: mime || 'application/octet-stream' });
  },

  /** The final step for a share of several files. */
  pacshareDecryptFiles(ctx: Ctx, handle: number, encryption: string, release: string): SharedFile[] {
    ctx.progress(0.2);
    const out = wasm.pacshare_decrypt(handle, encryption, release);
    const { from, files } = wasm.bundle_index(out.subarray(0, HEAD_MAX), out.length) as {
      from: number;
      files: { name: string; mime: string; size: number }[];
    };
    let at = from;
    const list = files.map((f) => {
      const blob = new Blob([out.subarray(at, at + f.size) as BlobPart], {
        type: 'application/octet-stream',
      });
      at += f.size;
      return { name: f.name, blob };
    });
    out.fill(0);
    ctx.progress(1);
    return list;
  },

  /** The final step for a shared vault entry. It stays in WASM. */
  pacshareOpenItem(ctx: Ctx, handle: number, encryption: string, release: string): SharedItem {
    ctx.progress(0.2);
    return wasm.pacshare_open_item(handle, encryption, release) as SharedItem;
  },
};
