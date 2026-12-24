/** File encryption inside the worker: chunked v2 (PCF2) streaming, or the v1 single-shot layout. */
import * as wasm from './pkg/paccrypt_wasm';
import type { Ctx } from './ctx';
import type { AlgId, FileEncryptOptions, FileResult } from './types';

const CHUNK = 1024 * 1024;
/** v1-format files are processed in one piece, so cap them. */
export const V1_MAX_BYTES = 512 * 1024 * 1024;
const V1_SUFFIX = /\.(aes_gcm|aes_cbc|xchacha)\.encrypted$/;
const V2_SUFFIX = /\.paccrypt$/;

async function read(blob: Blob, start: number, end: number): Promise<Uint8Array> {
  return new Uint8Array(await blob.slice(start, end).arrayBuffer());
}

export async function encryptFile(
  ctx: Ctx,
  file: Blob,
  name: string,
  o: FileEncryptOptions,
): Promise<FileResult> {
  const format = o.algorithm === 'aes_cbc' ? 'v1' : o.format;
  if (format === 'v1') {
    if (file.size > V1_MAX_BYTES)
      throw new Error('invalid: v1-format files are limited to 512 MB; use the v2 format');
    ctx.progress(0.1);
    const out = wasm.file_encrypt_v1(o.algorithm, await read(file, 0, file.size), o.password, o.iterations);
    ctx.progress(1);
    return {
      blob: new Blob([out as BlobPart]),
      name: `${name}.${o.algorithm}.encrypted`,
      format,
      algorithm: o.algorithm,
    };
  }
  const h = wasm.stream_encrypt_begin(o.password, o.algorithm, o.memoryMiB, CHUNK);
  try {
    const parts: BlobPart[] = [wasm.stream_header(h) as BlobPart];
    const n = Math.max(1, Math.ceil(file.size / CHUNK));
    for (let i = 0; i < n; i++) {
      const chunk = await read(file, i * CHUNK, Math.min(file.size, (i + 1) * CHUNK));
      parts.push(wasm.stream_push(h, chunk, i === n - 1) as BlobPart);
      ctx.progress((i + 1) / n);
    }
    return { blob: new Blob(parts), name: `${name}.paccrypt`, format, algorithm: o.algorithm };
  } finally {
    wasm.stream_free(h);
  }
}

function plainName(name: string): string {
  return (
    name
      .replace(V2_SUFFIX, '')
      .replace(V1_SUFFIX, '')
      .replace(/\.encrypted$/, '') || 'decrypted'
  );
}

export async function decryptFile(
  ctx: Ctx,
  file: Blob,
  name: string,
  password: string,
  iterations: number,
  algorithm?: AlgId,
): Promise<FileResult> {
  const head = await read(file, 0, Math.min(file.size, 128));
  if (wasm.file_is_v2(head)) {
    const begin = wasm.stream_decrypt_begin(password, head) as {
      handle: number;
      headerLen: number;
      chunkLen: number;
      algorithm: AlgId;
    };
    try {
      const body = file.size - begin.headerLen;
      const n = Math.max(1, Math.ceil(body / begin.chunkLen));
      const parts: BlobPart[] = [];
      for (let i = 0; i < n; i++) {
        const start = begin.headerLen + i * begin.chunkLen;
        const chunk = await read(file, start, Math.min(file.size, start + begin.chunkLen));
        parts.push(wasm.stream_push(begin.handle, chunk, i === n - 1) as BlobPart);
        ctx.progress((i + 1) / n);
      }
      return { blob: new Blob(parts), name: plainName(name), format: 'v2', algorithm: begin.algorithm };
    } finally {
      wasm.stream_free(begin.handle);
    }
  }
  if (file.size > V1_MAX_BYTES) throw new Error('invalid: file is too large for the v1 format');
  const fromName = V1_SUFFIX.exec(name)?.[1] as AlgId | undefined;
  const candidates: AlgId[] = algorithm
    ? [algorithm]
    : fromName
      ? [fromName]
      : ['aes_gcm', 'xchacha', 'aes_cbc'];
  const data = await read(file, 0, file.size);
  let last: unknown = new Error('invalid: not a PacCrypt file');
  for (const [i, alg] of candidates.entries()) {
    try {
      ctx.progress((i + 0.5) / candidates.length);
      const out = wasm.file_decrypt_v1(alg, data, password, iterations);
      ctx.progress(1);
      return { blob: new Blob([out as BlobPart]), name: plainName(name), format: 'v1', algorithm: alg };
    } catch (e) {
      last = e;
    }
  }
  throw last;
}
