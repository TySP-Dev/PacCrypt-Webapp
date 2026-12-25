/**
 * Typed RPC client for the crypto worker: `await crypto.encryptText('aes_gcm', text, pw, 200000)`.
 * For progress, use `withProgress(onProgress).encryptFile(...)`.
 */
import type { Handlers } from './handlers';
import { CryptoError, splitError, type RpcRequest, type RpcResponse } from './rpc';

type DropCtx<F> = F extends (ctx: never, ...a: infer A) => infer R ? (...a: A) => Promise<Awaited<R>> : never;
export type CryptoClient = { [K in keyof Handlers]: DropCtx<Handlers[K]> };

interface Pending {
  resolve: (v: unknown) => void;
  reject: (e: unknown) => void;
  onProgress?: (p: number) => void;
}

let worker: Worker | null = null;
let nextId = 1;
const pending = new Map<number, Pending>();

function getWorker(): Worker {
  if (worker) return worker;
  worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module', name: 'paccrypt-crypto' });
  worker.onmessage = (ev: MessageEvent<RpcResponse>) => {
    const msg = ev.data;
    const p = pending.get(msg.id);
    if (!p) return;
    if ('progress' in msg) {
      p.onProgress?.(msg.progress);
      return;
    }
    pending.delete(msg.id);
    if (msg.ok) p.resolve(msg.result);
    else {
      const { code, message } = splitError(msg.error);
      p.reject(new CryptoError(code, message));
    }
  };
  worker.onerror = (ev) => {
    for (const p of pending.values())
      p.reject(new CryptoError('error', ev.message || 'crypto worker failed'));
    pending.clear();
  };
  return worker;
}

/** Starts the worker early, so its first real call doesn't wait for WASM to load. */
export function warmCrypto(): void {
  if (typeof Worker !== 'undefined') getWorker();
}

function invoke(method: string, args: unknown[], onProgress?: (p: number) => void): Promise<unknown> {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject, onProgress });
    const req: RpcRequest = { id, method, args };
    getWorker().postMessage(req);
  });
}

function client(onProgress?: (p: number) => void): CryptoClient {
  return new Proxy({} as CryptoClient, {
    get:
      (_t, method: string) =>
      (...args: unknown[]) =>
        invoke(method, args, onProgress),
  });
}

export const crypto: CryptoClient = client();

export function withProgress(onProgress: (p: number) => void): CryptoClient {
  return client(onProgress);
}

/**
 * Panic lock: stops the worker, which wipes every key handle and stream in WASM memory.
 * The next call starts a fresh worker.
 */
export function terminateCrypto(): void {
  worker?.terminate();
  worker = null;
  for (const p of pending.values()) p.reject(new CryptoError('locked', 'crypto worker stopped'));
  pending.clear();
}
