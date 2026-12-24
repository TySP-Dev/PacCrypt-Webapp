/** Typed RPC client for the crypto worker: `await crypto.hello('pixelfox')`. */
import type { Handlers } from './handlers';
import { CryptoError, splitError, type RpcRequest, type RpcResponse } from './rpc';

type Async<F> = F extends (...a: infer A) => infer R ? (...a: A) => Promise<Awaited<R>> : never;
export type CryptoClient = { [K in keyof Handlers]: Async<Handlers[K]> };

let worker: Worker | null = null;
let nextId = 1;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>();

function getWorker(): Worker {
  if (worker) return worker;
  worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module', name: 'paccrypt-crypto' });
  worker.onmessage = (ev: MessageEvent<RpcResponse>) => {
    const msg = ev.data;
    const p = pending.get(msg.id);
    if (!p) return;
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

function invoke(method: string, args: unknown[]): Promise<unknown> {
  const id = nextId++;
  const transfer: Transferable[] = [];
  for (const a of args)
    if (a instanceof Uint8Array && a.byteOffset === 0) transfer.push(a.buffer as ArrayBuffer);
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    const req: RpcRequest = { id, method, args };
    getWorker().postMessage(req, transfer);
  });
}

export const crypto: CryptoClient = new Proxy({} as CryptoClient, {
  get:
    (_t, method: string) =>
    (...args: unknown[]) =>
      invoke(method, args),
});

/** Stops the worker, which drops every key handle it holds (used by panic lock). */
export function terminateCrypto(): void {
  worker?.terminate();
  worker = null;
  for (const p of pending.values()) p.reject(new CryptoError('locked', 'crypto worker stopped'));
  pending.clear();
}
