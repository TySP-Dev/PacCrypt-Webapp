/// <reference lib="webworker" />
/**
 * The crypto worker. It owns the WASM module, so Argon2id, PBKDF2, RSA and file crypto
 * never block the UI, and key material never leaves this thread (opaque handles only).
 */
import init from './pkg/paccrypt_wasm';
import { handlers, type Handlers } from './handlers';
import type { RpcRequest, RpcResponse } from './rpc';

declare const self: DedicatedWorkerGlobalScope;

const ready = init();

self.onmessage = async (ev: MessageEvent<RpcRequest>) => {
  const { id, method, args } = ev.data;
  let reply: RpcResponse;
  const transfer: Transferable[] = [];
  try {
    await ready;
    const fn = handlers[method as keyof Handlers] as ((...a: unknown[]) => unknown) | undefined;
    if (!fn) throw new Error(`invalid: unknown method ${method}`);
    const result = await fn(...args);
    if (result instanceof Uint8Array) transfer.push(result.buffer as ArrayBuffer);
    reply = { id, ok: true, result };
  } catch (e) {
    reply = { id, ok: false, error: e instanceof Error ? e.message : String(e) };
  }
  self.postMessage(reply, transfer);
};
