/// <reference lib="webworker" />
/**
 * The crypto worker. It owns the WASM module, so Argon2id, PBKDF2, RSA and file crypto
 * never block the UI, and key material never leaves this thread (opaque handles only).
 */
import init from './pkg/paccrypt_wasm';
import { handlers, type Handlers } from './handlers';
import type { Ctx } from './ctx';
import type { RpcRequest, RpcResponse } from './rpc';

declare const self: DedicatedWorkerGlobalScope;

const ready = init();

self.onmessage = async (ev: MessageEvent<RpcRequest>) => {
  const { id, method, args } = ev.data;
  let last = 0;
  const ctx: Ctx = {
    progress(p) {
      const now = performance.now();
      if (p < 1 && now - last < 80) return;
      last = now;
      self.postMessage({ id, progress: Math.max(0, Math.min(1, p)) } satisfies RpcResponse);
    },
  };
  let reply: RpcResponse;
  try {
    await ready;
    const fn = handlers[method as keyof Handlers] as ((...a: unknown[]) => unknown) | undefined;
    if (!fn) throw new Error(`invalid: unknown method ${method}`);
    reply = { id, ok: true, result: await fn(ctx, ...args) };
  } catch (e) {
    reply = { id, ok: false, error: e instanceof Error ? e.message : String(e) };
  }
  self.postMessage(reply);
};
