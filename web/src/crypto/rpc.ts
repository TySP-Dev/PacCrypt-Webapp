/** Wire format between the UI thread and the crypto worker. */
export interface RpcRequest {
  id: number;
  method: string;
  args: unknown[];
}
export type RpcResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; error: string }
  | { id: number; progress: number };

/** Errors thrown by the core arrive as "code: message"; split them for the UI. */
export function splitError(raw: string): { code: string; message: string } {
  const m = /^([a-z_]+): (.*)$/s.exec(raw);
  return m ? { code: m[1]!, message: m[2]! } : { code: 'error', message: raw };
}

export class CryptoError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
    this.name = 'CryptoError';
  }
}

/** Friendly text for core error codes. */
export function describeError(e: unknown): string {
  if (e instanceof CryptoError) {
    switch (e.code) {
      case 'bad_password':
        return 'Wrong password or key, or the data was changed.';
      case 'invalid':
        return `That doesn't look right: ${e.message}.`;
      case 'bad_key':
        return `Key problem: ${e.message}.`;
      case 'locked':
        return 'PacCrypt is locked. Unlock it and try again.';
      default:
        return e.message;
    }
  }
  return e instanceof Error ? e.message : String(e);
}
