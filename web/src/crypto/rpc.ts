/** Wire format between the UI thread and the crypto worker. */
export interface RpcRequest {
  id: number;
  method: string;
  args: unknown[];
}
export type RpcResponse =
  { id: number; ok: true; result: unknown } | { id: number; ok: false; error: string; code?: string };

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
