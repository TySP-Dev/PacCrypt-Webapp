/** Calls to PacCrypt's own server (docs/api/openapi.yaml). Every failure is an ApiError. */

export class ApiError extends Error {
  constructor(
    public code: string,
    message: string,
    public status = 0,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

const BASE = '/api/v1';
const DOWN = "The PacCrypt server can't be reached. Check your connection and try again.";

/** `body`: a Blob is sent as it is, anything else as JSON. */
export async function request(
  method: string,
  path: string,
  body?: unknown,
  timeoutMs = 20_000,
): Promise<Response> {
  const raw = body instanceof Blob;
  const headers: Record<string, string> = { 'x-paccrypt': '1' };
  if (body !== undefined) headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json';
  let r: Response;
  try {
    r = await fetch(BASE + path, {
      method,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: AbortSignal.timeout(timeoutMs),
      ...(body === undefined ? {} : { body: raw ? body : JSON.stringify(body) }),
    });
  } catch {
    throw new ApiError('unavailable', DOWN);
  }
  if (r.ok) return r;
  const e = (await r.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null;
  // Without our own error shape it isn't our server answering (a proxy, or a static host).
  if (!e?.error?.code) throw new ApiError('unavailable', DOWN, r.status);
  throw new ApiError(e.error.code, e.error.message ?? 'That did not work.', r.status);
}

export async function api<T>(method: string, path: string, body?: unknown, timeoutMs?: number): Promise<T> {
  const r = await request(method, path, body, timeoutMs);
  try {
    return (await r.json()) as T;
  } catch {
    throw new ApiError('unavailable', DOWN, r.status);
  }
}
