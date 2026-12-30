/**
 * Typed access to window.Patchwork with one error type and one retry policy.
 * Unframed (or with no SDK at all) every call fails with `unavailable`, and the app falls
 * back to local mode (PLAN §2).
 */
import type { PatchworkSDK, PwErrorCode, PwReady } from './types';

export class PwError extends Error {
  constructor(public code: PwErrorCode) {
    super(code);
    this.name = 'PwError';
  }
}

const KNOWN: PwErrorCode[] = [
  'unavailable',
  'not_signed_in',
  'not_verified',
  'refused',
  'invalid',
  'not_found',
  'too_large',
  'too_many_slots',
  'rate_limited',
  'busy',
  'error',
  'timeout',
  'conflict',
];

export function toPwError(e: unknown): PwError {
  if (e instanceof PwError) return e;
  const code = (e as { code?: string } | null)?.code;
  return new PwError(KNOWN.includes(code as PwErrorCode) ? (code as PwErrorCode) : 'error');
}

export function sdk(): PatchworkSDK | null {
  return typeof window !== 'undefined' && window.Patchwork ? window.Patchwork : null;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Runs an SDK call. `rate_limited` and `busy` are retried with backoff (up to `retries` times);
 * every other failure is thrown as a PwError for the caller to handle.
 */
export async function pw<T>(fn: (sdk: PatchworkSDK) => Promise<T>, retries = 3): Promise<T> {
  const s = sdk();
  if (!s) throw new PwError('unavailable');
  for (let attempt = 0; ; attempt++) {
    try {
      return await fn(s);
    } catch (e) {
      const err = toPwError(e);
      if ((err.code === 'rate_limited' || err.code === 'busy') && attempt < retries) {
        await sleep((err.code === 'rate_limited' ? 2500 : 400) * 2 ** attempt);
        continue;
      }
      throw err;
    }
  }
}

/** Like pw(), but resolves null on failure. For optional extras (stats, achievements). */
export async function pwQuiet<T>(fn: (sdk: PatchworkSDK) => Promise<T>): Promise<T | null> {
  try {
    return await pw(fn, 1);
  } catch {
    return null;
  }
}

const LOCAL: PwReady = {
  framed: false,
  direct: false,
  signedIn: false,
  player: { signedIn: false },
  settings: {},
};

/** pw.ready() with a timeout, so a missing launcher can never hang the boot. */
export async function ready(timeoutMs = 5000): Promise<PwReady> {
  const s = sdk();
  if (!s) return LOCAL;
  try {
    const r = await Promise.race([s.ready(), sleep(timeoutMs).then(() => null)]);
    return r ?? LOCAL;
  } catch {
    return LOCAL;
  }
}

/** The same codes when PacCrypt's own server gave them. */
const SERVER_SAYS: Partial<Record<PwErrorCode, string>> = {
  unavailable: "The PacCrypt server can't be reached.",
  not_signed_in: 'You were signed out. Sign in again.',
  refused: "The PacCrypt server didn't allow that.",
  rate_limited: 'Too many requests. PacCrypt will try again in a moment.',
  busy: 'The PacCrypt server is busy. Try again in a moment.',
  too_large: 'This part of your vault is full. Remove some items or attachments.',
  timeout: "The PacCrypt server didn't answer in time.",
  invalid: 'The PacCrypt server rejected that as invalid.',
  not_found: 'Not found.',
  error: 'Something went wrong on the PacCrypt server. Try again.',
};

/** What to tell the player for each error code (CLAUDE.md: handle every code). */
export function describePwError(code: PwErrorCode, server = false): string {
  const said = server && SERVER_SAYS[code];
  if (said) return said;
  switch (code) {
    case 'unavailable':
      return 'Patchwork is not available here, so PacCrypt is working on this device only.';
    case 'not_signed_in':
      return 'Sign in to Patchwork to use this.';
    case 'not_verified':
      return 'Confirm your email on Patchwork to sync and share.';
    case 'refused':
      return "Patchwork didn't allow that. You can ask again later.";
    case 'rate_limited':
      return 'Too many requests. PacCrypt will try again in a moment.';
    case 'busy':
      return 'Patchwork is busy. Try again in a moment.';
    case 'too_large':
      return 'Your encrypted save is full. Remove some items or attachments.';
    case 'too_many_slots':
      return 'Every save slot is in use.';
    case 'timeout':
      return "Patchwork didn't answer in time.";
    case 'conflict':
      return 'Another device saved first. PacCrypt will merge the changes and try again.';
    case 'invalid':
      return 'Patchwork rejected that request as invalid.';
    case 'not_found':
      return 'Not found on Patchwork.';
    default:
      return 'Something went wrong on Patchwork. Try again.';
  }
}
