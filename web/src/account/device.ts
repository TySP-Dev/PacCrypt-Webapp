/**
 * This device: a stable random id, a readable name, and the quick-unlock record.
 * The device secret from WASM is encrypted at once under a **non-extractable** AES-GCM
 * WebCrypto key; the key object is stored in IndexedDB and can never be exported.
 */
import { idb } from './idb';
import { fromB64url } from './b64';

export function deviceId(): string {
  let id = localStorage.getItem('paccrypt:deviceId');
  if (!id) {
    id =
      'd' +
      Array.from(window.crypto.getRandomValues(new Uint8Array(8)), (b) =>
        b.toString(16).padStart(2, '0'),
      ).join('');
    localStorage.setItem('paccrypt:deviceId', id);
  }
  return id;
}

export function deviceName(): string {
  const ua = navigator.userAgent;
  const os = /iPhone/.test(ua)
    ? 'iPhone'
    : /iPad/.test(ua)
      ? 'iPad'
      : /Android/.test(ua)
        ? 'Android'
        : /Mac/.test(ua)
          ? 'Mac'
          : /Windows/.test(ua)
            ? 'Windows'
            : /Linux/.test(ua)
              ? 'Linux'
              : 'Device';
  const br = /Edg\//.test(ua)
    ? 'Edge'
    : /Firefox\//.test(ua)
      ? 'Firefox'
      : /Chrome\//.test(ua)
        ? 'Chrome'
        : /Safari\//.test(ua)
          ? 'Safari'
          : 'Browser';
  return `${os} · ${br}`;
}

export interface QuickRecord {
  wrap: string;
  key: CryptoKey;
  iv: Uint8Array;
  enc: ArrayBuffer;
  tries: number;
  expires: number;
}

const qk = (owner: string) => `quick:${owner}`;
export const MAX_PIN_TRIES = 5;

export async function saveQuick(owner: string, secretB64url: string, wrap: string, expires: number) {
  const key = await window.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const secret = fromB64url(secretB64url);
  const enc = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, secret as BufferSource);
  secret.fill(0);
  const rec: QuickRecord = { wrap, key, iv, enc, tries: 0, expires };
  await idb.set(qk(owner), rec);
}

export async function getQuick(owner: string): Promise<QuickRecord | null> {
  const r = await idb.get<QuickRecord>(qk(owner)).catch(() => undefined);
  if (!r) return null;
  if (Date.now() > r.expires || r.tries >= MAX_PIN_TRIES) {
    await forgetQuick(owner);
    return null;
  }
  return r;
}

/** The device secret, decrypted with the non-extractable key. Zero it after use. */
export async function openQuickSecret(r: QuickRecord): Promise<Uint8Array> {
  return new Uint8Array(
    await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv as BufferSource }, r.key, r.enc),
  );
}

/** Counts a wrong PIN. Returns tries left; the record is deleted at the limit. */
export async function failQuick(owner: string): Promise<number> {
  const r = await idb.get<QuickRecord>(qk(owner));
  if (!r) return 0;
  r.tries += 1;
  if (r.tries >= MAX_PIN_TRIES) {
    await forgetQuick(owner);
    return 0;
  }
  await idb.set(qk(owner), r);
  return MAX_PIN_TRIES - r.tries;
}

export async function resetQuickTries(owner: string) {
  const r = await idb.get<QuickRecord>(qk(owner));
  if (r && r.tries) await idb.set(qk(owner), { ...r, tries: 0 });
}

export async function forgetQuick(owner: string) {
  await idb.del(qk(owner)).catch(() => undefined);
}
