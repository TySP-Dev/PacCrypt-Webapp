/**
 * Where encrypted slots live. Members: Patchwork cloud saves, with an IndexedDB copy of the
 * ciphertext for offline use. Guests: this browser's localStorage. Either way only envelopes
 * (ciphertext) and the keyring are stored, never plaintext.
 */
import { pw } from '../patchwork/pw';
import { idb } from './idb';

export interface SlotInfo {
  slot: string;
  updatedAt: string;
  bytes: number;
}

export interface Backend {
  kind: 'cloud' | 'local';
  /** Who the data belongs to (for the cache and local keys). */
  owner: string;
  list(): Promise<{ saves: SlotInfo[]; slots: number; slotBytes: number }>;
  load(slot: string): Promise<string | null>;
  save(slot: string, json: string): Promise<SlotInfo>;
  remove(slot: string): Promise<void>;
}

export class CloudBackend implements Backend {
  kind = 'cloud' as const;
  constructor(public owner: string) {}
  async list() {
    return pw((s) => s.saves.list());
  }
  async load(slot: string) {
    const v = await pw((s) => s.saves.load<unknown>(slot));
    if (v === null || v === undefined) return null;
    const json = typeof v === 'string' ? v : JSON.stringify(v);
    void idb.set(`cache:${this.owner}:${slot}`, json).catch(() => undefined);
    return json;
  }
  async save(slot: string, json: string) {
    // Saved as an object so the save schema in patchwork.json can check its shape.
    const r = await pw((s) => s.saves.save(slot, JSON.parse(json)));
    void idb.set(`cache:${this.owner}:${slot}`, json).catch(() => undefined);
    return r;
  }
  async remove(slot: string) {
    await pw((s) => s.saves.delete(slot));
    await idb.del(`cache:${this.owner}:${slot}`).catch(() => undefined);
  }
  /** Offline copy, used when Patchwork can't be reached. */
  cached(slot: string) {
    return idb.get<string>(`cache:${this.owner}:${slot}`).then((v) => v ?? null);
  }
}

const LS = 'paccrypt:guest:';

export class LocalBackend implements Backend {
  kind = 'local' as const;
  owner = 'guest';
  async list() {
    const saves: SlotInfo[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i)!;
      if (!k.startsWith(LS) || k.endsWith(':t')) continue;
      const slot = k.slice(LS.length);
      saves.push({
        slot,
        updatedAt: localStorage.getItem(`${k}:t`) ?? '',
        bytes: localStorage.getItem(k)!.length,
      });
    }
    return { saves, slots: 8, slotBytes: 2 * 1024 * 1024 };
  }
  async load(slot: string) {
    return localStorage.getItem(LS + slot);
  }
  async save(slot: string, json: string) {
    const updatedAt = new Date().toISOString();
    try {
      localStorage.setItem(LS + slot, json);
      localStorage.setItem(`${LS}${slot}:t`, updatedAt);
    } catch {
      throw Object.assign(new Error('too_large'), { code: 'too_large' });
    }
    return { slot, bytes: json.length, updatedAt };
  }
  async remove(slot: string) {
    localStorage.removeItem(LS + slot);
    localStorage.removeItem(`${LS}${slot}:t`);
  }
}

export function guestId(): string {
  let id = localStorage.getItem('paccrypt:guestId');
  if (!id) {
    id = Array.from(window.crypto.getRandomValues(new Uint8Array(6)), (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('');
    localStorage.setItem('paccrypt:guestId', id);
  }
  return id;
}

export function hasGuestProfile(): boolean {
  return localStorage.getItem(`${LS}keyring`) !== null;
}

export function wipeGuest() {
  for (let i = localStorage.length - 1; i >= 0; i--) {
    const k = localStorage.key(i)!;
    if (k.startsWith(LS)) localStorage.removeItem(k);
  }
}
