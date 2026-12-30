/**
 * Where encrypted slots live. PacCrypt accounts: our server. Patchwork-only players: Patchwork
 * cloud saves. Both keep an IndexedDB copy of the ciphertext for offline use. Guests: this
 * browser's localStorage. Everywhere, only envelopes (ciphertext) and the keyring are stored.
 */
import { pw, PwError, toPwError } from '../patchwork/pw';
import { api } from '../net/api';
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
  /** The offline copy, where there is one. */
  cached?(slot: string): Promise<string | null>;
  /** What to call it in messages. */
  service: string;
  /** Replaces the keys and the sign-in proof in one step. Only on PacCrypt's server. */
  rekey?(proof: string, k: { keyring: string; authKey: string; recoveryAuth: string }): Promise<SlotInfo>;
}

type Envelope = Record<string, unknown>;
/** Sections stored inside another section's slot, each still its own encrypted envelope. */
interface Packed {
  /** Changes whenever the slot's own section does (its `updatedAt` also moves with the guests). */
  at: string;
  parts: Record<string, { at: string; env: Envelope }>;
}
type Doc = Envelope & { packed?: Packed };

const stamp = () => `${new Date().toISOString()}-${window.crypto.getRandomValues(new Uint32Array(1))[0]}`;
const codeOf = (e: unknown) => (e as { code?: string }).code;

/**
 * Patchwork cloud saves. A game gets 3 slots unless a dev raises it, and PacCrypt has 7 sections,
 * so sections that don't get a slot travel inside one that did (`packed`). A slot of its own
 * always wins over a packed copy, and a section moves out as soon as there is room.
 */
export class CloudBackend implements Backend {
  kind = 'cloud' as const;
  service = 'Patchwork';
  private limits = { slots: 0, slotBytes: 0 };
  /** Every real slot except the keyring, as last seen. */
  private docs = new Map<string, { updatedAt: string; doc: Doc }>();
  constructor(public owner: string) {}

  /** Lists the real slots and loads the ones that changed. */
  private async refresh(): Promise<SlotInfo[]> {
    const { saves, slots, slotBytes } = await pw((s) => s.saves.list());
    this.limits = { slots, slotBytes };
    for (const slot of [...this.docs.keys()]) if (!saves.some((s) => s.slot === slot)) this.docs.delete(slot);
    // Together, not one after another: each load is a round trip.
    await Promise.all(
      saves
        .filter((s) => s.slot !== 'keyring' && this.docs.get(s.slot)?.updatedAt !== s.updatedAt)
        .map(async ({ slot, updatedAt }) => {
          const v = await pw((s) => s.saves.load<Doc | string>(slot));
          if (v) this.docs.set(slot, { updatedAt, doc: typeof v === 'string' ? (JSON.parse(v) as Doc) : v });
        }),
    );
    return saves;
  }

  /** The newest packed copy of a section that has no slot of its own. */
  private part(slot: string) {
    let best: { host: string; at: string; env: Envelope } | null = null;
    if (!this.docs.has(slot))
      for (const [host, { doc }] of this.docs) {
        const p = doc.packed?.parts[slot];
        if (p && (!best || p.at > best.at)) best = { host, ...p };
      }
    return best;
  }

  private async write(slot: string, doc: Doc) {
    const r = await pw((s) => s.saves.save(slot, doc));
    this.docs.set(slot, { updatedAt: r.updatedAt, doc });
    return r;
  }

  /** Clears packed copies that are no longer used. They are ignored anyway, so failing is fine. */
  private async unpack(slot: string, except?: string) {
    for (const [host, { doc }] of [...this.docs]) {
      if (host === except || !doc.packed?.parts[slot]) continue;
      const parts = { ...doc.packed.parts };
      delete parts[slot];
      await this.write(host, { ...doc, packed: { ...doc.packed, parts } }).catch(() => undefined);
    }
  }

  private keep(slot: string, json: string) {
    void idb.set(`cache:${this.owner}:${slot}`, json).catch(() => undefined);
  }

  private own(doc: Doc): string {
    const env = { ...doc };
    delete env.packed;
    return JSON.stringify(env);
  }

  async list() {
    const real = await this.refresh();
    const saves = real.map((s) => {
      const doc = this.docs.get(s.slot)?.doc;
      return doc?.packed ? { ...s, updatedAt: doc.packed.at, bytes: this.own(doc).length } : s;
    });
    const guests = new Set([...this.docs.values()].flatMap((d) => Object.keys(d.doc.packed?.parts ?? {})));
    for (const slot of guests) {
      const p = this.part(slot);
      if (p) saves.push({ slot, updatedAt: p.at, bytes: JSON.stringify(p.env).length });
    }
    return { ...this.limits, saves };
  }

  async load(slot: string) {
    let json: string | null;
    if (slot === 'keyring') {
      const v = await pw((s) => s.saves.load<unknown>(slot));
      json = v === null || v === undefined ? null : typeof v === 'string' ? v : JSON.stringify(v);
    } else {
      if (!this.limits.slots) await this.refresh();
      const doc = this.docs.get(slot)?.doc;
      const p = this.part(slot);
      json = doc ? this.own(doc) : p ? JSON.stringify(p.env) : null;
    }
    if (json !== null) this.keep(slot, json);
    return json;
  }

  async save(slot: string, json: string) {
    const r = await this.put(slot, JSON.parse(json) as Envelope, json.length);
    this.keep(slot, json);
    return r;
  }

  // Saved as an object so the save schema in patchwork.json can check its shape.
  private async put(slot: string, env: Envelope, bytes: number): Promise<SlotInfo> {
    if (slot === 'keyring') return pw((s) => s.saves.save(slot, env));
    // Fresh first: another device may have packed something into the slot we are about to write.
    const real = await this.refresh();
    const packed = this.docs.get(slot)?.doc.packed;
    if (packed) {
      const at = stamp();
      await this.write(slot, { ...env, packed: { at, parts: packed.parts } });
      return { slot, updatedAt: at, bytes };
    }
    let full: unknown = Object.assign(new Error('too_many_slots'), { code: 'too_many_slots' });
    if (this.docs.has(slot) || real.length < this.limits.slots) {
      try {
        const r = await this.write(slot, env);
        await this.unpack(slot);
        return r;
      } catch (e) {
        if (codeOf(e) !== 'too_many_slots') throw e;
        full = e;
      }
    }
    // No slot left. Stay where it is if it was packed before, else prefer the emptiest slot.
    const home = this.part(slot)?.host;
    const size = (h: string) => (h === home ? -1 : JSON.stringify(this.docs.get(h)!.doc).length);
    for (const host of [...this.docs.keys()].sort((a, b) => size(a) - size(b))) {
      const { doc, updatedAt } = this.docs.get(host)!;
      const at = stamp();
      const parts = { ...doc.packed?.parts, [slot]: { at, env } };
      try {
        await this.write(host, { ...doc, packed: { at: doc.packed?.at ?? updatedAt, parts } });
        await this.unpack(slot, host);
        return { slot, updatedAt: at, bytes };
      } catch (e) {
        if (codeOf(e) !== 'too_large') throw e;
        full = e;
      }
    }
    throw full;
  }

  async remove(slot: string) {
    await pw((s) => s.saves.delete(slot));
    this.docs.delete(slot);
    await this.unpack(slot);
    await idb.del(`cache:${this.owner}:${slot}`).catch(() => undefined);
  }
  /** Offline copy, used when Patchwork can't be reached. */
  cached(slot: string) {
    return idb.get<string>(`cache:${this.owner}:${slot}`).then((v) => v ?? null);
  }
}

/** Like `api`, with the error type the sync already handles. */
const call = <T>(method: string, path: string, body?: unknown) =>
  api<T>(method, path, body, 30_000).catch((e: unknown) => {
    throw toPwError(e);
  });

/**
 * A PacCrypt account's vault. Each save names the revision it was made from, so the server refuses
 * one that would overwrite a change this device hasn't seen (`conflict`); the sync then merges it.
 */
export class ServerBackend implements Backend {
  kind = 'cloud' as const;
  service = 'The PacCrypt server';
  /** The revision of each section this device last loaded or wrote. */
  private revs = new Map<string, number>();
  owner: string;
  constructor(accountId: string) {
    this.owner = `pc:${accountId}`;
  }

  private keep(slot: string, json: string) {
    void idb.set(`cache:${this.owner}:${slot}`, json).catch(() => undefined);
  }

  async list() {
    const r = await call<{ slots: { slot: string; rev: number; bytes: number }[]; slotBytes: number }>(
      'GET',
      '/vault',
    );
    // The revision is what tells versions apart, so it takes the place of the time.
    const saves = r.slots.map((s) => ({ slot: s.slot, updatedAt: `r${s.rev}`, bytes: s.bytes }));
    return { saves, slots: 20, slotBytes: r.slotBytes };
  }

  async load(slot: string) {
    try {
      const r = await call<{ rev: number; data: string }>('GET', `/vault/${slot}`);
      this.revs.set(slot, r.rev);
      this.keep(slot, r.data);
      return r.data;
    } catch (e) {
      if (e instanceof PwError && e.code === 'not_found') {
        this.revs.delete(slot);
        return null;
      }
      throw e;
    }
  }

  async save(slot: string, json: string) {
    const r = await call<{ rev: number; bytes: number }>('PUT', `/vault/${slot}`, {
      baseRev: this.revs.get(slot) ?? 0,
      data: json,
    });
    return this.wrote(slot, json, r.rev);
  }

  private wrote(slot: string, json: string, rev: number): SlotInfo {
    this.revs.set(slot, rev);
    this.keep(slot, json);
    return { slot, updatedAt: `r${rev}`, bytes: json.length };
  }

  async rekey(proof: string, k: { keyring: string; authKey: string; recoveryAuth: string }) {
    const { keyring, authKey, recoveryAuth } = k;
    const r = await call<{ rev: number }>('POST', '/account/rekey', {
      proof,
      keyring,
      authKey,
      recoveryAuth,
    });
    return this.wrote('keyring', keyring, r.rev);
  }

  /** After sign-up or recovery the server already holds this keyring. */
  adopt(json: string, rev: number) {
    return this.wrote('keyring', json, rev);
  }

  async remove(slot: string) {
    await call('DELETE', `/vault/${slot}`);
    this.revs.delete(slot);
    await idb.del(`cache:${this.owner}:${slot}`).catch(() => undefined);
  }

  cached(slot: string) {
    return idb.get<string>(`cache:${this.owner}:${slot}`).then((v) => v ?? null);
  }
}

const LS = 'paccrypt:guest:';

export class LocalBackend implements Backend {
  kind = 'local' as const;
  service = 'this browser';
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
