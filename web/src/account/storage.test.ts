import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CloudBackend } from './storage';

const SECTIONS = ['profile', 'vault', 'notes', 'contacts', 'history', 'inbox'];
const env = (kind: string, ct: string) => JSON.stringify({ v: 1, kind, rev: 1, nonce: 'n', ct });

/** Patchwork's saves with a slot limit, as in its server (`putSave`). */
let slots: number;
let slotBytes: number;
let store: Map<string, { data: unknown; updatedAt: string }>;
let tick = 0;
const fail = (code: string) => Promise.reject(Object.assign(new Error(code), { code }));

beforeEach(() => {
  slots = 3;
  slotBytes = 1e6;
  store = new Map();
  window.Patchwork = {
    saves: {
      list: async () => ({
        slots,
        slotBytes,
        saves: [...store].map(([slot, s]) => ({ slot, updatedAt: s.updatedAt, bytes: 1 })),
      }),
      load: async (slot: string) => structuredClone(store.get(slot)?.data ?? null),
      save: (slot: string, data: unknown) => {
        if (JSON.stringify(data).length > slotBytes) return fail('too_large');
        if (!store.has(slot) && store.size >= slots) return fail('too_many_slots');
        const updatedAt = `t${++tick}`;
        store.set(slot, { data: structuredClone(data), updatedAt });
        return Promise.resolve({ slot, bytes: 1, updatedAt });
      },
      delete: async (slot: string) => ({ deleted: store.delete(slot) }),
    },
  } as never;
});
afterEach(() => {
  delete window.Patchwork;
});

async function fill(b: CloudBackend, tag = '') {
  await b.save('keyring', env('keyring', 'k'));
  for (const s of SECTIONS) await b.save(s, env(s, s + tag));
}
async function check(tag = '') {
  const b = new CloudBackend('fox');
  const { saves } = await b.list();
  expect(saves.map((s) => s.slot).sort()).toEqual(['keyring', ...SECTIONS].sort());
  for (const s of SECTIONS) expect(await b.load(s)).toBe(env(s, s + tag));
}

describe('cloud saves with few slots', () => {
  it.each([2, 3, 5, 8])('keeps every section with %i slots', async (n) => {
    slots = n;
    await fill(new CloudBackend('fox'));
    expect(store.size).toBe(Math.min(n, 7));
    await check();
    await fill(new CloudBackend('fox'), '-edited');
    await check('-edited');
  });

  it('gives each section its own slot once there is room', async () => {
    await fill(new CloudBackend('fox'));
    slots = 8;
    await fill(new CloudBackend('fox'), '-2');
    expect(store.size).toBe(7);
    await check('-2');
    for (const s of store.values()) expect(JSON.stringify(s.data)).not.toContain('"env"');
  });

  it('only reports the section that changed', async () => {
    const a = new CloudBackend('fox');
    await fill(a);
    const seen = new Map((await a.list()).saves.map((s) => [s.slot, s.updatedAt]));
    const other = new CloudBackend('fox');
    const r = await other.save('notes', env('notes', 'new'));
    const changed = (await a.list()).saves.filter((s) => seen.get(s.slot) !== s.updatedAt);
    expect(changed).toMatchObject([{ slot: 'notes', updatedAt: r.updatedAt }]);
    expect(await a.load('notes')).toBe(env('notes', 'new'));
  });

  it('two devices writing the same slot keep each other’s sections', async () => {
    const a = new CloudBackend('fox');
    const b = new CloudBackend('fox');
    await fill(a);
    await b.list();
    for (const [i, s] of SECTIONS.entries()) await (i % 2 ? a : b).save(s, env(s, `${s}-x`));
    await check('-x');
  });

  it('moves on when a slot is full, and says so when all are', async () => {
    const big = 'x'.repeat(600);
    slotBytes = 1000;
    const b = new CloudBackend('fox');
    await b.save('keyring', env('keyring', 'k'));
    await b.save('profile', env('profile', big));
    await b.save('vault', env('vault', 'small'));
    await b.save('notes', env('notes', big));
    expect(await new CloudBackend('fox').load('notes')).toBe(env('notes', big));
    await expect(b.save('contacts', env('contacts', big))).rejects.toMatchObject({ code: 'too_large' });
    expect(await new CloudBackend('fox').load('notes')).toBe(env('notes', big));
  });
});
