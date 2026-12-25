import type { Item } from './profile';

/**
 * The view of a section comes back from WASM as all-new objects. Entries that didn't change keep
 * their old object, so only the rows that did change are drawn again.
 */
export function keepSame(old: Item[], next: Item[]): Item[] {
  const was = new Map(old.map((i) => [i.id, i]));
  const out = next.map((i) => {
    const o = was.get(i.id);
    return o && JSON.stringify(o) === JSON.stringify(i) ? o : i;
  });
  return out.length === old.length && out.every((i, k) => i === old[k]) ? old : out;
}
