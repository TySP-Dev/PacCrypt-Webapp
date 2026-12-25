import { describe, expect, it } from 'vitest';
import { keepSame } from './same';

const item = (id: string, name = id) => ({ id, type: 'login', name, updatedAt: 1 });

describe('keepSame', () => {
  it('keeps the whole list when nothing changed', () => {
    const old = [item('a'), item('b')];
    expect(keepSame(old, [item('a'), item('b')])).toBe(old);
  });
  it('replaces only the entry that changed', () => {
    const old = [item('a'), item('b')];
    const out = keepSame(old, [item('a'), item('b', 'new')]);
    expect(out[0]).toBe(old[0]);
    expect(out[1]).toMatchObject({ name: 'new' });
  });
  it('follows a new order, additions and removals', () => {
    const old = [item('a'), item('b')];
    expect(keepSame(old, [item('b'), item('a')]).map((i) => i.id)).toEqual(['b', 'a']);
    expect(keepSame(old, [item('c'), item('a')]).map((i) => i.id)).toEqual(['c', 'a']);
    expect(keepSame(old, [item('b')])).toHaveLength(1);
  });
});
