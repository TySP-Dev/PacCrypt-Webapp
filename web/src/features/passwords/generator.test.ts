import { describe, expect, it } from 'vitest';
import { cleanOptions } from './generator';

const base = {
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
  exclude: '',
};

describe('saved password options', () => {
  it('keeps good values', () => {
    expect(cleanOptions({ length: 32, symbols: false }, base)).toEqual({
      ...base,
      length: 32,
      symbols: false,
    });
  });
  it('ignores or limits bad ones', () => {
    for (const bad of [null, undefined, 'x', 7, []]) expect(cleanOptions(bad, base)).toEqual(base);
    expect(cleanOptions({ length: 1e9, lower: 'no', evil: 1 }, base)).toEqual({ ...base, length: 64 });
    expect(cleanOptions({ length: 1 }, base).length).toBe(8);
    expect(cleanOptions({ length: 9.5 }, base).length).toBe(20);
  });
});
