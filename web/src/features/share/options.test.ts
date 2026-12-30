import { describe, expect, it } from 'vitest';
import { minutesText } from './attached';
import { cleanShareOptions } from './options';

describe('PacShare options', () => {
  const base = {
    kind: 'file',
    release: true,
    totp: false,
    expiry: 7,
    keep: 'generated',
    host: true,
    downloads: 0,
  };
  it('falls back to the defaults for anything odd', () => {
    for (const odd of [
      undefined,
      null,
      'x',
      [],
      { kind: 'exe', release: 'yes', totp: 1, expiry: 3, keep: true },
    ])
      expect(cleanShareOptions(odd)).toEqual(base);
  });
  it('keeps what makes sense and drops the rest', () => {
    expect(
      cleanShareOptions({ kind: 'text', release: false, expiry: 0, keep: 'never', password: 'x' }),
    ).toEqual({
      ...base,
      kind: 'text',
      release: false,
      expiry: 0,
      keep: 'never',
    });
  });
  it('writes times in words', () => {
    expect([5, 60, 90, 240].map(minutesText)).toEqual(['5 min', '1 hour', '1 hour 30 min', '4 hours']);
  });
});
