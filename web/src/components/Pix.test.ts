import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FACES, FACE_COLOURS, PIX } from './pix-art';
import { LINE } from './Pix';

const grids = [...Object.entries(PIX), ...Object.entries(FACES).map(([k, f]) => [k, f.art] as const)];

describe('pixel icons', () => {
  it.each(grids)('%s is a 12x12 grid in known colours', (name, art) => {
    const rows = art.trim().split('\n');
    expect(rows).toHaveLength(12);
    const allowed = name in PIX ? '.#+' : `.${Object.keys(FACE_COLOURS).join('')}`;
    for (const r of rows) {
      expect(r).toHaveLength(12);
      expect([...r].every((c) => allowed.includes(c))).toBe(true);
    }
  });

  it('things with a line icon have no pixel version, and the symbol exists', () => {
    const sprite = readFileSync(join(process.cwd(), 'src/app/Sprite.tsx'), 'utf8');
    for (const id of LINE) {
      expect(PIX).not.toHaveProperty(id);
      expect(sprite).toContain(`id="i-${id}"`);
    }
  });

  it('no screen uses an emoji', () => {
    const src = join(process.cwd(), 'src');
    // The saved avatar names live in pix-art.ts.
    const found = readdirSync(src, { recursive: true, encoding: 'utf8' })
      .filter((f) => /\.tsx?$/.test(f) && !/\.test\.|pix-art|[\\/]pkg[\\/]/.test(f))
      .flatMap((f) =>
        readFileSync(join(src, f), 'utf8')
          .split('\n')
          .filter((l) => /\p{Extended_Pictographic}|[✕✎◀▶▲▼●]/u.test(l))
          .map((l) => `${f}: ${l.trim()}`),
      );
    expect(found).toEqual([]);
  });
});
