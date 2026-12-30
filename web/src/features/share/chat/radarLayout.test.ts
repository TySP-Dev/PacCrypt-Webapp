import { describe, expect, it } from 'vitest';
import { drift, INNER, OUTER, place, swept, TURN } from './radarLayout';

describe('friend radar', () => {
  it('friends keep moving, stay in view and never pile up', () => {
    let seed = 7;
    const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
    const all = Array.from({ length: 8 }, (_, i) => place(i, i % 3 ? 5 : 2));
    const start = all.map((b) => ({ ...b }));
    let closest = Infinity;
    let nearest = Infinity;
    let farthest = 0;
    for (let t = 0; t < 60 * 300; t++) {
      drift(all, 1 / 60, random);
      for (const [i, b] of all.entries()) {
        const r = Math.hypot(b.x, b.y);
        nearest = Math.min(nearest, r);
        farthest = Math.max(farthest, r);
        for (const o of all.slice(i + 1)) closest = Math.min(closest, Math.hypot(b.x - o.x, b.y - o.y));
      }
    }
    expect(nearest).toBeGreaterThan(INNER - 0.01);
    expect(farthest).toBeLessThan(OUTER + 0.01);
    expect(closest).toBeGreaterThan(20);
    all.forEach((b, i) => expect(Math.hypot(b.x - start[i]!.x, b.y - start[i]!.y)).toBeGreaterThan(1));
  });

  it('the beam touches each friend once a turn', () => {
    const all = Array.from({ length: 8 }, (_, i) => place(i, 0));
    const hits = all.map(() => 0);
    const step = 1 / 60 / TURN;
    for (let n = 0; n < 60 * TURN; n++)
      all.forEach((b, i) => {
        if (swept(b, 0.93 + n * step, 0.93 + (n + 1) * step)) hits[i]!++;
      });
    expect(hits).toEqual(all.map(() => 1));
  });
});
