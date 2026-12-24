import { describe, expect, it } from 'vitest';
import { H, MAZE, W, isWall, newGame, step, steer, type Game } from './game';

const run = (g: Game, secs: number) => {
  const ev: string[] = [];
  for (let t = 0; t < secs; t += 1 / 60) ev.push(...step(g, 1 / 60));
  return ev;
};

describe('Bit Heist maze', () => {
  it('is a closed, mirror-symmetric 19×21 grid', () => {
    expect(MAZE.every((r) => r.length === W)).toBe(true);
    expect(W).toBe(19);
    expect(H).toBe(21);
    for (const r of MAZE) expect([...r].reverse().join('').replace('P', '.')).toBe(r.replace('P', '.'));
    for (let x = 0; x < W; x++) expect(isWall(x, 0) && isWall(x, H - 1)).toBe(true);
  });

  it('every bit can be reached from the start', () => {
    const seen = new Set<string>();
    const q: [number, number][] = [[9, 15]];
    while (q.length) {
      const [x, y] = q.shift()!;
      const k = `${x},${y}`;
      if (seen.has(k) || isWall(x, y) || MAZE[y]![x] === '-') continue;
      seen.add(k);
      q.push([x + 1, y], [x - 1, y], [x, y + 1], [x, y - 1]);
    }
    const g = newGame(1);
    for (const k of [...g.bits, ...g.power]) expect(seen.has(k), k).toBe(true);
  });
});

describe('Bit Heist rules', () => {
  it('waits, then the key moves and collects bits', () => {
    const g = newGame(1);
    run(g, 2.1);
    expect(g.phase).toBe('playing');
    steer(g, 'left');
    const ev = run(g, 0.6);
    expect(g.player.x).toBeLessThan(9);
    expect(ev).toContain('bit');
    expect(g.score).toBeGreaterThan(0);
  });

  it('stops at walls', () => {
    const g = newGame(1);
    run(g, 2.1);
    steer(g, 'up'); // a trace above the start
    run(g, 0.5);
    expect(g.player.y).toBe(15);
    expect(g.player.x).toBe(9);
  });

  it('a decryptor scares glitches and eating one scores', () => {
    const g = newGame(1);
    run(g, 2.1);
    g.player.x = 2;
    g.player.y = 15;
    steer(g, 'left');
    run(g, 0.3);
    expect(g.scared).toBeGreaterThan(0);
    const gl = g.glitches[0]!;
    expect(gl.mode).toBe('scared');
    gl.x = g.player.x;
    gl.y = g.player.y;
    const before = g.score;
    expect(step(g, 1 / 60)).toContain('eat');
    expect(g.score - before).toBeGreaterThanOrEqual(200);
    expect(gl.mode).toBe('eyes');
  });

  it('touching a glitch costs a life, and three end the game', () => {
    const g = newGame(1);
    for (let life = 3; life > 0; life--) {
      for (let i = 0; i < 400 && g.phase !== 'playing'; i++) step(g, 1 / 60);
      expect(g.phase).toBe('playing');
      const gl = g.glitches[0]!;
      gl.x = g.player.x;
      gl.y = g.player.y;
      expect(step(g, 1 / 60)).toContain('die');
      expect(g.lives).toBe(life - 1);
    }
    expect(run(g, 1.5)).toContain('over');
    expect(g.phase).toBe('over');
  });

  it('clearing every bit moves to the next level', () => {
    const g = newGame(1);
    run(g, 2.1);
    g.bits.clear();
    g.power.clear();
    expect(step(g, 1 / 60)).toContain('clear');
    run(g, 3.7);
    expect(g.level).toBe(2);
    expect(g.phase).toBe('playing');
    expect(g.bits.size).toBeGreaterThan(100);
  });

  it('glitches leave the core and roam the maze', () => {
    const g = newGame(7);
    run(g, 12);
    const out = g.glitches.filter((x) => x.y < 8 || x.y > 10 || x.x < 7 || x.x > 11);
    expect(out.length).toBeGreaterThanOrEqual(3);
    for (const gl of g.glitches) expect(isWall(Math.round(gl.x), Math.round(gl.y))).toBe(false);
  });
});
