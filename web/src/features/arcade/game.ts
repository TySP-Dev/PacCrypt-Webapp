/**
 * Bit Heist: PacCrypt's own maze-chase game. A key collects bits in a circuit-board vault
 * while glitches hunt it; a decryptor turns the glitches for a few seconds.
 * Pure logic, no DOM: the canvas view in Arcade.tsx draws whatever state this holds.
 */

// An original 19×21 vault. # trace (wall), . bit, o decryptor, - core door, G core, P start.
export const MAZE = [
  '###################',
  '#o.....#...#.....o#',
  '#.###.#.#.#.#.###.#',
  '#.................#',
  '#.##.#.#####.#.##.#',
  '#....#...#...#....#',
  '####.###.#.###.####',
  '####.#.......#.####',
  '####.#.##-##.#.####',
  '####...#GGG#...####',
  '####.#.#####.#.####',
  '####.#.......#.####',
  '####.#.#####.#.####',
  '#........#........#',
  '#.##.###.#.###.##.#',
  '#o.#.....P.....#.o#',
  '##.#.#.#####.#.#.##',
  '#....#...#...#....#',
  '#.######.#.######.#',
  '#.................#',
  '###################',
];

export const W = MAZE[0]!.length;
export const H = MAZE.length;

export type Dir = 'up' | 'down' | 'left' | 'right' | 'none';
export const VEC: Record<Dir, [number, number]> = {
  up: [0, -1],
  down: [0, 1],
  left: [-1, 0],
  right: [1, 0],
  none: [0, 0],
};
const OPP: Record<Dir, Dir> = { up: 'down', down: 'up', left: 'right', right: 'left', none: 'none' };
const DIRS: Dir[] = ['up', 'left', 'down', 'right'];

export interface Mover {
  x: number;
  y: number;
  dir: Dir;
}

export type GlitchMode = 'home' | 'leaving' | 'roam' | 'scared' | 'eyes';
export interface Glitch extends Mover {
  kind: 0 | 1 | 2 | 3;
  mode: GlitchMode;
  /** seconds until it leaves the core */
  wait: number;
}

export type GameEvent = 'bit' | 'power' | 'eat' | 'die' | 'clear' | 'over' | 'extra';
export type Phase = 'ready' | 'playing' | 'dying' | 'cleared' | 'over';

export interface Game {
  level: number;
  score: number;
  lives: number;
  phase: Phase;
  /** seconds left in the current phase (ready, dying, cleared) */
  timer: number;
  /** bits and decryptors left: key "x,y" */
  bits: Set<string>;
  power: Set<string>;
  player: Mover & { want: Dir; mouth: number };
  glitches: Glitch[];
  /** seconds of decryptor left */
  scared: number;
  /** points for the next glitch eaten while scared */
  chain: number;
  /** scatter/chase clock */
  clock: number;
  extraGiven: boolean;
  rand: () => number;
}

const DOOR = { x: 9, y: 8 };
const CORE = { x: 9, y: 9 };
const START = find('P');
const CORNERS: [number, number][] = [
  [W - 2, 1],
  [1, 1],
  [W - 2, H - 2],
  [1, H - 2],
];

function find(ch: string): { x: number; y: number } {
  for (let y = 0; y < H; y++) {
    const x = MAZE[y]!.indexOf(ch);
    if (x >= 0) return { x, y };
  }
  throw new Error(`no ${ch} in the maze`);
}

const cell = (x: number, y: number) => (x < 0 || y < 0 || x >= W || y >= H ? '#' : MAZE[y]![x]!);
export const isWall = (x: number, y: number) => cell(x, y) === '#';
const isDoor = (x: number, y: number) => cell(x, y) === '-';

/** Seeded generator so tests (and replays) are repeatable. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function newGame(seed = Date.now()): Game {
  const g: Game = {
    level: 1,
    score: 0,
    lives: 3,
    phase: 'ready',
    timer: 2,
    bits: new Set(),
    power: new Set(),
    player: { x: START.x, y: START.y, dir: 'none', want: 'none', mouth: 0 },
    glitches: [],
    scared: 0,
    chain: 200,
    clock: 0,
    extraGiven: false,
    rand: mulberry32(seed),
  };
  fillBits(g);
  resetPositions(g);
  return g;
}

function fillBits(g: Game) {
  g.bits.clear();
  g.power.clear();
  for (let y = 0; y < H; y++)
    for (let x = 0; x < W; x++) {
      const c = cell(x, y);
      if (c === '.') g.bits.add(`${x},${y}`);
      else if (c === 'o') g.power.add(`${x},${y}`);
    }
}

function resetPositions(g: Game) {
  g.player = { x: START.x, y: START.y, dir: 'none', want: 'none', mouth: 0 };
  g.glitches = ([0, 1, 2, 3] as const).map((kind) => ({
    kind,
    x: kind === 0 ? DOOR.x : 8 + ((kind - 1) % 3),
    y: kind === 0 ? DOOR.y - 1 : CORE.y,
    dir: 'left' as Dir,
    mode: (kind === 0 ? 'roam' : 'home') as GlitchMode,
    wait: kind * 2.5,
  }));
  g.scared = 0;
  g.clock = 0;
}

export function steer(g: Game, d: Dir) {
  g.player.want = d;
  // Reversing never has to wait for a tile centre.
  if (d !== 'none' && d === OPP[g.player.dir]) g.player.dir = d;
}

const playerSpeed = (g: Game) => Math.min(7, 5.4 + g.level * 0.2);
const glitchSpeed = (g: Game) => Math.min(6.8, 4.6 + g.level * 0.3);
const scaredTime = (g: Game) => Math.max(2, 7 - (g.level - 1) * 0.75);

const EPS = 1e-6;
const atCentre = (m: Mover) => Math.abs(m.x - Math.round(m.x)) < EPS && Math.abs(m.y - Math.round(m.y)) < EPS;

/** Moves `m` by `dist` tiles, calling `decide` at every tile centre it reaches. */
function advance(m: Mover, dist: number, decide: (x: number, y: number) => Dir) {
  let rem = dist;
  for (let guard = 0; rem > EPS && guard < 16; guard++) {
    if (atCentre(m)) {
      m.x = Math.round(m.x);
      m.y = Math.round(m.y);
      m.dir = decide(m.x, m.y);
      if (m.dir === 'none') return;
    }
    if (m.dir === 'none') return;
    const [dx, dy] = VEC[m.dir];
    const cur = dx ? m.x : m.y;
    const s = dx || dy;
    const target = s > 0 ? Math.floor(cur + EPS) + 1 : Math.ceil(cur - EPS) - 1;
    const d = Math.abs(target - cur);
    const step = Math.min(rem, d);
    if (dx) m.x += dx * step;
    else m.y += dy * step;
    rem -= step;
    if (Math.abs(target - (dx ? m.x : m.y)) < EPS) {
      if (dx) m.x = target;
      else m.y = target;
    }
  }
}

const open = (x: number, y: number, d: Dir, ghost: boolean) => {
  const [dx, dy] = VEC[d];
  const nx = x + dx;
  const ny = y + dy;
  return !isWall(nx, ny) && (ghost || !isDoor(nx, ny));
};

/** Glitch personalities: where each one heads while hunting. */
function target(g: Game, gl: Glitch): [number, number] {
  const p = g.player;
  const px = Math.round(p.x);
  const py = Math.round(p.y);
  const scatter = g.clock % 27 < 6; // short regroup to their corners, then the hunt
  if (scatter) return CORNERS[gl.kind]!;
  const [dx, dy] = VEC[p.dir];
  switch (gl.kind) {
    case 0: // Spike: straight at you
      return [px, py];
    case 1: // Lurk: where you are going
      return [px + dx * 3, py + dy * 3];
    case 2: // Drift: wanders near you, then off again
      return Math.hypot(gl.x - px, gl.y - py) > 5 ? [px, py] : CORNERS[2]!;
    default: // Orbit: keeps a distance, then closes in
      return Math.hypot(gl.x - px, gl.y - py) > 7 ? [px, py] : CORNERS[3]!;
  }
}

function chooseGlitchDir(g: Game, gl: Glitch, x: number, y: number): Dir {
  const ghostDoor = gl.mode === 'leaving' || gl.mode === 'eyes';
  let opts = DIRS.filter((d) => d !== OPP[gl.dir] && open(x, y, d, ghostDoor));
  if (!opts.length) opts = DIRS.filter((d) => open(x, y, d, ghostDoor));
  if (!opts.length) return 'none';
  if (gl.mode === 'scared') return opts[Math.floor(g.rand() * opts.length)]!;
  let tx: number, ty: number;
  if (gl.mode === 'eyes') [tx, ty] = [CORE.x, CORE.y];
  else if (gl.mode === 'leaving') [tx, ty] = [DOOR.x, DOOR.y - 1];
  else [tx, ty] = target(g, gl);
  let best = opts[0]!;
  let bestD = Infinity;
  for (const d of opts) {
    const [dx, dy] = VEC[d];
    const dd = (x + dx - tx) ** 2 + (y + dy - ty) ** 2;
    if (dd < bestD) {
      bestD = dd;
      best = d;
    }
  }
  return best;
}

function moveGlitch(g: Game, gl: Glitch, dt: number) {
  if (gl.mode === 'home') {
    gl.wait -= dt;
    // Bob in place inside the core until it's their turn.
    if (gl.wait <= 0) {
      gl.mode = 'leaving';
      gl.x = CORE.x;
      gl.y = CORE.y;
      gl.dir = 'up';
    }
    return;
  }
  const speed =
    gl.mode === 'eyes'
      ? 10
      : gl.mode === 'scared'
        ? glitchSpeed(g) * 0.55
        : gl.mode === 'leaving'
          ? 3
          : glitchSpeed(g);
  advance(gl, speed * dt, (x, y) => {
    if (gl.mode === 'leaving' && x === DOOR.x && y === DOOR.y - 1) gl.mode = g.scared > 0 ? 'scared' : 'roam';
    if (gl.mode === 'eyes' && x === CORE.x && y === CORE.y) {
      gl.mode = 'leaving';
      return 'up';
    }
    return chooseGlitchDir(g, gl, x, y);
  });
}

/** Advances the game by `dt` seconds (clamped) and returns what happened, for sound and UI. */
export function step(g: Game, dtIn: number): GameEvent[] {
  const ev: GameEvent[] = [];
  const dt = Math.min(dtIn, 0.05);
  if (g.phase === 'over') return ev;
  if (g.phase !== 'playing') {
    g.timer -= dt;
    if (g.timer > 0) return ev;
    if (g.phase === 'dying') {
      if (g.lives <= 0) {
        g.phase = 'over';
        ev.push('over');
        return ev;
      }
      resetPositions(g);
    } else if (g.phase === 'cleared') {
      g.level++;
      fillBits(g);
      resetPositions(g);
    }
    g.phase = g.phase === 'ready' ? 'playing' : 'ready';
    g.timer = g.phase === 'ready' ? 1.5 : 0;
    return ev;
  }

  g.clock += dt;
  if (g.scared > 0) {
    g.scared -= dt;
    if (g.scared <= 0) {
      g.scared = 0;
      for (const gl of g.glitches) if (gl.mode === 'scared') gl.mode = 'roam';
    }
  }

  const p = g.player;
  advance(p, playerSpeed(g) * dt, (x, y) => {
    if (p.want !== 'none' && open(x, y, p.want, false)) return p.want;
    if (p.dir !== 'none' && open(x, y, p.dir, false)) return p.dir;
    return 'none';
  });
  if (p.dir !== 'none') p.mouth = (p.mouth + dt * 10) % (Math.PI * 2);

  const key = `${Math.round(p.x)},${Math.round(p.y)}`;
  if (Math.hypot(p.x - Math.round(p.x), p.y - Math.round(p.y)) < 0.35) {
    if (g.bits.delete(key)) {
      g.score += 10;
      ev.push('bit');
    } else if (g.power.delete(key)) {
      g.score += 50;
      g.scared = scaredTime(g);
      g.chain = 200;
      for (const gl of g.glitches)
        if (gl.mode === 'roam') {
          gl.mode = 'scared';
          gl.dir = OPP[gl.dir];
        }
      ev.push('power');
    }
  }
  if (!g.extraGiven && g.score >= 10_000) {
    g.extraGiven = true;
    g.lives++;
    ev.push('extra');
  }

  for (const gl of g.glitches) {
    moveGlitch(g, gl, dt);
    if (gl.mode === 'home' || gl.mode === 'eyes') continue;
    if (Math.hypot(gl.x - p.x, gl.y - p.y) < 0.6) {
      if (gl.mode === 'scared') {
        gl.mode = 'eyes';
        g.score += g.chain;
        g.chain = Math.min(g.chain * 2, 1600);
        ev.push('eat');
      } else {
        g.lives--;
        g.phase = 'dying';
        g.timer = 1.2;
        ev.push('die');
        return ev;
      }
    }
  }

  if (g.bits.size === 0 && g.power.size === 0) {
    g.score += 500;
    g.phase = 'cleared';
    g.timer = 1.5;
    ev.push('clear');
  }
  return ev;
}
