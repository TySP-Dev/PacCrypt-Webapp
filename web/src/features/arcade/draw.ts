/** Canvas drawing for Bit Heist. All sprites are drawn in code: no image or font files. */
import { H, MAZE, VEC, W, isWall, type Game, type Glitch } from './game';

const COLORS = ['#ff3ea5', '#22f3ff', '#39ff88', '#ff9a3c'] as const;

// 8×8 glitch bug, two leg frames. # body, e eye.
const BUG = [
  ['##.####.', '##.#####', '...#####', '###e.###', '###..###', '#####...', '#####.##', '.####.##'],
  ['.####.##', '#####.##', '#####...', '###e.###', '###..###', '...#####', '##.#####', '##.####.'],
];

/** Pre-renders the circuit-board traces once per size. */
export function drawBoard(T: number): HTMLCanvasElement {
  const c = document.createElement('canvas');
  c.width = W * T;
  c.height = H * T;
  const x = c.getContext('2d')!;
  x.fillStyle = '#040616';
  x.fillRect(0, 0, c.width, c.height);
  x.lineCap = 'round';
  const trace = (glow: boolean) => {
    x.strokeStyle = glow ? 'rgba(34,243,255,0.22)' : '#2a7dbb';
    x.lineWidth = glow ? T * 0.42 : Math.max(1.5, T * 0.14);
    x.beginPath();
    for (let gy = 0; gy < H; gy++)
      for (let gx = 0; gx < W; gx++) {
        if (!isWall(gx, gy)) continue;
        const cx = gx * T + T / 2;
        const cy = gy * T + T / 2;
        // Only trace edges that border the playfield, so the walls read as circuit lines.
        const near = (ax: number, ay: number) => !isWall(ax, ay) && ax >= 0 && ay >= 0 && ax < W && ay < H;
        const touches = (ax: number, ay: number) =>
          near(ax - 1, ay) ||
          near(ax + 1, ay) ||
          near(ax, ay - 1) ||
          near(ax, ay + 1) ||
          near(ax - 1, ay - 1) ||
          near(ax + 1, ay + 1) ||
          near(ax - 1, ay + 1) ||
          near(ax + 1, ay - 1);
        if (!touches(gx, gy)) continue;
        if (isWall(gx + 1, gy) && touches(gx + 1, gy)) {
          x.moveTo(cx, cy);
          x.lineTo(cx + T, cy);
        }
        if (isWall(gx, gy + 1) && touches(gx, gy + 1)) {
          x.moveTo(cx, cy);
          x.lineTo(cx, cy + T);
        }
      }
    x.stroke();
  };
  trace(true);
  trace(false);
  // Solder pads where traces turn or end.
  x.fillStyle = '#7fe9ff';
  for (let gy = 0; gy < H; gy++)
    for (let gx = 0; gx < W; gx++) {
      if (!isWall(gx, gy)) continue;
      const h = +isWall(gx - 1, gy) + +isWall(gx + 1, gy);
      const v = +isWall(gx, gy - 1) + +isWall(gx, gy + 1);
      const open = [
        [gx - 1, gy],
        [gx + 1, gy],
        [gx, gy - 1],
        [gx, gy + 1],
      ].some(([a, b]) => !isWall(a!, b!) && a! >= 0 && a! < W && b! >= 0 && b! < H);
      if (open && ((h === 1 && v === 0) || (v === 1 && h === 0) || (h === 0 && v === 0))) {
        x.beginPath();
        x.arc(gx * T + T / 2, gy * T + T / 2, Math.max(1.5, T * 0.16), 0, Math.PI * 2);
        x.fill();
      }
    }
  // Core door.
  const dy = MAZE.findIndex((r) => r.includes('-'));
  const dx = MAZE[dy]!.indexOf('-');
  x.strokeStyle = '#ff3ea5';
  x.lineWidth = Math.max(2, T * 0.12);
  x.setLineDash([T * 0.18, T * 0.12]);
  x.beginPath();
  x.moveTo(dx * T, dy * T + T / 2);
  x.lineTo(dx * T + T, dy * T + T / 2);
  x.stroke();
  return c;
}

export function drawFrame(
  ctx: CanvasRenderingContext2D,
  board: HTMLCanvasElement,
  g: Game,
  T: number,
  t: number,
  still: boolean,
) {
  ctx.drawImage(board, 0, 0);

  // Bits and decryptors.
  ctx.fillStyle = '#ffd400';
  const s = Math.max(2, Math.round(T * 0.16));
  for (const k of g.bits) {
    const [bx, by] = k.split(',').map(Number) as [number, number];
    ctx.fillRect(bx * T + T / 2 - s / 2, by * T + T / 2 - s / 2, s, s);
  }
  const pulse = still ? 1 : 0.75 + 0.25 * Math.sin(t * 6);
  for (const k of g.power) {
    const [bx, by] = k.split(',').map(Number) as [number, number];
    const cx = bx * T + T / 2;
    const cy = by * T + T / 2;
    ctx.strokeStyle = '#ff3ea5';
    ctx.lineWidth = Math.max(2, T * 0.12);
    ctx.beginPath();
    ctx.arc(cx, cy, T * 0.3 * pulse, 0, Math.PI * 2);
    ctx.stroke();
    // keyhole
    ctx.fillStyle = '#ff3ea5';
    ctx.beginPath();
    ctx.arc(cx, cy - T * 0.05, T * 0.08, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillRect(cx - T * 0.035, cy, T * 0.07, T * 0.13);
  }

  for (const gl of g.glitches) drawGlitch(ctx, gl, g, T, t, still);
  if (g.phase !== 'dying' || Math.floor(t * 8) % 2 === 0) drawKey(ctx, g, T);

  if (g.phase !== 'playing') {
    const label =
      g.phase === 'ready'
        ? g.level > 1
          ? `LEVEL ${g.level}`
          : 'READY'
        : g.phase === 'cleared'
          ? 'VAULT CLEARED'
          : g.phase === 'over'
            ? 'GAME OVER'
            : '';
    if (label) {
      ctx.font = `900 ${Math.round(T * 0.9)}px ui-monospace, Menlo, monospace`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = 'rgba(4,6,22,0.8)';
      const w = ctx.measureText(label).width + T;
      ctx.fillRect((W * T - w) / 2, 11 * T + T * 0.05, w, T * 0.95);
      ctx.fillStyle = g.phase === 'over' ? '#ff3ea5' : '#ffd400';
      ctx.fillText(label, (W * T) / 2, 11 * T + T / 2 + 1);
    }
  }
}

const ANGLE = { right: 0, down: Math.PI / 2, left: Math.PI, up: -Math.PI / 2, none: 0 };

/** The player: a key, bow at the back and teeth leading. */
function drawKey(ctx: CanvasRenderingContext2D, g: Game, T: number) {
  const p = g.player;
  ctx.save();
  ctx.translate(p.x * T + T / 2, p.y * T + T / 2);
  ctx.rotate(ANGLE[p.dir === 'none' ? 'right' : p.dir]);
  ctx.shadowColor = '#ffd400';
  ctx.shadowBlur = T * 0.4;
  ctx.fillStyle = '#ffd400';
  ctx.strokeStyle = '#ffd400';
  ctx.lineWidth = T * 0.13;
  // bow
  ctx.beginPath();
  ctx.arc(-T * 0.2, 0, T * 0.22, 0, Math.PI * 2);
  ctx.stroke();
  // shaft
  ctx.fillRect(0, -T * 0.07, T * 0.45, T * 0.14);
  // teeth, nibbling
  const bite = Math.abs(Math.sin(p.mouth)) * T * 0.08;
  ctx.fillRect(T * 0.22, T * 0.05, T * 0.08, T * 0.12 + bite);
  ctx.fillRect(T * 0.36, T * 0.05, T * 0.08, T * 0.18 - bite);
  ctx.restore();
}

function drawGlitch(
  ctx: CanvasRenderingContext2D,
  gl: Glitch,
  g: Game,
  T: number,
  t: number,
  still: boolean,
) {
  const px = T / 9;
  const ox = gl.x * T + T / 2 - 4 * px;
  const oy = gl.y * T + T / 2 - 4 * px;
  const scared = gl.mode === 'scared';
  const blinking = scared && g.scared < 2 && Math.floor(t * 6) % 2 === 0;
  const body = scared ? (blinking ? '#e8ecff' : '#4a55c8') : COLORS[gl.kind];
  const frame = BUG[still ? 0 : Math.floor(t * 8) % 2]!;
  const [lx, ly] = VEC[gl.dir];
  // A little glitch jitter.
  const jx = !still && !scared && gl.mode !== 'eyes' && Math.floor(t * 20 + gl.kind) % 17 === 0 ? px : 0;
  for (let r = 0; r < 8; r++)
    for (let c = 0; c < 8; c++) {
      const ch = frame[r]![c];
      if (ch === '#' && gl.mode !== 'eyes') {
        ctx.fillStyle = body;
        ctx.fillRect(ox + c * px + jx, oy + r * px, px + 0.5, px + 0.5);
      } else if (ch === 'e') {
        ctx.fillStyle = scared ? '#ff3ea5' : '#ffffff';
        // One eye, two cells wide; the pupil looks where it's going.
        ctx.fillRect(ox + c * px + jx, oy + r * px, px * 2, px * 2);
        if (!scared) {
          ctx.fillStyle = '#05060f';
          ctx.fillRect(ox + (c + 0.5 + lx * 0.5) * px + jx, oy + (r + 0.5 + ly * 0.5) * px, px, px);
        }
      }
    }
}
