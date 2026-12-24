/** Movement for the friend radar: slow wandering that keeps everyone apart and in view. */
export interface Body {
  /** Pixels from the centre, y down. */
  x: number;
  y: number;
  heading: number;
  /** Pixels per second. */
  speed: number;
  /** Seconds since the beam last touched it. */
  since: number;
}

/** One turn of the beam, in seconds. */
export const TURN = 5;
/** Friends stay between these distances from the centre. */
export const INNER = 40;
export const OUTER = 76;
const SPACE = 36;

/** Where friend number `i` starts. */
export function place(i: number, speed: number): Body {
  const a = i * 2.4 + 0.6;
  const r = i % 2 ? OUTER - 6 : INNER + 8;
  return { x: r * Math.cos(a), y: r * Math.sin(a), heading: a + 1.8, speed, since: Infinity };
}

/** Compass bearing in turns (0 = up, clockwise), to compare with the beam. */
export function bearing(b: Body): number {
  return (Math.atan2(b.x, -b.y) / (2 * Math.PI) + 1) % 1;
}

/** Moves everyone by `dt` seconds. */
export function drift(bodies: Body[], dt: number, random = Math.random): void {
  for (const b of bodies) {
    b.heading += (random() - 0.5) * 2.4 * Math.sqrt(dt);
    let vx = Math.cos(b.heading);
    let vy = Math.sin(b.heading);
    for (const o of bodies) {
      const d = Math.hypot(b.x - o.x, b.y - o.y);
      if (o === b || d >= SPACE || d === 0) continue;
      const push = (3 * (SPACE - d)) / SPACE / d;
      vx += (b.x - o.x) * push;
      vy += (b.y - o.y) * push;
    }
    const r = Math.hypot(b.x, b.y) || 1;
    const edge = r > OUTER - 8 ? (OUTER - 8 - r) / 6 : r < INNER + 6 ? (INNER + 6 - r) / 5 : 0;
    vx += (b.x / r) * edge;
    vy += (b.y / r) * edge;
    b.heading = Math.atan2(vy, vx);
    b.x += vx * b.speed * dt;
    b.y += vy * b.speed * dt;
    const now = Math.hypot(b.x, b.y) || 1;
    const keep = Math.min(OUTER, Math.max(INNER, now)) / now;
    b.x *= keep;
    b.y *= keep;
  }
}

/** True when the beam passed `b` while turning from `from` to `to` (in turns, `to` ≥ `from`). */
export function swept(b: Body, from: number, to: number): boolean {
  return (bearing(b) - (from % 1) + 1) % 1 < to - from;
}
