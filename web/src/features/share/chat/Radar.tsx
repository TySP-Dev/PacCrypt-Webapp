import { useEffect, useRef } from 'react';
import { Pix } from '../../../components/Pix';
import type { IconName } from '../../../components/Pix';
import { SKULL } from '../../../app/Sprite';
import { useReducedMotion } from '../../../theme/motion';
import { nameOf } from './networks';
import { drift, place, swept, TURN, type Body } from './radarLayout';

export interface RadarFriend {
  u: string;
  on: boolean;
  /** The friend's colour in the list beside the radar. */
  color: string;
  /** What we know about their key. */
  icon: IconName;
  active: boolean;
}

const DIAL = 'PACCRYPT0123456789ABCDEF'.split('');
const CIPHER = '#$%&*+=?<>0123456789ABCDEF';
const MAX = 8;
/** Labels stay inside this circle, clear of the dial. */
const RIM = 92;

/** A box by its centre and half sizes. */
interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
  fits?: boolean;
}
const hits = (a: Box, b: Box) => Math.abs(a.x - b.x) < a.w + b.w && Math.abs(a.y - b.y) < a.h + b.h;

const short = (peer: string) => {
  const u = nameOf(peer);
  return u.length > 11 ? `@${u.slice(0, 10)}…` : `@${u}`;
};

/** The name while it decrypts: settled letters first, cipher characters after them. */
function decrypting(name: string, since: number) {
  const done = Math.floor((since / 0.6) * name.length);
  if (done >= name.length) return name;
  return name.replace(/./gu, (c, i: number) =>
    i < done ? c : CIPHER[Math.floor(Math.random() * CIPHER.length)]!,
  );
}

/** Friends drift about; the beam lights each one it passes and decrypts their name. */
export function Radar({ friends }: { friends: RadarFriend[] }) {
  const reduce = useReducedMotion();
  const root = useRef<HTMLDivElement>(null);
  const eyes = useRef<SVGPathElement>(null);
  const bodies = useRef(new Map<string, Body>());
  // Room for eight: the friend you're chatting with, then whoever is online.
  const rank = (f: RadarFriend) => Number(f.active) * 2 + Number(f.on);
  const shown = [...friends].sort((a, b) => rank(b) - rank(a)).slice(0, MAX);
  const crew = shown
    .map((f) => `${f.u}:${f.on ? 1 : 0}`)
    .sort()
    .join();

  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const beam = el.querySelector<HTMLElement>('.sweep')!;
    const known = bodies.current;
    const dots = Array.from(el.querySelectorAll<HTMLElement>('.blip'), (dot, i) => {
      const u = dot.dataset.u!;
      const body = known.get(u) ?? place(i, 0);
      body.speed = dot.classList.contains('away') ? 2.5 : 5;
      known.set(u, body);
      const label = dot.querySelector('b')!;
      const name = short(u);
      label.textContent = name;
      return {
        dot,
        body,
        label,
        name,
        half: label.offsetWidth / 2,
        spot: -1,
        ring: dot.querySelector('i')!,
        echo: el.querySelector<HTMLElement>(`.echo[data-u="${CSS.escape(u)}"]`)!,
      };
    });
    const move = (e: HTMLElement, x: number, y: number) => {
      e.style.transform = `translate(${x.toFixed(2)}px, ${y.toFixed(2)}px)`;
    };

    const paint = () => {
      // Names keep clear of each other and the logo, and of the other friends when there is room.
      const taken: Box[] = [{ x: 0, y: 0, w: 24, h: 26 }];
      const tags: Box[] = dots.map((d) => ({ x: d.body.x, y: d.body.y, w: 11, h: 11 }));
      // The latest name found gets its space first; one that would cover it waits.
      for (const d of [...dots].sort((a, b) => a.body.since - b.body.since)) {
        const { x, y, since } = d.body;
        move(d.dot, x, y);
        d.dot.style.zIndex = since < 1 ? '3' : since < 3 ? '2' : '1';
        d.dot.style.opacity = String(Math.max(0.45, 1 - since / 6));
        d.ring.style.transform = `scale(${1 + Math.min(1, since) * 1.4})`;
        d.ring.style.opacity = String(Math.max(0, 0.8 - since));
        d.echo.style.opacity = String(since < TURN ? 0.7 * (1 - since / TURN) : 0);
        // Below, above, right, left. A name keeps its spot for as long as it fits there.
        const side = d.half + 15;
        const spots = [
          [0, 21],
          [0, -21],
          [side, 0],
          [-side, 0],
        ].map(([dx, dy]): Box => {
          const cy = y + dy!;
          const room = Math.sqrt(RIM ** 2 - Math.min(RIM, Math.abs(cy) + 7) ** 2) - d.half;
          const cx = dx ? x + dx : Math.max(-room, Math.min(room, x));
          return { x: cx, y: cy, w: d.half, h: 7, fits: room > 0 && Math.abs(cx) <= room };
        });
        const free = (s: Box) => s.fits && !taken.some((t) => hits(s, t));
        const clean = (s: Box) => free(s) && !tags.some((t) => hits(s, t));
        const kept = spots[d.spot];
        const spot = kept && clean(kept) ? kept : (spots.find(clean) ?? spots.find(free));
        d.spot = spot ? spots.indexOf(spot) : -1;
        const show = since < 3 && !!spot;
        d.label.style.display = show ? '' : 'none';
        if (!show) continue;
        taken.push(spot);
        d.label.style.opacity = String(Math.min(1, 3 - since));
        d.label.style.transform = `translate(-50%, -50%) translate(${(spot.x - x).toFixed(2)}px, ${spot.y - y}px)`;
        const text = decrypting(d.name, since);
        if (d.label.textContent !== text) d.label.textContent = text;
      }
    };

    if (reduce) {
      beam.style.transform = 'rotate(45deg)';
      for (const d of dots) d.body.since = 1;
      paint();
      return;
    }
    let last = performance.now();
    let turn = 0;
    let frame = requestAnimationFrame(function tick(now) {
      // After a pause (another tab, a slow frame) carry on from here instead of jumping.
      const dt = Math.min(0.05, Math.max(0, (now - last) / 1000));
      last = now;
      const next = turn + dt / TURN;
      drift(
        dots.map((d) => d.body),
        dt,
      );
      for (const d of dots) {
        d.body.since += dt;
        if (swept(d.body, turn, next)) {
          d.body.since = 0;
          move(d.echo, d.body.x, d.body.y);
        }
      }
      turn = next % 1;
      beam.style.transform = `rotate(${turn * 360}deg)`;
      paint();
      frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [crew, reduce]);

  // The skull watches the pointer: its pupils slide one pixel either way inside the sockets.
  useEffect(() => {
    const el = eyes.current;
    if (!el || reduce) return;
    const look = (e: PointerEvent) => {
      const r = el.ownerSVGElement!.getBoundingClientRect();
      const near = (d: number) => Math.max(-1, Math.min(1, d / 60));
      const x = near(e.clientX - r.left - r.width / 2);
      const y = (near(e.clientY - r.top - r.height / 2) + 1) / 2;
      el.style.transform = `translate(${x.toFixed(2)}px, ${y.toFixed(2)}px)`;
    };
    window.addEventListener('pointermove', look);
    window.addEventListener('pointerdown', look);
    return () => {
      window.removeEventListener('pointermove', look);
      window.removeEventListener('pointerdown', look);
      el.style.transform = '';
    };
  }, [reduce]);

  const label = friends.length
    ? `Radar: ${friends.map((f) => `@${f.u} ${f.on ? 'online' : 'away'}`).join(', ')}`
    : 'Radar: no friends to show';
  return (
    <div className="radar" data-rui="Radar" role="img" aria-label={label} ref={root}>
      <svg className="dial" viewBox="-120 -120 240 240">
        {DIAL.map((c, i) => (
          <text key={i} y="-104" transform={`rotate(${(i * 360) / DIAL.length})`}>
            {c}
          </text>
        ))}
      </svg>
      <div className="scope">
        <div className="sweep" />
      </div>
      <span className="me">
        <svg viewBox="-1 0 17 17" width="51" height="51" shapeRendering="crispEdges">
          <path d={SKULL} fill="var(--yellow)" />
          <path className="eyes" ref={eyes} d="M4 8h1v1h-1zM10 8h1v1h-1z" fill="var(--magenta)" />
        </svg>
      </span>
      {shown.map((f) => (
        <span key={`echo-${f.u}`} className="echo" data-u={f.u} style={{ ['--c' as string]: f.color }} />
      ))}
      {shown.map((f) => (
        <span
          key={f.u}
          data-u={f.u}
          className={`blip${f.on ? '' : ' away'}${f.active ? ' on' : ''}`}
          style={{ ['--c' as string]: f.color }}
        >
          <i />
          <span className="keyed">
            <Pix id={f.icon} />
          </span>
          <b />
        </span>
      ))}
    </div>
  );
}
