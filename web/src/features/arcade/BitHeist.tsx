/** The Bit Heist game view: canvas, controls, sound. Lazy-loaded from the Arcade card. */
import { useCallback, useEffect, useRef, useState } from 'react';
import { prefersReducedMotion } from '../../theme/motion';
import { onLock } from '../../state/session';
import { H, W, newGame, step, steer, type Dir, type Game } from './game';
import { drawBoard, drawFrame } from './draw';
import { isMuted, play, setMuted, wakeAudio } from './sound';
import { Pix } from '../../components/Pix';
import type { PixName } from '../../components/pix-art';

const KEYS: Record<string, Dir> = {
  ArrowUp: 'up',
  ArrowDown: 'down',
  ArrowLeft: 'left',
  ArrowRight: 'right',
  w: 'up',
  s: 'down',
  a: 'left',
  d: 'right',
  W: 'up',
  S: 'down',
  A: 'left',
  D: 'right',
};

/** Room for the score line and the dock, above and below the board. */
const AROUND = 125;
/** The narrowest column that holds the controls, and the gap next to it. */
const PANEL = 136;
const GAP = 14;

/**
 * The board fills the card's width. When that would be too tall for the window, the controls move
 * beside it and take the rest of the width, so the card is always full and the whole board in view.
 */
function layout(width: number, windowHeight: number): { size: number; beside: boolean } {
  const tall = windowHeight - AROUND;
  if (width < 420 || (width * H) / W <= tall) return { size: width, beside: false };
  const size = Math.min(width - PANEL - GAP, Math.max(240, (tall * W) / H));
  return { size: Math.floor(size), beside: true };
}

export interface Hud {
  score: number;
  lives: number;
  level: number;
  phase: Game['phase'] | 'paused';
}

export default function BitHeist({ onOver }: { onOver: (score: number, level: number) => void }) {
  const root = useRef<HTMLDivElement>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const game = useRef<Game>(newGame());
  const paused = useRef(false);
  const reported = useRef(false);
  const [hud, setHud] = useState<Hud>({ score: 0, lives: 3, level: 1, phase: 'ready' });
  const [muted, setMute] = useState(isMuted);
  const [{ size, beside }, setLayout] = useState({ size: 0, beside: false });

  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const fit = () => {
      const next = layout(el.clientWidth, window.innerHeight);
      setLayout((l) => (l.size === next.size && l.beside === next.beside ? l : next));
    };
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(el);
    window.addEventListener('resize', fit);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', fit);
    };
  }, []);

  const pause = useCallback((p: boolean) => {
    if (game.current.phase === 'over') return;
    paused.current = p;
    setHud((h) => ({ ...h, phase: p ? 'paused' : game.current.phase }));
  }, []);

  const finish = useCallback(() => {
    const g = game.current;
    if (reported.current) return;
    reported.current = true;
    g.phase = 'over';
    paused.current = false;
    setHud({ score: g.score, lives: g.lives, level: g.level, phase: 'over' });
    onOver(g.score, g.level);
  }, [onOver]);

  const restart = () => {
    wakeAudio();
    game.current = newGame();
    reported.current = false;
    paused.current = false;
    setHud({ score: 0, lives: 3, level: 1, phase: 'ready' });
    wrap.current?.focus();
  };

  // The loop.
  useEffect(() => {
    const cv = canvas.current;
    if (!cv || !size) return;
    // Drawn in whole screen pixels per tile; CSS stretches it the last pixel or two to fill the frame.
    const T = Math.max(12, Math.round((size * Math.min(2, window.devicePixelRatio || 1)) / W));
    cv.width = W * T;
    cv.height = H * T;
    const ctx = cv.getContext('2d')!;
    const board = drawBoard(T);
    const still = prefersReducedMotion();
    let raf = 0;
    let last = 0;
    let shown = '';
    const frame = (now: number) => {
      const dt = last ? (now - last) / 1000 : 0;
      last = now;
      const g = game.current;
      if (!paused.current) {
        for (const ev of step(g, dt)) {
          play(ev);
          if (ev === 'over') finish();
        }
      }
      drawFrame(ctx, board, g, T, now / 1000, still);
      const key = `${g.score}|${g.lives}|${g.level}|${g.phase}|${paused.current}`;
      if (key !== shown) {
        shown = key;
        setHud({
          score: g.score,
          lives: g.lives,
          level: g.level,
          phase: paused.current ? 'paused' : g.phase,
        });
      }
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }, [size, finish]);

  // Pause when hidden or locked.
  useEffect(() => {
    const vis = () => document.hidden && pause(true);
    document.addEventListener('visibilitychange', vis);
    const off = onLock(() => pause(true));
    return () => {
      document.removeEventListener('visibilitychange', vis);
      off();
    };
  }, [pause]);

  useEffect(() => {
    wakeAudio();
    wrap.current?.focus();
  }, []);

  const onKey = (e: React.KeyboardEvent) => {
    const d = KEYS[e.key];
    if (d) {
      e.preventDefault();
      if (paused.current) pause(false);
      steer(game.current, d);
    } else if (e.key === 'p' || e.key === 'P' || e.key === ' ') {
      e.preventDefault();
      pause(!paused.current);
    }
  };

  // Swipe on the canvas.
  const swipe = useRef<{ x: number; y: number } | null>(null);
  const onDown = (e: React.PointerEvent) => {
    swipe.current = { x: e.clientX, y: e.clientY };
  };
  const onUp = (e: React.PointerEvent) => {
    const s = swipe.current;
    swipe.current = null;
    if (!s) return;
    const dx = e.clientX - s.x;
    const dy = e.clientY - s.y;
    if (Math.max(Math.abs(dx), Math.abs(dy)) < 18) return;
    steer(game.current, Math.abs(dx) > Math.abs(dy) ? (dx > 0 ? 'right' : 'left') : dy > 0 ? 'down' : 'up');
  };

  const pad = (d: Dir, label: string, icon: PixName) => (
    <button
      className="btn sm ghost"
      aria-label={label}
      data-dir={d}
      onPointerDown={(e) => {
        e.preventDefault();
        if (paused.current) pause(false);
        steer(game.current, d);
      }}
      onClick={() => steer(game.current, d)}
    >
      <Pix id={icon} />
    </button>
  );

  return (
    <div id="bitHeist" ref={root} data-phase={hud.phase} className={beside ? 'heist beside' : 'heist'}>
      <div className="row between wrap hud" aria-live="polite">
        <span className="small">
          Score <b id="arcScore">{hud.score}</b>
        </span>
        <span className="small">
          Level <b id="arcLevel">{hud.level}</b>
        </span>
        <span className="small lives" role="img" aria-label={`${hud.lives} lives`}>
          Keys{' '}
          <b id="arcLives">
            {Array.from({ length: Math.max(0, hud.lives) }, (_, i) => (
              <Pix key={i} id="key" size={24} />
            ))}
          </b>
        </span>
      </div>
      <div
        ref={wrap}
        tabIndex={0}
        onKeyDown={onKey}
        aria-label="Bit Heist. Arrow keys or WASD to move, P to pause."
        role="application"
        className="arcwrap"
        style={{ width: size || undefined }}
      >
        <canvas ref={canvas} onPointerDown={onDown} onPointerUp={onUp} />
      </div>
      <div className="row wrap" id="arcPad">
        {pad('left', 'Left', 'left')}
        {pad('up', 'Up', 'north')}
        {pad('down', 'Down', 'south')}
        {pad('right', 'Right', 'right')}
      </div>
      <div className="row wrap acts">
        {hud.phase === 'over' ? (
          <button className="btn sm y" id="arcAgain" onClick={restart}>
            Play again
          </button>
        ) : (
          <>
            <button className="btn sm ghost" id="arcPause" onClick={() => pause(!paused.current)}>
              {hud.phase === 'paused' ? 'Resume' : 'Pause'}
            </button>
            <button className="btn sm ghost" id="arcQuit" onClick={finish}>
              End run
            </button>
          </>
        )}
        <button
          className="btn sm ghost"
          id="arcMute"
          aria-pressed={muted}
          onClick={() => {
            setMuted(!muted);
            setMute(!muted);
          }}
        >
          <Pix id={muted ? 'mute' : 'sound'} /> {muted ? 'Sound off' : 'Sound on'}
        </button>
      </div>
    </div>
  );
}
