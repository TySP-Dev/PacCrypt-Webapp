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

export interface Hud {
  score: number;
  lives: number;
  level: number;
  phase: Game['phase'] | 'paused';
}

export default function BitHeist({ onOver }: { onOver: (score: number, level: number) => void }) {
  const wrap = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const game = useRef<Game>(newGame());
  const paused = useRef(false);
  const reported = useRef(false);
  const [hud, setHud] = useState<Hud>({ score: 0, lives: 3, level: 1, phase: 'ready' });
  const [muted, setMute] = useState(isMuted);
  const [T, setT] = useState(20);

  // Tile size follows the card width.
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const fit = () => setT(Math.max(12, Math.min(28, Math.floor(el.clientWidth / W))));
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(el);
    return () => ro.disconnect();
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
    if (!cv) return;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = W * T * dpr;
    cv.height = H * T * dpr;
    cv.style.width = `${W * T}px`;
    cv.style.height = `${H * T}px`;
    const ctx = cv.getContext('2d')!;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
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
  }, [T, finish]);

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
    <div id="bitHeist" data-phase={hud.phase}>
      <div className="row between wrap" style={{ marginBottom: 8 }} aria-live="polite">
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
        style={{ display: 'grid', placeItems: 'center', touchAction: 'none' }}
      >
        <canvas
          ref={canvas}
          onPointerDown={onDown}
          onPointerUp={onUp}
          style={{ borderRadius: 12, border: '2px solid var(--line)', imageRendering: 'pixelated' }}
        />
      </div>
      <div className="row wrap" style={{ justifyContent: 'center', marginTop: 10, gap: 6 }} id="arcPad">
        {pad('left', 'Left', 'left')}
        {pad('up', 'Up', 'north')}
        {pad('down', 'Down', 'south')}
        {pad('right', 'Right', 'right')}
      </div>
      <div className="row wrap" style={{ justifyContent: 'center', marginTop: 10 }}>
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
