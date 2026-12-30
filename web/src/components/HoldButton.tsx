import { useEffect, useRef, useState, type ReactNode } from 'react';

/** How long a first press waits for the second one, and how soon that may come. */
const ARMED_MS = 5000;
const NOT_A_DOUBLE_CLICK_MS = 500;

/**
 * A button for things that can't be undone. It fires after being held, or when it is pressed twice:
 * holding is hard or impossible with some hands, switches and screen readers.
 */
export function HoldButton({
  onHeld,
  children,
  className,
  ms = 1500,
  id,
  label,
}: {
  onHeld: () => void;
  children: ReactNode;
  className?: string;
  ms?: number;
  id?: string;
  /** Accessible name, when the visible text needs more context. */
  label?: string;
}) {
  const [p, setP] = useState(0);
  const start = useRef<number | null>(null);
  const raf = useRef(0);
  useEffect(() => () => cancelAnimationFrame(raf.current), []);
  const held = useRef(false);
  // Uses the frame timestamp rAF passes in, so render stays pure.
  const tick = (t: number) => {
    if (!held.current) return;
    start.current ??= t;
    const v = Math.min(1, (t - start.current) / ms);
    setP(v);
    if (v >= 1) {
      held.current = false;
      start.current = null;
      setP(0);
      onHeld();
    } else raf.current = requestAnimationFrame(tick);
  };
  const [armed, setArmed] = useState(0);
  useEffect(() => {
    if (!armed) return;
    const t = setTimeout(() => setArmed(0), ARMED_MS);
    return () => clearTimeout(t);
  }, [armed]);
  const down = () => {
    held.current = true;
    start.current = null;
    raf.current = requestAnimationFrame(tick);
  };
  const stop = () => {
    const was = held.current;
    held.current = false;
    start.current = null;
    cancelAnimationFrame(raf.current);
    setP(0);
    return was;
  };
  const press = () => {
    const now = Date.now();
    if (!armed) return setArmed(now);
    if (now - armed < NOT_A_DOUBLE_CLICK_MS) return;
    setArmed(0);
    onHeld();
  };
  const isKey = (e: React.KeyboardEvent) => e.key === ' ' || e.key === 'Enter';
  return (
    <button
      id={id}
      className={className}
      onPointerDown={down}
      onPointerUp={() => stop() && press()}
      onPointerLeave={stop}
      onKeyDown={(e) => {
        if (!isKey(e)) return;
        e.preventDefault(); // or the browser also sends a click
        if (!held.current && !e.repeat) down();
      }}
      onKeyUp={(e) => {
        if (!isKey(e)) return;
        e.preventDefault();
        if (stop()) press();
      }}
      onClick={(e) => {
        // A click that neither a pointer nor a key made: a screen reader or voice control.
        if (e.detail === 0) press();
      }}
      aria-label={
        armed
          ? undefined
          : label || typeof children === 'string'
            ? `${label ?? String(children)} (hold, or press twice)`
            : undefined
      }
      style={{
        backgroundImage: p
          ? `linear-gradient(90deg, rgba(255,77,94,.45) ${p * 100}%, transparent ${p * 100}%)`
          : undefined,
      }}
    >
      {/* Announced where it is, so the second press isn't a guess. */}
      <span aria-live="polite">{armed ? 'Press again to confirm' : children}</span>
    </button>
  );
}
