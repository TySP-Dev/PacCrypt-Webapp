import { useEffect, useRef, useState, type ReactNode } from 'react';
import { toast } from '../state/toasts';

/** A button that only fires after being held (for destructive actions; no confirm() in the frame). */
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
  const down = () => {
    held.current = true;
    start.current = null;
    raf.current = requestAnimationFrame(tick);
  };
  const up = () => {
    if (held.current) toast('Press and hold the button to confirm.');
    held.current = false;
    start.current = null;
    cancelAnimationFrame(raf.current);
    setP(0);
  };
  return (
    <button
      id={id}
      className={className}
      onPointerDown={down}
      onPointerUp={up}
      onPointerLeave={up}
      onKeyDown={(e) => (e.key === ' ' || e.key === 'Enter') && !held.current && down()}
      onKeyUp={up}
      aria-label={
        label || typeof children === 'string' ? `${label ?? String(children)} (press and hold)` : undefined
      }
      style={{
        backgroundImage: p
          ? `linear-gradient(90deg, rgba(255,77,94,.45) ${p * 100}%, transparent ${p * 100}%)`
          : undefined,
      }}
    >
      {children}
    </button>
  );
}
