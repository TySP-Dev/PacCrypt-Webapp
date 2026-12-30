/** Re-implemented Reverse UI-style effects (see README.md). Each honours reduced motion. */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useReducedMotion } from '../../theme/motion';
import { Icon } from '../../app/Sprite';
import type { Toast } from '../../state/toasts';

const GLYPH = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz0123456789+/=#$%&*<>';
const rg = () => GLYPH[(Math.random() * GLYPH.length) | 0]!;

/** TextScrambleEffect: characters settle into `text`. The final DOM text is always exactly `text`. */
export function ScrambleText({
  text,
  duration = 850,
  className,
  id,
}: {
  text: string;
  duration?: number;
  className?: string;
  id?: string;
}) {
  const reduce = useReducedMotion();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    delete el.dataset.done;
    if (reduce || text.length > 4000) {
      el.textContent = text;
      el.dataset.done = '1';
      return;
    }
    const t0 = performance.now();
    const ord = Array.from({ length: text.length }, () => Math.random() * 0.7);
    let raf = 0;
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / duration);
      let s = '';
      for (let i = 0; i < text.length; i++)
        s += p >= ord[i]! + 0.3 * (i / text.length) || /\s/.test(text[i]!) ? text[i] : rg();
      el.textContent = p >= 1 ? text : s;
      if (p < 1) raf = requestAnimationFrame(step);
      else el.dataset.done = '1';
    };
    raf = requestAnimationFrame(step);
    return () => {
      cancelAnimationFrame(raf);
      el.textContent = text;
      el.dataset.done = '1';
    };
  }, [text, duration, reduce]);
  return (
    <div ref={ref} id={id} className={`scr ${className ?? ''}`} data-rui="TextScrambleEffect" tabIndex={0} />
  );
}

/** RandomSequence: a shimmering cipher stream behind a card. Decorative only. */
export function RandomSequence() {
  const reduce = useReducedMotion();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const N = 1600;
    const arr = Array.from({ length: N }, rg);
    el.textContent = arr.join('');
    if (reduce) return;
    const t = setInterval(() => {
      if (!el.offsetParent || document.hidden) return;
      for (let k = 0; k < 80; k++) arr[(Math.random() * N) | 0] = rg();
      el.textContent = arr.join('');
    }, 250);
    return () => clearInterval(t);
  }, [reduce]);
  return <div className="rseq" ref={ref} aria-hidden="true" data-rui="RandomSequence" />;
}

const SYNC_TIP = {
  synced: 'Encrypted on this device, then saved to your account.',
  syncing: 'Encrypting and saving your changes.',
  local: 'Saved, encrypted, in this browser only.',
  error: 'Keep this page open until your changes are saved.',
};

/** CloudSyncing chip. `state` drives the animation; local mode greys it out. */
export function CloudSyncing({
  text,
  state,
}: {
  text: string;
  state: 'synced' | 'syncing' | 'local' | 'error';
}) {
  return (
    <span
      className={`chip np sync-${state}`}
      id="syncChip"
      data-rui="CloudSyncing"
      data-status={text}
      data-tip={SYNC_TIP[state]}
    >
      <span className="csync" aria-hidden="true">
        <span className="cs-cloud">
          <i />
          <i />
          <svg viewBox="0 0 24 24">
            <path d="M7 18h10a4 4 0 0 0 .6-8 5.5 5.5 0 0 0-10.6 1.6A3.2 3.2 0 0 0 7 18Z" />
          </svg>
        </span>
        <span className="cs-line">
          <b />
        </span>
        <span className="cs-dev" />
      </span>
      <span id="syncTxt">{text}</span>
    </span>
  );
}

/** BarsLoader for slow key derivation. */
export function BarsLoader({ label }: { label: string }) {
  return (
    <div className="derive" data-rui="BarsLoader" role="status">
      <span className="bars" aria-hidden="true">
        <i />
        <i />
        <i />
        <i />
        <i />
      </span>
      <span>{label}</span>
    </div>
  );
}

/** SMSAlert-style toast stack. */
export function SmsToasts({ toasts }: { toasts: Toast[] }) {
  return (
    <div className="toasts" role="status" aria-live="polite" data-rui="SMSAlert">
      {toasts.map((t) => (
        <SmsToast key={t.id} t={t} />
      ))}
    </div>
  );
}

function SmsToast({ t }: { t: Toast }) {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const r = requestAnimationFrame(() => requestAnimationFrame(() => setShown(true)));
    return () => cancelAnimationFrame(r);
  }, []);
  return (
    <div className={`sms ${shown ? 'in' : ''} k-${t.kind}`} data-rui="SMSAlert">
      <span className="sic">
        <svg width="22" height="22" aria-hidden="true">
          <use href="#i-logo" />
        </svg>
      </span>
      <div className="grow">
        <div className="sh">
          <b>{t.title}</b>
          <span>now</span>
        </div>
        <div className="sb">{t.body}</div>
      </div>
    </div>
  );
}

export function GradientBadge({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={`gbadge ${className ?? ''}`} data-rui="GradientBadge">
      {children}
    </span>
  );
}

export function ShinyButton({
  children,
  className,
  icon,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { icon?: string }) {
  return (
    <button className={`btn pri shiny ${className ?? ''}`} data-rui="ShinyButton" {...rest}>
      {icon && <Icon id={icon} small />} {children}
    </button>
  );
}
