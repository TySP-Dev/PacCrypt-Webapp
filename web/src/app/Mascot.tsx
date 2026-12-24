import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Pix } from '../components/Pix';
import type { PixName } from '../components/pix-art';
import { toast } from '../state/toasts';
import { prefersReducedMotion } from '../theme/motion';
import { PixelText } from '../theme/PixelText';
import { SKULL } from './Sprite';

/** The skull's grid rows from `a` up to `b`, so its parts can move on their own. */
const rows = (a: number, b: number) =>
  SKULL.split('z')
    .filter((p) => {
      const y = Number(/^M\d+ (\d+)/.exec(p)?.[1] ?? -1);
      return y >= a && y < b;
    })
    .map((p) => `${p}z`)
    .join('');
const SHACKLE = rows(0, 5);
const HEAD = rows(5, 13);
const JAW = rows(13, 17);

const NAME = 'PACCRYPT';
const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789';
const COLOURS = ['var(--yellow)', 'var(--cyan)', 'var(--magenta)', 'var(--green)'];
const LOOT: PixName[] = ['key', 'dot', 'key', 'spark', 'dot'];
const CLICKS = 5;
const WITHIN_MS = 2000;
const HEIST_MS = 2000;

interface Bit {
  icon: PixName;
  style: React.CSSProperties;
}
function loot(from: DOMRect): Bit[] {
  const reach = Math.hypot(window.innerWidth, window.innerHeight);
  return Array.from({ length: 44 }, (_, i) => {
    // The logo is in a corner, so most of it flies into the page.
    const angle = Math.random() * Math.PI * 0.75 - 0.35;
    const far = reach * (0.15 + Math.random() * 0.75);
    return {
      icon: LOOT[i % LOOT.length]!,
      style: {
        left: from.left + from.width / 2 - 12,
        top: from.top + from.height / 2 - 12,
        color: COLOURS[i % COLOURS.length],
        animationDelay: `${Math.round(Math.random() * 250)}ms`,
        '--dx': `${Math.round(Math.cos(angle) * far)}px`,
        '--dy': `${Math.round(Math.sin(angle) * far)}px`,
        '--spin': `${Math.round(Math.random() * 720 - 360)}deg`,
      } as React.CSSProperties,
    };
  });
}

/** The logo and the name. A click makes the skull chomp; five quick ones break the vault open. */
export function Brand() {
  const [chomp, setChomp] = useState(0);
  const [hit, setHit] = useState(false);
  const [heist, setHeist] = useState<Bit[] | null>(null);
  const [name, setName] = useState(NAME);
  const times = useRef<number[]>([]);
  const button = useRef<HTMLButtonElement>(null);
  const blink = useRef<ReturnType<typeof setTimeout>>();

  useEffect(() => {
    return () => clearTimeout(blink.current);
  }, []);
  useEffect(() => {
    if (!heist) return;
    const start = performance.now();
    // The name scrambles, then settles letter by letter.
    const spin = setInterval(() => {
      const settled = Math.floor(((performance.now() - start) / (HEIST_MS - 300)) * (NAME.length + 1));
      setName(
        [...NAME]
          .map((c, i) => (i < settled ? c : LETTERS[Math.floor(Math.random() * LETTERS.length)]))
          .join(''),
      );
    }, 60);
    const end = setTimeout(() => setHeist(null), HEIST_MS);
    return () => {
      clearInterval(spin);
      clearTimeout(end);
      setName(NAME);
    };
  }, [heist]);

  const click = () => {
    setChomp((n) => n + 1);
    setHit(true);
    clearTimeout(blink.current);
    blink.current = setTimeout(() => setHit(false), 260);
    if (heist) return;
    const t = Date.now();
    times.current = [...times.current.filter((x) => t - x < WITHIN_MS), t];
    if (times.current.length < CLICKS) return;
    times.current = [];
    toast('You cracked the lock! Good thing your real vault uses better ones.', { kind: 'ok' });
    if (!prefersReducedMotion()) setHeist(loot(button.current!.getBoundingClientRect()));
  };

  return (
    <>
      <button
        ref={button}
        id="mascot"
        className={`mascot${heist ? ' open' : ''}${hit ? ' hit' : ''}`}
        aria-label="PacCrypt skull"
        onClick={click}
      >
        {/* A new key restarts the animation on every click. */}
        <svg key={chomp} className={chomp ? 'chomp' : ''} viewBox="-1 0 17 17" aria-hidden="true">
          <path className="shackle" d={SHACKLE} />
          <path d={HEAD} />
          <path className="jaw" d={JAW} />
          <path className="eyes" d="M4 8h1v1h-1zM10 8h1v1h-1z" />
        </svg>
      </button>
      <div id="logo" data-rui="ShinyText">
        <PixelText text={name} px={4} color="url(#shine)" label={false} />
        <span className="sr">PacCrypt</span>
      </div>
      {heist &&
        createPortal(
          <div className="heist" aria-hidden="true">
            {heist.map((b, i) => (
              <span key={i} style={b.style}>
                <Pix id={b.icon} size={24} />
              </span>
            ))}
          </div>,
          document.body,
        )}
    </>
  );
}
