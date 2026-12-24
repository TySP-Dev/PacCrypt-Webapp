import { useEffect, useRef, useState } from 'react';
import { toast } from '../state/toasts';
import { prefersReducedMotion } from '../theme/motion';
import { PixelText } from '../theme/PixelText';
import { SKULL } from './Sprite';

/** The skull's grid rows from `a` up to `b`, so the shackle can open on its own. */
const rows = (a: number, b: number) =>
  SKULL.split('z')
    .filter((p) => {
      const y = Number(/^M\d+ (\d+)/.exec(p)?.[1] ?? -1);
      return y >= a && y < b;
    })
    .map((p) => `${p}z`)
    .join('');
const SHACKLE = rows(0, 5);
const FACE = rows(5, 17);

const NAME = 'PACCRYPT';
const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789';
const CLICKS = 5;
const WITHIN_MS = 2000;
const OPEN_MS = 2400;

/** The logo and the name. The skull looks around and shakes when clicked; the fifth quick click opens it. */
export function Brand() {
  const [clicks, setClicks] = useState(0);
  const [hard, setHard] = useState(1);
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(NAME);
  const times = useRef<number[]>([]);

  useEffect(() => {
    if (!open) return;
    const start = performance.now();
    // The name scrambles, then decrypts letter by letter. The lock shuts once it's readable.
    const spin = setInterval(() => {
      const t = (performance.now() - start) / (OPEN_MS - 500);
      const settled = Math.floor((t * 1.4 - 0.4) * NAME.length);
      setName(
        [...NAME]
          .map((c, i) => (i < settled ? c : LETTERS[Math.floor(Math.random() * LETTERS.length)]))
          .join(''),
      );
    }, 60);
    const end = setTimeout(() => setOpen(false), OPEN_MS);
    return () => {
      clearInterval(spin);
      clearTimeout(end);
      setName(NAME);
    };
  }, [open]);

  const click = () => {
    const t = Date.now();
    times.current = [...times.current.filter((x) => t - x < WITHIN_MS), t];
    const n = times.current.length;
    setClicks((c) => c + 1);
    setHard(Math.min(n, CLICKS));
    if (n < CLICKS || open) return;
    times.current = [];
    toast('You cracked the lock! Good thing your real vault uses better ones.', { kind: 'ok' });
    if (!prefersReducedMotion()) setOpen(true);
  };

  return (
    <>
      <button
        id="mascot"
        className={`mascot${open ? ' open' : ''}`}
        aria-label="PacCrypt skull"
        onClick={click}
      >
        {/* A new key restarts the shake on every click. */}
        <svg
          key={clicks}
          className={clicks ? 'shake' : ''}
          style={{ '--hard': hard } as React.CSSProperties}
          viewBox="-1 0 17 17"
          aria-hidden="true"
        >
          <path className="shackle" d={SHACKLE} />
          <path d={FACE} />
          <path className="eyes" d="M4 8h1v1h-1zM10 8h1v1h-1z" />
        </svg>
      </button>
      <div id="logo" data-rui="ShinyText">
        <PixelText text={name} px={4} color="url(#shine)" label={false} />
        <span className="sr">PacCrypt</span>
      </div>
    </>
  );
}
