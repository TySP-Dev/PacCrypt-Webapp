import { useState } from 'react';
import type { QrMatrix } from '../../crypto/types';

const QUIET = 4; // modules of empty space around the code

/** One path of all dark modules inside (or outside) the three corner squares. */
function draw(m: QrMatrix, corners: boolean) {
  const corner = (x: number, y: number) => {
    const edge = m.size - 7;
    return (x < 7 && (y < 7 || y >= edge)) || (x >= edge && y < 7);
  };
  let d = '';
  for (let y = 0; y < m.size; y++)
    for (let x = 0; x < m.size; x++)
      if (m.bits[y * m.size + x] === '1' && corner(x, y) === corners)
        d += `M${x + QUIET} ${y + QUIET}h1v1h-1z`;
  return d;
}

/**
 * A QR code in the app's neon. Some older cameras only read dark-on-light codes, so pressing it
 * swaps the colours. A code with a lot in it is drawn bigger.
 */
export function Qr({ m, label, caption }: { m: QrMatrix; label: string; caption: string }) {
  const [plain, setPlain] = useState(false);
  const n = m.size + QUIET * 2;
  // Whole pixels per module, or its edges blur and it can't be read.
  const scale = n <= 50 ? 4 : n <= 101 ? 3 : 2;
  return (
    <div className="qr">
      <button
        className={plain ? 'plain' : ''}
        style={{ width: n * scale + 4 }} // and its 2px frame
        aria-pressed={plain}
        aria-label={`${label}. Press to swap its colors if a camera can't read it`}
        data-tip="Won't scan? Press to swap its colors"
        onClick={() => setPlain(!plain)}
      >
        <svg viewBox={`0 0 ${n} ${n}`} shapeRendering="crispEdges" aria-hidden="true">
          <rect className="paper" width={n} height={n} />
          <path className="mod" d={draw(m, false)} />
          <path className="corner" d={draw(m, true)} />
        </svg>
      </button>
      <span>{caption}</span>
    </div>
  );
}
