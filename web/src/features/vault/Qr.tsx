import type { QrMatrix } from '../../crypto/types';

/** Draws a QR matrix as one SVG path (crisp at any size, no image files). */
export function Qr({ m, size = 180, label }: { m: QrMatrix; size?: number; label: string }) {
  const q = 4; // quiet zone
  let d = '';
  for (let y = 0; y < m.size; y++)
    for (let x = 0; x < m.size; x++) if (m.bits[y * m.size + x] === '1') d += `M${x + q} ${y + q}h1v1h-1z`;
  const n = m.size + q * 2;
  return (
    <svg
      className="qr"
      viewBox={`0 0 ${n} ${n}`}
      width={size}
      height={size}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect width={n} height={n} fill="#fff" />
      <path d={d} fill="#05060f" />
    </svg>
  );
}
