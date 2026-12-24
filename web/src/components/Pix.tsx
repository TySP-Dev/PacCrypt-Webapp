import { FACES, FACE_COLOURS, PIX, type PixName } from './pix-art';

/** One path per character in a pixel grid. */
export function gridPaths(art: string): Record<string, string> {
  const d: Record<string, string> = {};
  art
    .trim()
    .split('\n')
    .forEach((row, y) => {
      for (const m of row.matchAll(/([^.])\1*/g))
        d[m[1]!] = `${d[m[1]!] ?? ''}M${m.index} ${y}h${m[0].length}v1h-${m[0].length}z`;
    });
  return d;
}

const cache = new Map<string, Record<string, string>>();
const paths = (key: string, art: string) => {
  let d = cache.get(key);
  if (!d) cache.set(key, (d = gridPaths(art)));
  return d;
};

/** A PacCrypt pixel icon in the current text colour. Sizes that are multiples of 12 are sharpest. */
export function Pix({ id, size = 12 }: { id: PixName; size?: number }) {
  const d = paths(id, PIX[id]);
  return (
    <svg className="pix" data-icon={id} viewBox="0 0 12 12" width={size} height={size} aria-hidden="true">
      <path d={d['#']} fill="currentColor" />
      {d['+'] && <path d={d['+']} fill="currentColor" opacity="0.4" />}
    </svg>
  );
}

/** One of the avatars a player can pick. */
export function Face({ id }: { id: string }) {
  const face = FACES[id];
  if (!face) return null;
  return (
    <svg className="pix face" viewBox="0 0 12 12" aria-hidden="true">
      {Object.entries(paths(id, face.art)).map(([c, d]) => (
        <path key={c} d={d} fill={FACE_COLOURS[c]} />
      ))}
    </svg>
  );
}
