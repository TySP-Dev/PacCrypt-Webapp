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

/**
 * Things with a line icon in the navigation, the header or beside them (Sprite.tsx). They look the
 * same everywhere, so there is no pixel version to pick by mistake.
 */
export const LINE = [
  'home',
  'vault',
  'share',
  'tools',
  'me',
  'lock',
  'unlock',
  'bug',
  'search',
  'shield',
] as const;
export type IconName = PixName | (typeof LINE)[number];

const cache = new Map<string, Record<string, string>>();
const paths = (key: string, art: string) => {
  let d = cache.get(key);
  if (!d) cache.set(key, (d = gridPaths(art)));
  return d;
};

/** An icon in the current text colour: the line one if it has one, else pixel art (sharpest at multiples of 12). */
export function Pix({ id, size = 12 }: { id: IconName; size?: number }) {
  if ((LINE as readonly string[]).includes(id)) {
    // Thin lines need a little more room than pixel art to read at text size.
    const px = size === 12 ? 14 : size;
    return (
      <svg className="i pix line" data-icon={id} style={{ width: px, height: px }} aria-hidden="true">
        <use href={`#i-${id}`} />
      </svg>
    );
  }
  return <PixelIcon id={id as PixName} size={size} />;
}

function PixelIcon({ id, size }: { id: PixName; size: number }) {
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
