/**
 * A `#ps1.` PacShare link fragment is read once at startup and removed from the address bar
 * and history straight away (PLAN §7), so it doesn't linger in history or get bookmarked.
 */
let pending: string | null = null;

export function captureShareFragment() {
  const h = location.hash;
  if (h.startsWith('#ps1.')) {
    pending = h.slice(1);
    history.replaceState(null, '', location.pathname + location.search);
  }
}

export const takeShareFragment = () => {
  const f = pending;
  pending = null;
  return f;
};
export const hasShareFragment = () => pending !== null;

/** The public address recipients open (direct play serves the app at the site root). */
export function shareBase(): string {
  return `${location.origin}/`;
}

export function fmtExpiry(ms: number): string {
  return ms ? new Date(ms).toISOString().slice(0, 10) : 'never';
}
