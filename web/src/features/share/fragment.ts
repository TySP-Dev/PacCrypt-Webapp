/**
 * A PacShare link fragment (`#ps1.` holds the share itself, `#ps2.` names one on our server) or a
 * "don't email me" token is read once at startup and removed from the address bar
 * and history straight away (PLAN §7), so it doesn't linger in history or get bookmarked.
 */
let pending: string | null = null;

export function captureShareFragment() {
  const h = location.hash;
  if (/^#(ps1|ps2|noemail)\./.test(h)) {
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

/** Calls `cb` when a share link is opened while the app is running. Returns an unsubscribe. */
export function onShareFragment(cb: () => void): () => void {
  const on = () => {
    captureShareFragment();
    if (pending) cb();
  };
  window.addEventListener('hashchange', on);
  return () => window.removeEventListener('hashchange', on);
}

/** The public address recipients open (direct play serves the app at the site root). */
export function shareBase(): string {
  return `${location.origin}/`;
}

/** The share part of a pasted link, or null when there is none. */
export function shareFragment(text: string): string | null {
  const m = /(?:^|#)(ps1\.\S+|ps2\.[\w-]{22})$/.exec(text.trim());
  return m ? m[1]! : null;
}

export function fmtExpiry(ms: number): string {
  return ms ? new Date(ms).toISOString().slice(0, 10) : 'never';
}
