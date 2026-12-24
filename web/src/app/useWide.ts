import { useSyncExternalStore } from 'react';

/** The width where the side panels appear. Must match `.side` in arcade.css. */
const q = typeof matchMedia === 'function' ? matchMedia('(min-width: 1120px)') : null;

/** True when the side panels, and so the profile card, are on screen. */
export function useWide(): boolean {
  return useSyncExternalStore(
    (cb) => {
      q?.addEventListener('change', cb);
      return () => q?.removeEventListener('change', cb);
    },
    () => !!q?.matches,
    () => false,
  );
}
