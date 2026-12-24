import { useSyncExternalStore } from 'react';

const q = typeof matchMedia === 'function' ? matchMedia('(prefers-reduced-motion: reduce)') : null;

export function prefersReducedMotion(): boolean {
  return !!q?.matches || document.documentElement.classList.contains('reduce-motion');
}

/** True when the OS asks for less motion, or the profile's reduced-motion setting is on. */
export function useReducedMotion(): boolean {
  return useSyncExternalStore(
    (cb) => {
      q?.addEventListener('change', cb);
      const mo = new MutationObserver(cb);
      mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
      return () => {
        q?.removeEventListener('change', cb);
        mo.disconnect();
      };
    },
    prefersReducedMotion,
    () => false,
  );
}
