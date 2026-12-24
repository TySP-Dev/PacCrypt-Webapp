import { useEffect } from 'react';
import { TABS, useNav } from '../state/nav';
import { useSession } from '../state/session';

/** ⌘K / Ctrl+K opens the palette; keys 1–5 switch tabs (not while typing). */
export function useShortcuts() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (useSession.getState().locked) return;
      const nav = useNav.getState();
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        nav.setPalette(!nav.paletteOpen);
        return;
      }
      if (nav.paletteOpen || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = document.activeElement as HTMLElement | null;
      if (t && (/INPUT|TEXTAREA|SELECT/.test(t.tagName) || t.isContentEditable)) return;
      const n = Number(e.key);
      if (n >= 1 && n <= 5) nav.go(TABS[n - 1]!);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
}
