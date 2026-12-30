import { useEffect } from 'react';
import { TABS, useNav } from '../state/nav';
import { useProfile } from '../account/profile';
import { useSession } from '../state/session';

/** Keys 1–5 switch tabs (not while typing). They can be turned off, because speech input and some
 * keyboards press single keys by accident (WCAG 2.1.4). */
export function useShortcuts() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (useSession.getState().locked || useProfile.getState().fields.shortcuts === false) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const t = document.activeElement as HTMLElement | null;
      if (t && (/INPUT|TEXTAREA|SELECT/.test(t.tagName) || t.isContentEditable)) return;
      const n = Number(e.key);
      if (n >= 1 && n <= 5) useNav.getState().go(TABS[n - 1]!);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
}
