import { startTidy } from '../features/share/ended';
import { startCodes } from '../features/vault/codes';
import { lazy, Suspense, useEffect, useLayoutEffect, useMemo } from 'react';
import { useNav, type Tab } from '../state/nav';
import { useToasts } from '../state/toasts';
import { SmsToasts } from '../components/rui/effects';
import { TopBar } from './TopBar';
import { Dock } from './Dock';
import { LeftSide, RightSide } from './Sides';
import { useShortcuts } from './useShortcuts';
import { prefersReducedMotion } from '../theme/motion';

// One file per tab (PLAN §11): the first to open loads first, the rest right after it.
const LOAD: Record<Tab, () => Promise<{ default: () => React.JSX.Element }>> = {
  home: () => import('../features/home/HomeTab'),
  vault: () => import('../features/vault/VaultTab'),
  share: () => import('../features/share/ShareTab'),
  tools: () => import('../features/tools/ToolsTab'),
  me: () => import('../features/profile/MeTab'),
};
const LAZY = Object.fromEntries(
  Object.entries(LOAD).map(([t, load]) => [t, lazy(load)]),
) as unknown as Record<Tab, React.LazyExoticComponent<() => React.JSX.Element>>;
/** Tabs that are here already: drawn at once, with no "Loading…" in between. */
const loaded: Partial<Record<Tab, () => React.JSX.Element>> = {};

/** Fetches the other tabs once the first one is up, so opening them never waits. */
function preload() {
  const timer = setTimeout(() => {
    for (const t of Object.keys(LOAD) as Tab[])
      LOAD[t]().then(
        (m) => (loaded[t] = m.default),
        () => undefined, // it is tried again when the tab is opened
      );
  }, 300);
  return () => clearTimeout(timer);
}

export function Shell() {
  const tab = useNav((s) => s.tab);
  const toasts = useToasts((s) => s.toasts);
  const focus = useNav((s) => s.focus);
  useShortcuts();
  useEffect(startCodes, []);
  useEffect(startTidy, []);
  useEffect(preload, []);

  // A new tab starts at the top, at once. A requested card is scrolled to when it has rendered.
  useLayoutEffect(() => {
    window.scrollTo?.({ top: 0, behavior: 'auto' });
  }, [tab]);
  useEffect(() => {
    if (!focus) return;
    const behavior: ScrollBehavior = prefersReducedMotion() ? 'auto' : 'smooth';
    let tries = 0;
    const tick = () => {
      const f = useNav.getState().focus;
      if (!f) return;
      const el = document.getElementById(f);
      if (el) {
        useNav.getState().consumeFocus();
        el.scrollIntoView?.({ behavior, block: 'start' });
      } else if (tries++ < 40) setTimeout(tick, 50);
    };
    tick();
  }, [tab, focus]);

  // Chosen once per visit: swapping it while the tab is open would reset what is typed there.
  const Current = useMemo(() => loaded[tab] ?? LAZY[tab], [tab]);
  return (
    <>
      <div className="shell" id="app">
        <TopBar />
        <div className="layout">
          <LeftSide />
          <main className="main" id="main">
            <Suspense fallback={<div className="glass card small dim">Loading…</div>}>
              <Current />
            </Suspense>
          </main>
          <RightSide />
        </div>
      </div>
      <Dock />
      <SmsToasts toasts={toasts} />
    </>
  );
}
