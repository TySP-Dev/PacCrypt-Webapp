import { lockNow } from '../account/profile';
import { startCodes } from '../features/vault/codes';
import { lazy, Suspense, useEffect, useMemo } from 'react';
import { useNav, type Tab } from '../state/nav';
import { useToasts } from '../state/toasts';
import { SmsToasts } from '../components/rui/effects';
import { TopBar } from './TopBar';
import { Dock } from './Dock';
import { CommandPalette } from './CommandPalette';
import { baseCommands, type Command } from './commands';
import { LeftSide, RightSide } from './Sides';
import { reportBug } from './support';
import { useShortcuts } from './useShortcuts';
import { prefersReducedMotion } from '../theme/motion';

// Each tab loads only when it is first opened (PLAN §11: code-split per tab).
const TABS: Record<Tab, React.LazyExoticComponent<() => React.JSX.Element>> = {
  home: lazy(() => import('../features/home/HomeTab')),
  vault: lazy(() => import('../features/vault/VaultTab')),
  share: lazy(() => import('../features/share/ShareTab')),
  tools: lazy(() => import('../features/tools/ToolsTab')),
  me: lazy(() => import('../features/profile/MeTab')),
};

export function Shell({ extraCommands = [] }: { extraCommands?: Command[] }) {
  const tab = useNav((s) => s.tab);
  const go = useNav((s) => s.go);
  const toasts = useToasts((s) => s.toasts);
  const focus = useNav((s) => s.focus);
  useShortcuts();
  useEffect(startCodes, []);

  const commands = useMemo(
    () => [
      ...baseCommands(go, {
        lock: () => void lockNow(),
        support: () => void reportBug(),
      }),
      ...extraCommands,
    ],
    [go, extraCommands],
  );

  // Scroll to the requested card once the tab has rendered; otherwise to the top.
  useEffect(() => {
    const behavior: ScrollBehavior = prefersReducedMotion() ? 'auto' : 'smooth';
    let tries = 0;
    const tick = () => {
      const f = useNav.getState().focus;
      if (!f) return window.scrollTo?.({ top: 0, behavior });
      const el = document.getElementById(f);
      if (el) {
        useNav.getState().consumeFocus();
        el.scrollIntoView?.({ behavior, block: 'start' });
      } else if (tries++ < 40) setTimeout(tick, 50);
    };
    tick();
  }, [tab, focus]);

  const Current = TABS[tab];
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
      <CommandPalette commands={commands} />
      <SmsToasts toasts={toasts} />
    </>
  );
}
