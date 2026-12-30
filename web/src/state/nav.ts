import { create } from 'zustand';

export const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;
/** The dock's tabs, and the settings page, which opens from the header and from Me. */
export type Tab = (typeof TABS)[number] | 'settings';

interface NavState {
  tab: Tab;
  /** Element id to scroll to after the tab renders (e.g. "t-pass"). */
  focus: string | null;
  /** Sub-pane inside a tab (vault: codes/logins/wifi/notes/keys; settings: its sections). */
  pane: string | null;
  go(tab: Tab, focus?: string | null, pane?: string | null): void;
  consumeFocus(): string | null;
}

export const useNav = create<NavState>((set, get) => ({
  tab: 'home',
  focus: null,
  pane: null,
  go: (tab, focus = null, pane = null) =>
    set({ tab, focus, pane: pane ?? (tab === get().tab ? get().pane : null) }),
  consumeFocus: () => {
    const f = get().focus;
    if (f) set({ focus: null });
    return f;
  },
}));
