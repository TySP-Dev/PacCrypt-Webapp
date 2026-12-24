import { create } from 'zustand';

export const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;
export type Tab = (typeof TABS)[number];

interface NavState {
  tab: Tab;
  /** Element id to scroll to after the tab renders (e.g. "t-pass"). */
  focus: string | null;
  /** Sub-pane inside a tab (vault: codes/logins/notes/keys). */
  pane: string | null;
  paletteOpen: boolean;
  go(tab: Tab, focus?: string | null, pane?: string | null): void;
  setPalette(open: boolean): void;
  consumeFocus(): string | null;
}

export const useNav = create<NavState>((set, get) => ({
  tab: 'home',
  focus: null,
  pane: null,
  paletteOpen: false,
  go: (tab, focus = null, pane = null) =>
    set({ tab, focus, pane: pane ?? (tab === get().tab ? get().pane : null) }),
  setPalette: (paletteOpen) => set({ paletteOpen }),
  consumeFocus: () => {
    const f = get().focus;
    if (f) set({ focus: null });
    return f;
  },
}));
