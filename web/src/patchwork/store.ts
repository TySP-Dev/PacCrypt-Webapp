/** Patchwork state: whether its SDK is loaded here and who is signed in to it. Public data only. */
import { create } from 'zustand';
import type { PwPlayer } from './types';

/** `external`: Patchwork answered on our site. `local`: its SDK isn't loaded, or didn't answer. */
export type RunMode = 'external' | 'local';

interface PlatformState {
  mode: RunMode;
  signedIn: boolean;
  player: PwPlayer;
  sdkVersion: string | null;
  set(p: Partial<PlatformState>): void;
}

export const usePlatform = create<PlatformState>((set) => ({
  mode: 'local',
  signedIn: false,
  player: { signedIn: false },
  sdkVersion: null,
  set: (p) => set(p),
}));

/** Connected to Patchwork: its chat, scores and achievements work. */
export function isMember(s: { mode: RunMode; signedIn: boolean }): boolean {
  return s.mode !== 'local' && s.signedIn;
}
