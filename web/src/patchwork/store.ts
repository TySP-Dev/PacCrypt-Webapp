/** Platform state: where we run and who is signed in. Public data only. */
import { create } from 'zustand';
import type { PwPlayer } from './types';

export type RunMode = 'framed' | 'direct' | 'local';

interface PlatformState {
  booted: boolean;
  mode: RunMode;
  signedIn: boolean;
  player: PwPlayer;
  sdkVersion: string | null;
  set(p: Partial<PlatformState>): void;
}

export const usePlatform = create<PlatformState>((set) => ({
  booted: false,
  mode: 'local',
  signedIn: false,
  player: { signedIn: false },
  sdkVersion: null,
  set: (p) => set(p),
}));

/** Signed-in Patchwork member (cloud saves, chat) vs guest (this device only). */
export function isMember(s: { mode: RunMode; signedIn: boolean }): boolean {
  return s.mode !== 'local' && s.signedIn;
}

/** Direct play, signed out: PacShare pickup mode only (PLAN §7.1). */
export function isPickupMode(s: { mode: RunMode; signedIn: boolean }): boolean {
  return s.mode === 'direct' && !s.signedIn;
}
