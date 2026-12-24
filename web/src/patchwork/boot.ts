import { ready, sdk } from './pw';
import { usePlatform, type RunMode } from './store';
import { useSettings } from '../state/settings';
import type { PwPlayer } from './types';

/** Reads pw.ready(), applies settings, and keeps player and settings changes flowing in. */
export async function bootPatchwork(
  onPlayerChange?: (prev: PwPlayer, next: PwPlayer) => void,
): Promise<void> {
  const r = await ready();
  const mode: RunMode = !r.framed ? 'local' : r.direct ? 'direct' : 'framed';
  usePlatform.getState().set({
    booted: true,
    mode,
    signedIn: r.framed && r.signedIn,
    player: r.framed ? r.player : { signedIn: false },
    sdkVersion: sdk()?.version ?? null,
  });
  useSettings.getState().apply(r.settings);
  const s = sdk();
  if (!s || !r.framed) return;
  s.player.onChange((next) => {
    const prev = usePlatform.getState().player;
    usePlatform.getState().set({ player: next, signedIn: next.signedIn });
    onPlayerChange?.(prev, next);
  });
  s.settings.onChange((v) => useSettings.getState().apply(v));
}
