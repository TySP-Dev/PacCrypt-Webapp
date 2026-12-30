/**
 * Loads Patchwork's SDK on our own site (PatchworkDOCS/api/external.md). The script runs with full
 * access to this page and can't be pinned, so it is only ever loaded for someone who chose
 * Patchwork or linked it, and never for anyone else (SECURITY.md).
 */
import { ready, sdk } from './pw';
import { usePlatform } from './store';
import type { PwPlayer } from './types';

const SDK_URL = import.meta.env.DEV
  ? '/__pw/sdk/v1/patchwork.js'
  : 'https://patchworklabs.app/sdk/v1/patchwork.js';

let loading: Promise<boolean> | null = null;

function loadScript(app: string): Promise<boolean> {
  if (sdk()) return Promise.resolve(true);
  loading ??= new Promise<boolean>((done) => {
    const el = document.createElement('script');
    const end = (ok: boolean) => {
      clearTimeout(timer);
      if (!ok) {
        // Another try needs a new element.
        el.remove();
        loading = null;
      }
      done(ok);
    };
    const timer = setTimeout(() => end(false), 10_000);
    el.src = SDK_URL;
    el.dataset.app = app;
    el.onload = () => end(!!sdk());
    el.onerror = () => end(false);
    document.head.append(el);
  });
  return loading;
}

type OnPlayer = (prev: PwPlayer, next: PwPlayer) => void;
let started: Promise<boolean> | null = null;
let onPlayer: OnPlayer | null = null;

export const onPatchworkPlayer = (cb: OnPlayer) => {
  onPlayer = cb;
};

/** Connects this page to Patchwork. Resolves false when Patchwork can't be reached here. */
export function startPatchwork(app = 'paccrypt'): Promise<boolean> {
  started ??= boot(app).then((ok) => {
    if (!ok) started = null;
    return ok;
  });
  return started;
}

async function boot(app: string): Promise<boolean> {
  if (!(await loadScript(app))) return false;
  const r = await ready();
  if (!r.external && !r.framed) return false;
  usePlatform.getState().set({
    mode: 'external',
    signedIn: r.signedIn,
    player: r.player,
    sdkVersion: sdk()?.version ?? null,
  });
  sdk()?.player.onChange((next) => {
    const prev = usePlatform.getState().player;
    usePlatform.getState().set({ player: next, signedIn: next.signedIn });
    onPlayer?.(prev, next);
  });
  return true;
}
