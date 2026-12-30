/**
 * Auto-lock (PLAN §5.3): after the user's idle minutes, after the tab has been hidden for a
 * short while, and the panic lock (Esc three times within a second).
 */
import { create } from 'zustand';
import { useSession } from '../state/session';
import { lockNow, useProfile } from './profile';

const HIDDEN_GRACE_MS = 30_000;
/** How long the warning shows before an idle lock. Any key, click or touch stays unlocked. */
const WARN_MS = 30_000;

/** When the idle lock comes, while its warning shows. */
export const useLockWarning = create<{ at: number | null }>(() => ({ at: null }));
const ACTIVITY = ['pointerdown', 'keydown', 'wheel', 'touchstart'] as const;

export function panicLock() {
  // Hide everything at once; the save and key wipe follow.
  document.body.classList.add('locked');
  void lockNow('Panic lock. Keys were wiped from memory.');
}

export function startAutoLock(): () => void {
  let last = Date.now();
  let hiddenAt: number | null = null;
  let escs: number[] = [];

  const warn = (at: number | null) => {
    if (useLockWarning.getState().at !== at) useLockWarning.setState({ at });
  };
  const active = () => {
    last = Date.now();
    warn(null);
  };
  const whenHidden = () => useProfile.getState().fields.lockWhenHidden !== false;
  const unlocked = () => !useSession.getState().locked && useProfile.getState().phase === 'unlocked';
  const idleMs = () => Math.max(1, Number(useProfile.getState().fields.autoLockMinutes) || 10) * 60_000;

  const tick = setInterval(() => {
    if (!unlocked()) return warn(null);
    const lockAt = last + idleMs();
    if (Date.now() > lockAt) {
      warn(null);
      void lockNow('Locked after being idle.');
      return;
    }
    warn(Date.now() > lockAt - Math.min(WARN_MS, idleMs() / 2) ? lockAt : null);
    if (whenHidden() && hiddenAt && Date.now() - hiddenAt > HIDDEN_GRACE_MS)
      void lockNow('Locked while PacCrypt was in the background.');
  }, 1_000);

  const onVis = () => {
    if (document.visibilityState === 'hidden') hiddenAt = Date.now();
    else {
      if (whenHidden() && hiddenAt && Date.now() - hiddenAt > HIDDEN_GRACE_MS && unlocked())
        void lockNow('Locked while PacCrypt was in the background.');
      hiddenAt = null;
      active();
    }
  };

  const onKey = (e: KeyboardEvent) => {
    if (e.key !== 'Escape' || !unlocked()) return;
    const t = Date.now();
    escs = [...escs.filter((x) => t - x < 1000), t];
    if (escs.length >= 3) {
      escs = [];
      panicLock();
    }
  };

  for (const ev of ACTIVITY) window.addEventListener(ev, active, { passive: true });
  window.addEventListener('keydown', onKey);
  document.addEventListener('visibilitychange', onVis);
  return () => {
    clearInterval(tick);
    for (const ev of ACTIVITY) window.removeEventListener(ev, active);
    window.removeEventListener('keydown', onKey);
    document.removeEventListener('visibilitychange', onVis);
  };
}
