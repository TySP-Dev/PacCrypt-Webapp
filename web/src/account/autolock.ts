/**
 * Auto-lock (PLAN §5.3): after the user's idle minutes, after the tab has been hidden for a
 * short while, and the panic lock (Esc three times within a second).
 */
import { useSession } from '../state/session';
import { lockNow, useProfile } from './profile';

const HIDDEN_GRACE_MS = 30_000;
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

  const active = () => (last = Date.now());
  const unlocked = () => !useSession.getState().locked && useProfile.getState().phase === 'unlocked';
  const idleMs = () => Math.max(1, Number(useProfile.getState().fields.autoLockMinutes) || 10) * 60_000;

  const tick = setInterval(() => {
    if (!unlocked()) return;
    if (Date.now() - last > idleMs()) void lockNow('Locked after being idle.');
    else if (hiddenAt && Date.now() - hiddenAt > HIDDEN_GRACE_MS)
      void lockNow('Locked while PacCrypt was in the background.');
  }, 5_000);

  const onVis = () => {
    if (document.visibilityState === 'hidden') hiddenAt = Date.now();
    else {
      if (hiddenAt && Date.now() - hiddenAt > HIDDEN_GRACE_MS && unlocked())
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
