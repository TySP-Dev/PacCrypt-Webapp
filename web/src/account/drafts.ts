/**
 * Encrypted drafts (PLAN §5.4): unfinished input kept in the profile slot so it can be resumed
 * on any device. Only while unlocked; the slot is encrypted like everything else.
 */
import { setField, useProfile } from './profile';
import { deviceName } from './device';

export interface Draft {
  title: string;
  text: string;
  at: number;
  device: string;
  tab: string;
  focus?: string;
}

const timers: Record<string, ReturnType<typeof setTimeout>> = {};

function drafts(): Record<string, Draft> {
  const d = useProfile.getState().fields.drafts;
  return d && typeof d === 'object' ? (d as unknown as Record<string, Draft>) : {};
}

export function getDraft(key: string): Draft | null {
  return useProfile.getState().phase === 'unlocked' ? (drafts()[key] ?? null) : null;
}

/** Saves after a pause in typing. Empty text clears the draft. */
export function saveDraftSoon(key: string, d: Omit<Draft, 'at' | 'device'>, ms = 2000) {
  if (useProfile.getState().phase !== 'unlocked') return;
  clearTimeout(timers[key]);
  const owner = useProfile.getState().owner;
  timers[key] = setTimeout(() => {
    // Another account may have unlocked since: never save this draft into theirs.
    if (useProfile.getState().owner !== owner) return;
    const all = { ...drafts() };
    if (!d.text.trim()) {
      if (!all[key]) return;
      delete all[key];
    } else all[key] = { ...d, text: d.text.slice(0, 20_000), at: Date.now(), device: deviceName() };
    void setField('drafts', all).catch(() => undefined);
  }, ms);
}

export function clearDraft(key: string) {
  clearTimeout(timers[key]);
  const all = { ...drafts() };
  if (!all[key]) return;
  delete all[key];
  void setField('drafts', all).catch(() => undefined);
}
