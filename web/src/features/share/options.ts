/** How PacShares are made: kept in the encrypted profile, so it is remembered on every device. */
import { create } from 'zustand';
import { setField, useProfile } from '../../account/profile';
import { onLock } from '../../state/session';

export interface PacShareOptions {
  kind: 'file' | 'text';
  release: boolean;
  totp: boolean;
  /** days, 0 = never */
  expiry: number;
  /** Whether a share's two passwords are also saved under Logins. */
  keep: Keep;
  /** Keeps the encrypted file on PacCrypt's server, so there is always a short link. */
  host: boolean;
  /** How often a hosted share can be downloaded, 0 = no limit. */
  downloads: number;
}
export type Keep = 'generated' | 'always' | 'never';
const KEEPS: Keep[] = ['generated', 'always', 'never'];

export const EXPIRIES = [1, 7, 30, 0];
export const DOWNLOADS = [1, 5, 25, 0];
const DEFAULTS: PacShareOptions = {
  kind: 'file',
  release: true,
  totp: false,
  expiry: 7,
  keep: 'generated',
  host: true,
  downloads: 0,
};

/** Saved options as far as they make sense; anything odd falls back to the default. */
export function cleanShareOptions(saved: unknown): PacShareOptions {
  const o = { ...DEFAULTS };
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return o;
  const s = saved as Record<string, unknown>;
  if (s.kind === 'file' || s.kind === 'text') o.kind = s.kind;
  if (typeof s.release === 'boolean') o.release = s.release;
  if (typeof s.host === 'boolean') o.host = s.host;
  if (DOWNLOADS.includes(s.downloads as number)) o.downloads = s.downloads as number;
  if (typeof s.totp === 'boolean') o.totp = s.totp;
  if (EXPIRIES.includes(s.expiry as number)) o.expiry = s.expiry as number;
  if (KEEPS.includes(s.keep as Keep)) o.keep = s.keep as Keep;
  return o;
}

/** What was changed since unlocking, on top of what is saved. */
const useChanged = create<{ opts: PacShareOptions | null }>(() => ({ opts: null }));

export function useShareOptions(): PacShareOptions {
  const changed = useChanged((s) => s.opts);
  const saved = useProfile((s) => s.fields.pacshareOptions);
  return changed ?? cleanShareOptions(saved);
}

let saving: ReturnType<typeof setTimeout> | undefined;
export function setShareOptions(change: Partial<PacShareOptions>) {
  const now = useChanged.getState().opts ?? cleanShareOptions(useProfile.getState().fields.pacshareOptions);
  const opts = { ...now, ...change };
  useChanged.setState({ opts });
  clearTimeout(saving);
  saving = setTimeout(() => {
    if (useProfile.getState().phase === 'unlocked')
      void setField('pacshareOptions', opts).catch(() => undefined);
  }, 300);
}

onLock(() => {
  clearTimeout(saving);
  useChanged.setState({ opts: null });
});
