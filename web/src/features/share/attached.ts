/** The vault entry the PacShare form is about to share, instead of a file or a message. */
import { create } from 'zustand';
import { onLock } from '../../state/session';

export interface Attached {
  id: string;
  title: string;
  /** What it is, for the player: "Login", "Wi-Fi network", "2FA code" */
  what: string;
  /** How long an authenticator code is shared for. 0 for anything else. */
  minutes: number;
}

interface State {
  entry: Attached | null;
  /** A release code on a shared 2FA code: off each time, because the code runs out while they ask. */
  codeRelease: boolean;
}
export const useAttached = create<State>(() => ({ entry: null, codeRelease: false }));
export const attach = (entry: Attached | null) => useAttached.setState({ entry, codeRelease: false });
export const useCodeRelease = () =>
  [
    useAttached((s) => s.codeRelease),
    (codeRelease: boolean) => useAttached.setState({ codeRelease }),
  ] as const;

export function minutesText(m: number): string {
  const h = Math.floor(m / 60);
  const parts = [h && `${h} hour${h === 1 ? '' : 's'}`, m % 60 && `${m % 60} min`];
  return parts.filter(Boolean).join(' ');
}

onLock(() => attach(null));
