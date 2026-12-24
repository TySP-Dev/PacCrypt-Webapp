import type { Tab } from '../state/nav';

export interface Command {
  group: 'Go to' | 'Tools' | 'Account';
  emoji: string;
  name: string;
  key?: string;
  run: () => void;
  /** Hidden when this returns false (e.g. guest-only or member-only commands). */
  when?: () => boolean;
}

type Go = (tab: Tab, focus?: string | null, pane?: string | null) => void;

export function baseCommands(go: Go, extra: { lock: () => void; support: () => void }): Command[] {
  return [
    { group: 'Go to', emoji: '🏠', name: 'Home', key: '1', run: () => go('home') },
    { group: 'Go to', emoji: '🏦', name: 'Vault', key: '2', run: () => go('vault') },
    { group: 'Go to', emoji: '💬', name: 'Share', key: '3', run: () => go('share') },
    { group: 'Go to', emoji: '🧰', name: 'Tools', key: '4', run: () => go('tools') },
    { group: 'Go to', emoji: '👤', name: 'Me', key: '5', run: () => go('me') },
    { group: 'Tools', emoji: '🔐', name: 'Encrypt text', run: () => go('tools', 't-text') },
    { group: 'Tools', emoji: '✨', name: 'Generate a password', run: () => go('tools', 't-pass') },
    { group: 'Tools', emoji: '🗂️', name: 'Encrypt files', run: () => go('tools', 't-files') },
    { group: 'Tools', emoji: '⏱', name: 'Authenticator codes', run: () => go('vault', null, 'codes') },
    { group: 'Tools', emoji: '🔗', name: 'Create a PacShare', run: () => go('share', 'pacshare') },
    { group: 'Account', emoji: '🐞', name: 'Report a bug', run: extra.support },
    { group: 'Account', emoji: '🔒', name: 'Lock now', run: extra.lock },
  ];
}
