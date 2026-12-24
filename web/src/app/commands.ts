import type { PixName } from '../components/pix-art';
import type { Tab } from '../state/nav';

export interface Command {
  group: 'Go to' | 'Tools' | 'Account';
  icon: PixName;
  name: string;
  key?: string;
  run: () => void;
  /** Hidden when this returns false (e.g. guest-only or member-only commands). */
  when?: () => boolean;
}

type Go = (tab: Tab, focus?: string | null, pane?: string | null) => void;

export function baseCommands(go: Go, extra: { lock: () => void; support: () => void }): Command[] {
  return [
    { group: 'Go to', icon: 'home', name: 'Home', key: '1', run: () => go('home') },
    { group: 'Go to', icon: 'vault', name: 'Vault', key: '2', run: () => go('vault') },
    { group: 'Go to', icon: 'chat', name: 'Share', key: '3', run: () => go('share') },
    { group: 'Go to', icon: 'tools', name: 'Tools', key: '4', run: () => go('tools') },
    { group: 'Go to', icon: 'user', name: 'Me', key: '5', run: () => go('me') },
    { group: 'Tools', icon: 'lock', name: 'Encrypt text', run: () => go('tools', 't-text') },
    { group: 'Tools', icon: 'spark', name: 'Generate a password', run: () => go('tools', 't-pass') },
    { group: 'Tools', icon: 'files', name: 'Encrypt files', run: () => go('tools', 't-files') },
    { group: 'Tools', icon: 'clock', name: 'Authenticator codes', run: () => go('vault', null, 'codes') },
    { group: 'Tools', icon: 'link', name: 'Create a PacShare', run: () => go('share', 'pacshare') },
    { group: 'Account', icon: 'bug', name: 'Report a bug', run: extra.support },
    { group: 'Account', icon: 'lock', name: 'Lock now', run: extra.lock },
  ];
}
