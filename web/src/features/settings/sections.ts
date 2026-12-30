import type { IconName } from '../../components/Pix';
import { useProfile } from '../../account/profile';

export type SectionId = 'account' | 'general' | 'security' | 'data' | 'keys' | 'privacy';

const ALL: { id: SectionId; text: string; icon: IconName; sub: string }[] = [
  { id: 'account', text: 'Account', icon: 'me', sub: 'Sign-in, email, two-factor and Patchwork' },
  { id: 'general', text: 'General', icon: 'palette', sub: 'Accent colour, motion and shortcuts' },
  { id: 'security', text: 'Security', icon: 'lock', sub: 'Auto-lock, PIN, recovery code and devices' },
  { id: 'data', text: 'Data', icon: 'files', sub: 'Storage used, and encrypted backups' },
  { id: 'keys', text: 'API keys', icon: 'key', sub: 'Let other services use PacCrypt for you' },
  { id: 'privacy', text: 'Privacy', icon: 'scroll', sub: 'Activity history, and wiping your data' },
];

/** The parts of the settings page this person has. Keys belong to a PacCrypt account. */
export const useSections = () => {
  const account = useProfile((s) => s.use === 'account');
  return ALL.filter((x) => account || x.id !== 'keys');
};
