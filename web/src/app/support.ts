import { pw, describePwError, PwError } from '../patchwork/pw';
import { useAccount } from '../account/native';
import { isMember, usePlatform } from '../patchwork/store';
import { useNav } from '../state/nav';
import { useSettings } from '../state/settings';
import { toast } from '../state/toasts';

export const APP_VERSION = '2.0.0';

/**
 * "Report a bug" goes to whoever runs this site: the support link from the admin page. Without one,
 * a Patchwork player gets Patchwork's form, which is told the version, tab and algorithm and never
 * user data (PLAN §4).
 */
export async function reportBug() {
  const to = useAccount.getState().config?.support ?? '';
  if (/^(https:\/\/|mailto:)/.test(to)) {
    const a = document.createElement('a');
    Object.assign(a, { href: to, target: '_blank', rel: 'noopener noreferrer' }).click();
    return;
  }
  if (!isMember(usePlatform.getState())) {
    toast('This site has no support link yet. Tell whoever runs it.', { kind: 'warn' });
    return;
  }
  try {
    await pw((s) =>
      s.support.open({
        category: 'bug',
        context: {
          v: APP_VERSION,
          tab: useNav.getState().tab,
          alg: useSettings.getState().settings.defaultAlgorithm,
        },
      }),
    );
    toast('The Patchwork support form is open.', { title: 'Patchwork' });
  } catch (e) {
    toast(e instanceof PwError ? describePwError(e.code) : 'Support is not available right now.', {
      kind: 'warn',
    });
  }
}
