import { pw, describePwError, PwError } from '../patchwork/pw';
import { useNav } from '../state/nav';
import { useSettings } from '../state/settings';
import { toast } from '../state/toasts';

export const APP_VERSION = '2.0.0-dev';

/** "Report a bug": context is the version, tab and algorithm, never user data (PLAN §4). */
export async function reportBug() {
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
