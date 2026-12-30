import { useState } from 'react';
import { Cancelled } from '../../account/Sure';
import { describeError } from '../../crypto/rpc';
import { toast } from '../../state/toasts';

/** Runs one action at a time and reports how it went. */
export function useAct() {
  const [busy, setBusy] = useState(false);
  const act = async (fn: () => Promise<unknown>, ok?: string) => {
    if (busy) return false;
    setBusy(true);
    try {
      await fn();
      if (ok) toast(ok, { kind: 'ok' });
      return true;
    } catch (e) {
      if (!(e instanceof Cancelled)) toast(describeError(e), { kind: 'error' });
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { busy, act };
}
