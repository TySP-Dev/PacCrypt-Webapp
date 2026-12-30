/**
 * "Is it really you?" Risky changes make the server ask for the master password again. `sure`
 * runs one, shows this dialog when the server asks, and then runs it again.
 */
import { useEffect, useRef, useState } from 'react';
import { create } from 'zustand';
import { ApiError } from '../net/api';
import { describeError } from '../crypto/rpc';
import { Deriving, PassField, Status, take } from './LockFlow';
import { useAccount } from './native';
import { confirmPassword } from './signin';

interface Ask {
  ask: { done: () => void; cancel: () => void } | null;
}
const useAsk = create<Ask>(() => ({ ask: null }));

/** The person closed the dialog. Not an error to show. */
export class Cancelled extends Error {}

export async function sure<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== 'confirm') throw e;
  }
  await new Promise<void>((done, fail) =>
    useAsk.setState({ ask: { done, cancel: () => fail(new Cancelled('Cancelled.')) } }),
  );
  return fn();
}

export function SureDialog() {
  const ask = useAsk((s) => s.ask);
  return ask && <Dialog ask={ask} />;
}

function Dialog({ ask }: { ask: NonNullable<Ask['ask']> }) {
  const twoFactor = useAccount((s) => !!s.account?.twoFactor);
  const box = useRef<HTMLDialogElement | null>(null);
  const pass = useRef<HTMLInputElement | null>(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // showModal keeps the focus inside and puts it back afterwards.
  useEffect(() => {
    if (!box.current?.open) box.current?.showModal();
    pass.current?.focus();
  }, []);
  const end = (then: () => void) => {
    box.current?.close();
    useAsk.setState({ ask: null });
    then();
  };
  const go = async () => {
    if (!pass.current?.value) return setErr('Enter your master password.');
    setBusy(true);
    setErr(null);
    try {
      await confirmPassword(take(pass), code.trim() || undefined);
      end(ask.done);
    } catch (e) {
      setErr(describeError(e));
      setBusy(false);
    }
  };
  return (
    <dialog
      ref={box}
      className="glass card y sure"
      id="sure"
      aria-labelledby="sureTitle"
      onCancel={(e) => {
        e.preventDefault();
        end(ask.cancel);
      }}
    >
      <h2 id="sureTitle">Confirm it&apos;s you</h2>
      <p className="small dim">This changes how your account is protected, so enter your master password.</p>
      <PassField
        inputRef={pass}
        id="surePass"
        label="Master password"
        autoComplete="current-password"
        onEnter={() => void go()}
      />
      {twoFactor && (
        <>
          <label className="label" htmlFor="sureCode" style={{ marginTop: 10 }}>
            Authenticator code
          </label>
          <input
            className="field"
            id="sureCode"
            value={code}
            maxLength={24}
            autoComplete="one-time-code"
            onChange={(e) => setCode(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void go()}
          />
        </>
      )}
      <Status msg={err} />
      {busy ? (
        <Deriving />
      ) : (
        <div className="row" style={{ marginTop: 12 }}>
          <button className="btn pri" id="sureGo" onClick={() => void go()}>
            Confirm
          </button>
          <button className="btn ghost" onClick={() => end(ask.cancel)}>
            Cancel
          </button>
        </div>
      )}
    </dialog>
  );
}
