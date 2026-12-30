import { useState } from 'react';
import { ShinyButton } from '../../components/rui/effects';
import { describeError } from '../../crypto/rpc';
import { api } from '../../net/api';
import { AppBrand } from '../../app/TopBar';

/** Opened from the link at the bottom of a share email: stops any more from being sent there. */
export function NoEmail({ token, onContinue }: { token: string; onContinue: () => void }) {
  const [state, setState] = useState<'ask' | 'busy' | 'done'>('ask');
  const [err, setErr] = useState<string | null>(null);
  const go = () => {
    setState('busy');
    api('POST', '/email/block', { token }).then(
      () => setState('done'),
      (e: unknown) => {
        setErr(describeError(e));
        setState('ask');
      },
    );
  };
  return (
    <div className="shell pickuppage" id="noEmail">
      <header className="top">
        <AppBrand />
      </header>
      <main className="sec on">
        <div className="glass card y">
          {state === 'done' ? (
            <h1 role="status">You won&apos;t get share emails from here again.</h1>
          ) : (
            <>
              <h1>Stop emails from PacCrypt?</h1>
              <p className="small dim">
                Nobody will be able to send a PacShare link from this server to your address. We keep a
                scrambled form of the address only, so we can recognize it.
              </p>
              <ShinyButton id="noEmailGo" disabled={state === 'busy'} onClick={go}>
                Stop emails
              </ShinyButton>
              {err && (
                <p className="status error small" role="alert">
                  {err}
                </p>
              )}
            </>
          )}
          <button className="linkish" style={{ marginTop: 14 }} onClick={onContinue}>
            Continue to PacCrypt
          </button>
        </div>
      </main>
    </div>
  );
}
