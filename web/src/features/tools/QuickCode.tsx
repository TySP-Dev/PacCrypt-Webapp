import { useEffect, useRef, useState } from 'react';
import { LiveCode } from '../../components/LiveCode';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { TotpCode } from '../../crypto/types';

/** One code from a pasted secret. The secret goes straight to WASM and nothing is ever saved. */
export function QuickCode() {
  const input = useRef<HTMLInputElement | null>(null);
  const [open, setOpen] = useState<{ handle: number; name: string } | null>(null);
  const [code, setCode] = useState<TotpCode | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const start = async () => {
    const text = input.current?.value ?? '';
    if (input.current) input.current.value = '';
    setErr(null);
    if (!text.trim()) return setErr('Paste a secret or an otpauth:// link first.');
    try {
      setOpen(await crypto.totpOpen(text));
    } catch (e) {
      setErr(describeError(e));
    }
  };

  useEffect(() => {
    if (!open) return;
    let live = true;
    const tick = () =>
      void crypto.totpCode(open.handle, Date.now()).then(
        (c) => live && setCode(c),
        () => undefined, // locked meanwhile
      );
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      live = false;
      clearInterval(timer);
      setCode(null);
      void crypto.keyDrop(open.handle).catch(() => undefined);
    };
  }, [open]);

  return (
    <div className="glass card" id="t-code">
      <div className="hdr">
        <h3>Quick 2FA code</h3>
        <span className="pill ok">never saved</span>
      </div>
      {open ? (
        <>
          <LiveCode id="quickCode" code={code} name={open.name || 'Your one-off code'}>
            <button className="btn sm ghost" id="quickClear" onClick={() => setOpen(null)}>
              Clear
            </button>
          </LiveCode>
        </>
      ) : (
        <>
          <div className="withbtns wideb">
            <input
              ref={input}
              className="field"
              id="quickSecret"
              placeholder="Secret or link"
              aria-label="Authenticator secret or otpauth:// link"
              autoComplete="off"
              spellCheck={false}
              onKeyDown={(e) => e.key === 'Enter' && void start()}
            />
            <span className="in">
              <button className="btn sm" id="quickStart" onClick={() => void start()}>
                Get code
              </button>
            </span>
          </div>
          <p className="small dim" style={{ margin: '10px 0 0' }}>
            Paste a secret or an otpauth:// link to see its code without adding it to your vault. The secret
            is forgotten when you clear it, leave Tools or lock.
          </p>
        </>
      )}
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
    </div>
  );
}
