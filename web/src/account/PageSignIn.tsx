/** Sign-in for pages that don't open the vault (admin, app approval). */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ShinyButton } from '../components/rui/effects';
import { ApiError } from '../net/api';
import { describeError } from '../crypto/rpc';
import { AppBrand } from '../app/TopBar';
import { Deriving, PassField, Status, take } from './LockFlow';
import { lastUsername } from './native';
import { signInOnly } from './signin';

/** The frame these pages share. */
export function PageFrame({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="shell pickuppage">
      <header className="top">
        <AppBrand />
      </header>
      <main className="sec on" id="main">
        <div className="glass card y">
          <h1 className="pagetitle">{title}</h1>
          {children}
        </div>
      </main>
    </div>
  );
}

export function PageSignIn({ children }: { children?: ReactNode }) {
  const [name, setName] = useState(lastUsername());
  const [code, setCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const pass = useRef<HTMLInputElement | null>(null);
  const codeRef = useRef<HTMLInputElement | null>(null);
  const asking = code !== null;
  useEffect(() => {
    if (asking) codeRef.current?.focus();
  }, [asking]);
  const go = async () => {
    setErr(null);
    if (!asking && (!name.trim() || !pass.current?.value))
      return setErr('Enter your username and master password.');
    setBusy(true);
    try {
      await signInOnly(name.trim().toLowerCase(), asking ? null : take(pass), code?.trim() || undefined);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'needs_code') setCode('');
      else setErr(describeError(e));
      setBusy(false);
    }
  };
  return (
    <div id="pageSignIn">
      {children}
      {asking ? (
        <div className="startfield">
          <label className="label" htmlFor="pgCode">
            Authenticator code
          </label>
          <input
            ref={codeRef}
            className="field"
            id="pgCode"
            value={code}
            maxLength={24}
            autoComplete="one-time-code"
            onChange={(e) => setCode(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void go()}
          />
        </div>
      ) : (
        <>
          <div className="startfield">
            <label className="label" htmlFor="pgName">
              Username
            </label>
            <input
              className="field"
              id="pgName"
              value={name}
              maxLength={64}
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <PassField
            inputRef={pass}
            id="pgPass"
            label="Master password"
            autoComplete="current-password"
            onEnter={() => void go()}
          />
        </>
      )}
      <Status msg={err} />
      {busy ? (
        <Deriving />
      ) : (
        <ShinyButton
          className="block"
          icon="lock"
          id="pgGo"
          style={{ marginTop: 12 }}
          onClick={() => void go()}
        >
          Sign in
        </ShinyButton>
      )}
    </div>
  );
}
