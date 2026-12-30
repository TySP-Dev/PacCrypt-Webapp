/**
 * The first screen on this site: sign in to a PacCrypt account, create one, continue with
 * Patchwork, or use PacCrypt without an account. Passwords go straight to WASM.
 */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { describeError } from '../crypto/rpc';
import { ShinyButton } from '../components/rui/effects';
import { Icon } from '../app/Sprite';
import { ApiError } from '../net/api';
import { startPatchwork } from '../patchwork/boot';
import { sdk } from '../patchwork/pw';
import { isMember, usePlatform } from '../patchwork/store';
import { useSession } from '../state/session';
import { Deriving, PassField, RecoveryBoxes, Status, StrengthMeter, take, useStrength } from './LockFlow';
import { findSource, finishMove, openSource, wasMoved, type Source } from './move';
import { getUse, lastUsername, loadConfig, setUse, useAccount } from './native';
import { detectProfile } from './profile';
import { forgetSignIn, makeKeys, recoverAccount, register, signIn, signInWithCode } from './signin';
import type { NewAccount } from './signin';
import { showStart, useStart, type StartView } from './start';
import { toast } from '../state/toasts';

export const START_TITLE: Record<StartView, string> = {
  choose: 'WELCOME TO PACCRYPT',
  in: 'SIGN IN',
  code: 'ONE MORE STEP',
  up: 'CREATE YOUR ACCOUNT',
  rec: 'RESET YOUR PASSWORD',
  pickup: 'PICKUP',
};

const wrongPassword = (e: unknown) =>
  e instanceof ApiError && e.code === 'needs_code' ? null : describeError(e);

/** Runs one attempt at a time and shows its error. */
function useAttempt() {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const run = async (fn: () => Promise<void>) => {
    if (busy) return;
    setErr(null);
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setErr(wrongPassword(e));
      if (e instanceof ApiError && e.code === 'needs_code') showStart('code');
    }
    setBusy(false);
  };
  return { busy, err, setErr, run };
}

function Field(p: {
  id: string;
  label: string;
  hint?: ReactNode;
  value: string;
  onChange: (v: string) => void;
  onEnter?: () => void;
  autoComplete: string;
  maxLength: number;
  inputMode?: 'numeric' | 'text';
}) {
  return (
    <div className="startfield">
      <label className="label" htmlFor={p.id}>
        {p.label}
      </label>
      <input
        className="field"
        id={p.id}
        value={p.value}
        maxLength={p.maxLength}
        autoComplete={p.autoComplete}
        autoCapitalize="none"
        spellCheck={false}
        inputMode={p.inputMode}
        aria-describedby={p.hint ? `${p.id}Hint` : undefined}
        onChange={(e) => p.onChange(e.target.value)}
        onKeyDown={(e) => e.key === 'Enter' && p.onEnter?.()}
      />
      {p.hint && (
        <div className="tiny dim" id={`${p.id}Hint`}>
          {p.hint}
        </div>
      )}
    </div>
  );
}

const Back = ({ to = 'choose' as StartView, children = 'Back' }) => (
  <button className="linkish" onClick={() => (forgetSignIn(), showStart(to))}>
    {children}
  </button>
);

// ---------------------------------------------------------------- choose

function Choose() {
  const config = useAccount((s) => s.config);
  const member = usePlatform((s) => isMember(s));
  const [wait, setWait] = useState(false);
  const { busy, err, setErr, run } = useAttempt();

  const enter = async () => {
    setWait(false);
    // Its vault lives in a PacCrypt account now: sign in to that one.
    if (await wasMoved().catch(() => false)) return showStart('in');
    setUse('patchwork');
    await detectProfile();
  };
  const patchwork = () =>
    run(async () => {
      if (!(await startPatchwork(config?.patchworkApp)))
        throw new Error(
          "Patchwork can't be reached from here. A blocker or your network may be stopping it.",
        );
      if (isMember(usePlatform.getState())) return enter();
      setWait(true);
      await sdk()?.player.signIn();
    });
  // Patchwork's own card finishes the connection; the player change arrives here.
  useEffect(() => {
    if (wait && member) void enter().catch((e: unknown) => setErr(describeError(e)));
  });
  const guest = () => {
    setUse('guest');
    void detectProfile();
  };

  return (
    <div className="view on startlist" id="vStart">
      {config ? (
        <>
          <ShinyButton className="block" icon="lock" id="startIn" onClick={() => showStart('in')}>
            Sign in
          </ShinyButton>
          {config.signups && (
            <button className="btn block" id="startUp" onClick={() => showStart('up')}>
              Create an account
            </button>
          )}
        </>
      ) : (
        <div className="sub" role="alert" style={{ padding: 12 }}>
          <p className="small">
            The PacCrypt server can&apos;t be reached, so signing in and creating an account aren&apos;t
            possible right now.
          </p>
          <button
            className="btn sm"
            disabled={busy}
            onClick={() => void run(async () => void (await loadConfig()))}
          >
            Try again
          </button>
        </div>
      )}
      <div className="or" aria-hidden="true">
        or
      </div>
      <button className="btn block" id="startPw" disabled={busy} onClick={() => void patchwork()}>
        <span className="pwlogo" aria-hidden="true">
          PW
        </span>{' '}
        {busy ? 'Connecting…' : 'Continue with Patchwork'}
      </button>
      {wait && !member && (
        <p className="small" role="status">
          Finish connecting in the Patchwork window. PacCrypt continues by itself.
        </p>
      )}
      <button className="btn block ghost" id="startGuest" onClick={guest}>
        Use without an account
      </button>
      <p className="tiny dim">Without an account, everything stays in this browser only.</p>
      <Status msg={err} />
      <button className="linkish" id="startPickup" onClick={() => showStart('pickup')}>
        Someone sent me a PacShare
      </button>
    </div>
  );
}

// ---------------------------------------------------------------- bring a vault along

/** Offers to move a guest or Patchwork vault. `onReady` gets it once its documents are in WASM. */
function Bring({ src, onReady }: { src: Source; onReady: () => void }) {
  const pass = useRef<HTMLInputElement | null>(null);
  const { busy, err, run } = useAttempt();
  const [done, setDone] = useState(false);
  const from = src.kind === 'patchwork' ? 'Patchwork' : 'guest';
  const go = () =>
    run(async () => {
      await openSource(src, take(pass)).catch((e: unknown) => {
        throw new Error(
          describeError(e).startsWith('Wrong') ? "That passphrase didn't work." : describeError(e),
        );
      });
      setDone(true);
      onReady();
    });
  if (done)
    return (
      <p className="status ok small" role="status" id="carryReady">
        Your {from} data is ready to move into your account.
      </p>
    );
  return (
    <div className="glass card c" style={{ textAlign: 'left', marginBottom: 12 }} id="carryBox">
      <b className="small">Bring your {from} data?</b>
      <p className="tiny dim" style={{ margin: '4px 0 8px' }}>
        {src.kind === 'patchwork'
          ? 'Your Patchwork saves hold a PacCrypt vault. Unlock it to move everything into your account. The copy there stays until you delete it.'
          : 'This browser has a guest profile. Unlock it to move everything into your account.'}
      </p>
      <PassField
        inputRef={pass}
        id="guestPass"
        label={src.kind === 'patchwork' ? 'Patchwork vault passphrase' : 'Guest passphrase'}
        autoComplete="off"
        onEnter={() => void go()}
      />
      <button className="btn block" style={{ marginTop: 8 }} disabled={busy} onClick={() => void go()}>
        {busy ? 'Unlocking…' : `Unlock ${from} vault`}
      </button>
      <Status msg={err} />
    </div>
  );
}

function useSource() {
  const [src, setSrc] = useState<Source | null>(null);
  const carried = useRef<Source | null>(null);
  useEffect(() => {
    findSource().then(setSrc, () => undefined);
  }, []);
  const box = src && <Bring src={src} onReady={() => (carried.current = src)} />;
  const finish = async () => {
    if (!carried.current) return;
    await finishMove(carried.current).then(
      () => toast('Everything was moved into your account and checked.', { kind: 'ok' }),
      (e: unknown) => toast(describeError(e), { kind: 'error', title: 'Not finished' }),
    );
  };
  return { box, finish };
}

// ---------------------------------------------------------------- sign in

function SignIn() {
  const platform = usePlatform();
  const linked = isMember(platform) && getUse() !== 'account' ? platform.player.username : undefined;
  const [name, setName] = useState(lastUsername());
  const [moved, setMoved] = useState(false);
  const pass = useRef<HTMLInputElement | null>(null);
  const { busy, err, setErr, run } = useAttempt();
  const { box, finish } = useSource();
  useEffect(() => {
    if (linked) wasMoved().then(setMoved, () => undefined);
  }, [linked]);
  // Only a name: the master password is what signs in.
  const viaPatchwork = moved && !name;
  const go = () => {
    if (!name.trim() && !viaPatchwork) return setErr('Enter your username.');
    if (!pass.current?.value) return setErr('Enter your master password.');
    const pw = take(pass);
    void run(async () => {
      await signIn(viaPatchwork ? { patchworkUsername: linked! } : { username: name.trim() }, pw);
      await finish();
    });
  };
  return (
    <div className="view on" id="vSignIn">
      {box}
      <Field
        id="inName"
        label="Username"
        hint={moved ? `Leave empty to use the account linked to @${linked} on Patchwork.` : undefined}
        value={name}
        onChange={setName}
        autoComplete="username"
        maxLength={64}
      />
      <PassField
        inputRef={pass}
        id="inPass"
        label="Master password"
        autoComplete="current-password"
        onEnter={go}
      />
      {busy ? (
        <Deriving />
      ) : (
        <ShinyButton className="block" icon="lock" id="inBtn" style={{ marginTop: 12 }} onClick={go}>
          Sign in
        </ShinyButton>
      )}
      <Status msg={err} />
      <div className="row between wrap" style={{ marginTop: 14 }}>
        <Back />
        <button className="linkish" onClick={() => showStart('rec')}>
          Forgot password? Recovery code
        </button>
      </div>
    </div>
  );
}

function Code() {
  const [code, setCode] = useState('');
  const { busy, err, run } = useAttempt();
  const go = () => code.trim() && void run(() => signInWithCode(code.trim()));
  return (
    <div className="view on" id="vCode">
      <Field
        id="inCode"
        label="Authenticator code"
        hint="The 6-digit code from your authenticator app, or one of your backup codes."
        value={code}
        onChange={setCode}
        onEnter={go}
        autoComplete="one-time-code"
        maxLength={24}
      />
      <ShinyButton className="block" icon="lock" id="codeBtn" disabled={busy} onClick={go}>
        {busy ? 'Checking…' : 'Continue'}
      </ShinyButton>
      <Status msg={err} />
      <div style={{ marginTop: 14 }}>
        <Back to="in" />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- create

function SignUp() {
  const [name, setName] = useState('');
  const pass = useRef<HTMLInputElement | null>(null);
  const again = useRef<HTMLInputElement | null>(null);
  const made = useRef<NewAccount | null>(null);
  const [ready, setReady] = useState(false);
  const [strength, check] = useStrength(pass);
  const { busy, err, setErr, run } = useAttempt();
  const { box, finish } = useSource();
  const go = () => {
    if (!/^[a-z0-9_]{3,24}$/.test(name))
      return setErr('Usernames have 3 to 24 lowercase letters, digits or underscores.');
    if (!made.current) {
      if ((pass.current?.value ?? '') !== (again.current?.value ?? ''))
        return setErr("The two passwords don't match.");
      if (!strength || strength.score < 3)
        return setErr('Pick a stronger password: it is the only thing protecting your data.');
    }
    const pw = take(pass);
    take(again);
    void run(async () => {
      if (!made.current) {
        made.current = await makeKeys(pw);
        setReady(true);
      }
      await register(name, made.current);
      await finish();
    });
  };
  return (
    <div className="view on" id="vSignUp">
      <p className="muted small" style={{ textAlign: 'left', marginBottom: 14 }}>
        One master password signs you in and encrypts your vault. It never leaves this device, so{' '}
        <b>nobody can reset it for you</b>, not even us. You get a recovery code next.
      </p>
      {box}
      <Field
        id="upName"
        label="Username"
        hint="3 to 24 lowercase letters, digits or underscores. It can't be changed later."
        value={name}
        onChange={(v) => setName(v.toLowerCase().replace(/\s/g, ''))}
        autoComplete="username"
        maxLength={24}
      />
      {ready ? (
        <p className="status ok small">Your master password is set. Pick a username to finish.</p>
      ) : (
        <>
          <PassField
            inputRef={pass}
            id="upPass"
            label="Master password"
            autoComplete="new-password"
            onInput={check}
          />
          <div style={{ height: 8 }} />
          <PassField
            inputRef={again}
            id="upPass2"
            label="Repeat master password"
            autoComplete="new-password"
            onEnter={go}
          />
          <StrengthMeter value={strength} />
        </>
      )}
      {busy ? (
        <Deriving />
      ) : (
        <ShinyButton className="block" icon="shield" id="upBtn" style={{ marginTop: 12 }} onClick={go}>
          Create account
        </ShinyButton>
      )}
      <Status msg={err} />
      <div style={{ marginTop: 14 }}>
        <Back />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- recovery

function Recover() {
  const [name, setName] = useState(lastUsername());
  const [totp, setTotp] = useState('');
  const [askTotp, setAskTotp] = useState(false);
  const code = useRef<() => string>(() => '');
  const pass = useRef<HTMLInputElement | null>(null);
  const again = useRef<HTMLInputElement | null>(null);
  const [strength, check] = useStrength(pass);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const go = async () => {
    setErr(null);
    const rc = code.current();
    if (!name.trim()) return setErr('Enter your username.');
    if (rc.replace(/-/g, '').length !== 32) return setErr('Enter all 8 groups of the recovery code.');
    if ((pass.current?.value ?? '') !== (again.current?.value ?? ''))
      return setErr("The two passwords don't match.");
    if (!strength || strength.score < 3) return setErr('Pick a stronger new password.');
    setBusy(true);
    try {
      await recoverAccount(name.trim().toLowerCase(), rc, pass.current!.value, totp.trim() || undefined);
      take(pass);
      take(again);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'needs_code') setAskTotp(true);
      setErr(describeError(e).startsWith('Wrong') ? "That recovery code didn't work." : describeError(e));
      setBusy(false);
    }
  };
  return (
    <div className="view on" id="vRecover">
      <p className="muted small" style={{ marginBottom: 14, textAlign: 'left' }}>
        Enter the 8-group recovery code you saved, then choose a new master password. You get a new recovery
        code, and every other device is signed out.
      </p>
      <Field
        id="recName"
        label="Username"
        value={name}
        onChange={setName}
        autoComplete="username"
        maxLength={64}
      />
      <RecoveryBoxes readRef={code} />
      {askTotp && (
        <Field
          id="recTotp"
          label="Authenticator code"
          value={totp}
          onChange={setTotp}
          autoComplete="one-time-code"
          maxLength={24}
        />
      )}
      <PassField
        inputRef={pass}
        id="recPass"
        label="New master password"
        autoComplete="new-password"
        onInput={check}
      />
      <div style={{ height: 8 }} />
      <PassField
        inputRef={again}
        id="recPass2"
        label="Repeat new master password"
        autoComplete="new-password"
        onEnter={() => void go()}
      />
      <StrengthMeter value={strength} />
      {busy ? (
        <Deriving />
      ) : (
        <ShinyButton
          className="block"
          icon="shield"
          id="recBtn"
          style={{ marginTop: 12 }}
          onClick={() => void go()}
        >
          Set new password
        </ShinyButton>
      )}
      <Status msg={err} />
      <div style={{ marginTop: 14 }}>
        <Back to="in" />
      </div>
    </div>
  );
}

export function StartScreen() {
  const view = useStart((s) => s.view);
  const reason = useSession((s) => s.lockReason);
  const top = useRef<HTMLDivElement | null>(null);
  const first = useRef(true);
  // Each step starts at its first field, so keyboard and screen reader users aren't left behind.
  useEffect(() => {
    if (first.current) first.current = false;
    else top.current?.querySelector<HTMLElement>('input, button')?.focus();
  }, [view]);
  return (
    <div ref={top}>
      {reason && (
        <p className="small" id="lockReason" role="status" style={{ marginBottom: 10 }}>
          <Icon id="shield" small /> {reason}
        </p>
      )}
      {view === 'in' ? (
        <SignIn />
      ) : view === 'code' ? (
        <Code />
      ) : view === 'up' ? (
        <SignUp />
      ) : view === 'rec' ? (
        <Recover />
      ) : (
        <Choose />
      )}
    </div>
  );
}
