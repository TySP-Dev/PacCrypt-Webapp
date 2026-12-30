/**
 * The lock screen views (mock 7): create profile, passphrase, PIN quick unlock and recovery.
 * Passphrases are read from uncontrolled inputs, handed to WASM straight away and cleared.
 */
import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { crypto } from '../crypto/client';
import { CryptoError, describeError } from '../crypto/rpc';
import type { Strength } from '../crypto/types';
import { BarsLoader, ShinyButton } from '../components/rui/effects';
import { Icon } from '../app/Sprite';
import { copyText } from '../app/clipboard';
import { useSettings } from '../state/settings';
import {
  confirmRecovery,
  createProfile,
  detectProfile,
  recoverProfile,
  unlockWithPassphrase,
  unlockWithPin,
  useProfile,
} from './profile';
import { Pix } from '../components/Pix';
import { openStart } from './start';
import { signOut } from './signin';

type View = 'pass' | 'pin' | 'rec';

/** Reads and clears an input. */
export function take(ref: React.MutableRefObject<HTMLInputElement | null>): string {
  const el = ref.current;
  if (!el) return '';
  const v = el.value;
  el.value = '';
  return v;
}

export function PassField({
  inputRef,
  label,
  id,
  autoComplete,
  onEnter,
  onInput,
}: {
  inputRef: React.MutableRefObject<HTMLInputElement | null>;
  label: string;
  id: string;
  autoComplete: string;
  onEnter?: () => void;
  onInput?: () => void;
}) {
  const [show, setShow] = useState(false);
  return (
    <>
      <label className="label" htmlFor={id} style={{ textAlign: 'left' }}>
        {label}
      </label>
      <div className="pwrow">
        <input
          ref={inputRef}
          className="field"
          id={id}
          type={show ? 'text' : 'password'}
          autoComplete={autoComplete}
          spellCheck={false}
          onInput={onInput}
          onKeyDown={(e) => e.key === 'Enter' && onEnter?.()}
        />
        <button
          className="eye"
          type="button"
          aria-label={show ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          onClick={() => setShow(!show)}
        >
          <Icon id="eye" />
        </button>
      </div>
    </>
  );
}

export function Deriving() {
  const mib = useSettings((s) => s.settings.argon2MemoryMiB);
  return <BarsLoader label={`Deriving key · Argon2id · ${mib} MiB`} />;
}

export function Status({ msg }: { msg: string | null }) {
  return msg ? (
    <p className="status error small" role="alert" style={{ marginTop: 10 }}>
      {msg}
    </p>
  ) : null;
}

export function StrengthMeter({ value }: { value: Strength | null }) {
  const lvl = value?.score ?? 0;
  return (
    <div aria-live="polite">
      <div className="strength" role="img" aria-label={`Strength ${lvl} of 4`}>
        {[1, 2, 3, 4].map((i) => (
          <i key={i} className={i <= lvl ? 'f' : ''} />
        ))}
      </div>
      <div className="tiny dim" id="passStrength">
        {value
          ? `${value.label} · about ${Math.round(value.bits)} bits${value.warning ? ` · ${value.warning}` : ''}`
          : 'Use 4 or more random words, or 14+ mixed characters.'}
      </div>
    </div>
  );
}

/** Live strength for an uncontrolled field (the value goes to WASM, never into React state). */
export function useStrength(ref: React.MutableRefObject<HTMLInputElement | null>) {
  const [s, setS] = useState<Strength | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const check = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      const v = ref.current?.value ?? '';
      if (!v) return setS(null);
      void crypto.passwordStrength(v).then(setS, () => setS(null));
    }, 150);
  };
  return [s, check, setS] as const;
}

/** Accounts have one master password; Patchwork and guest profiles have a passphrase. */
export const useWord = () => useProfile((s) => (s.use === 'account' ? 'master password' : 'passphrase'));
const cap = (s: string) => s[0]!.toUpperCase() + s.slice(1);

// ---------------------------------------------------------------- create

export function CreateView() {
  const backend = useProfile((s) => s.backend);
  const pass = useRef<HTMLInputElement | null>(null);
  const again = useRef<HTMLInputElement | null>(null);
  const [strength, check, setStrength] = useStrength(pass);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const go = async () => {
    setErr(null);
    const a = pass.current?.value ?? '';
    const b = again.current?.value ?? '';
    if (a !== b) return setErr("The two passphrases don't match.");
    if (!strength || strength.score < 3)
      return setErr('Pick a stronger passphrase: it is the only thing protecting your data.');
    take(pass);
    take(again);
    setStrength(null);
    setBusy(true);
    try {
      await createProfile(a);
    } catch (e) {
      setErr(describeError(e));
      setBusy(false);
    }
  };

  return (
    <div className="view on" id="vCreate">
      <p className="muted small" style={{ textAlign: 'left', marginBottom: 10 }}>
        {backend === 'cloud'
          ? 'Create your PacCrypt passphrase. Your profile is encrypted with it and your Patchwork account, then synced with cloud saves. Nobody, not even Patchwork, can read it.'
          : 'Create a passphrase for a guest profile. It is encrypted and stays in this browser only. Create an account later to use it on every device.'}
      </p>
      <PassField
        inputRef={pass}
        id="newPass"
        label="New passphrase"
        autoComplete="new-password"
        onInput={check}
      />
      <div style={{ height: 8 }} />
      <PassField
        inputRef={again}
        id="newPass2"
        label="Repeat passphrase"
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
          id="createBtn"
          style={{ marginTop: 12 }}
          onClick={() => void go()}
        >
          Create encrypted profile
        </ShinyButton>
      )}
      <Status msg={err} />
    </div>
  );
}

// ---------------------------------------------------------------- Patchwork didn't answer

export function OfflineView() {
  const use = useProfile((s) => s.use);
  const [busy, setBusy] = useState(false);
  const retry = () => {
    setBusy(true);
    void detectProfile().finally(() => setBusy(false));
  };
  return (
    <div className="view on" id="vOffline">
      <p className="muted small" role="alert" style={{ textAlign: 'left', marginBottom: 12 }}>
        {use === 'account' ? "The PacCrypt server didn't answer" : "PacCrypt couldn't load your saves"}, so
        your profile can&apos;t be opened yet. Nothing has been lost or changed. Check your connection and try
        again.
      </p>
      <ShinyButton className="block" id="retryBtn" disabled={busy} onClick={retry}>
        {busy ? 'Trying…' : 'Try again'}
      </ShinyButton>
    </div>
  );
}

// ---------------------------------------------------------------- recovery code, shown once

export function RecoveryShow({ code, onDone }: { code: string; onDone: () => void }) {
  const word = useWord();
  const groups = code.split('-');
  const confirm = useRef<HTMLInputElement | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const done = async () => {
    const v = (confirm.current?.value ?? '').trim().toUpperCase();
    if (v !== groups[groups.length - 1])
      return setErr('Type the last group exactly as shown, to show you saved it.');
    await confirmRecovery().catch(() => undefined);
    onDone();
  };
  return (
    <div className="view on" id="vRecShow">
      <p className="muted small" style={{ textAlign: 'left' }}>
        This is your <b>recovery code</b>. It is shown <b>once</b>. It is the only way to reset a forgotten
        {word}. Write it down or keep it in a password manager.
      </p>
      <div className="rc" id="recCode" aria-label="Recovery code">
        {groups.map((g, i) => (
          <code key={i} className="field" style={{ textAlign: 'center' }}>
            {g}
          </code>
        ))}
      </div>
      <button
        className="btn block"
        style={{ marginBottom: 10 }}
        onClick={() => void copyText(code, { label: 'Recovery code copied', clearAfterMs: 60_000 })}
      >
        Copy
      </button>
      <input
        ref={confirm}
        className="field"
        id="recConfirm"
        placeholder={`Type the last group (${groups.length})`}
        aria-label="Last group of the recovery code"
        maxLength={4}
        onKeyDown={(e) => e.key === 'Enter' && void done()}
      />
      <ShinyButton className="block" id="recDone" style={{ marginTop: 10 }} onClick={() => void done()}>
        I saved it
      </ShinyButton>
      <Status msg={err} />
    </div>
  );
}

// ---------------------------------------------------------------- unlock

function PassView({ setView }: { setView: (v: View) => void }) {
  const quick = useProfile((s) => s.quick);
  const word = useWord();
  const pass = useRef<HTMLInputElement | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => pass.current?.focus(), []);
  const go = async () => {
    const v = take(pass);
    if (!v) return;
    setErr(null);
    setBusy(true);
    try {
      await unlockWithPassphrase(v);
    } catch (e) {
      setErr(
        describeError(e) === 'Wrong password or key, or the data was changed.'
          ? `That ${word} didn't work.`
          : describeError(e),
      );
      setBusy(false);
    }
  };
  return (
    <div className="view on" id="vPass">
      <PassField
        inputRef={pass}
        id="pass"
        label={cap(word)}
        autoComplete="current-password"
        onEnter={() => void go()}
      />
      {busy ? (
        <Deriving />
      ) : (
        <ShinyButton
          className="block"
          icon="lock"
          id="unlockBtn"
          style={{ marginTop: 12 }}
          onClick={() => void go()}
        >
          Unlock
        </ShinyButton>
      )}
      <Status msg={err} />
      {quick && <HoldToPin onDone={() => setView('pin')} />}
      <div className="row between wrap" style={{ marginTop: 14 }}>
        {quick && (
          <button className="linkish" onClick={() => setView('pin')}>
            Use PIN on this device
          </button>
        )}
        <button className="linkish" onClick={() => setView('rec')}>
          Forgot {word}? Recovery code
        </button>
      </div>
    </div>
  );
}

/**
 * Mock 7's FingerprintScan. There is no biometric API in the sandbox, so holding it only
 * opens the PIN pad: the device key alone would drop the "something you know" factor.
 */
function HoldToPin({ onDone }: { onDone: () => void }) {
  const [p, setP] = useState(0);
  const holding = useRef(false);
  const raf = useRef(0);
  const L = 207.35;
  useEffect(() => () => cancelAnimationFrame(raf.current), []);
  const loop = (last: number) => (t: number) => {
    const dt = last ? t - last : 16;
    setP((prev) => {
      const next = holding.current ? Math.min(1, prev + dt / 900) : Math.max(0, prev - dt / 350);
      if (next >= 1 && holding.current) {
        holding.current = false;
        setTimeout(onDone, 0);
      }
      if (holding.current || next > 0) raf.current = requestAnimationFrame(loop(t));
      return next;
    });
  };
  const start = (e: React.PointerEvent | ReactKeyboardEvent) => {
    e.preventDefault();
    holding.current = true;
    cancelAnimationFrame(raf.current);
    raf.current = requestAnimationFrame(loop(0));
  };
  const stop = () => (holding.current = false);
  return (
    <div className="bio">
      <button
        className={`fp${p > 0 && p < 1 ? ' holding' : ''}`}
        aria-label="Press and hold, then enter your PIN"
        data-rui="FingerprintScan"
        onPointerDown={start}
        onPointerUp={stop}
        onPointerLeave={stop}
        onKeyDown={(e) => (e.key === ' ' || e.key === 'Enter') && !holding.current && start(e)}
        onKeyUp={stop}
      >
        <svg className="ring" viewBox="0 0 72 72" aria-hidden="true">
          <circle cx="36" cy="36" r="33" fill="none" stroke="#1d2a6b" strokeWidth="4" />
          <circle
            cx="36"
            cy="36"
            r="33"
            fill="none"
            stroke="#ffd400"
            strokeWidth="4"
            strokeLinecap="round"
            strokeDasharray={L}
            strokeDashoffset={L * (1 - p)}
          />
        </svg>
        <Icon id="lock" className="glyph" />
        <span className="scan" aria-hidden="true" />
      </button>
      <div className="grow" style={{ textAlign: 'left' }}>
        <b style={{ fontSize: 13 }}>Hold for quick unlock</b>
        <div className="tiny dim">Trusted device · then your 6-digit PIN</div>
      </div>
    </div>
  );
}

function PinView({ setView }: { setView: (v: View) => void }) {
  const [digits, setDigits] = useState('');
  const [busy, setBusy] = useState(false);
  const [ok, setOk] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const quick = useProfile((s) => s.quick);
  const pinRef = useRef('');

  const submit = async (pin: string) => {
    setBusy(true);
    try {
      await unlockWithPin(pin);
      setOk(true);
    } catch (e) {
      // unlockWithPin words its own errors (tries left, expiry).
      setErr(e instanceof CryptoError ? e.message : describeError(e));
      pinRef.current = '';
      setDigits('');
      setBusy(false);
    }
  };
  const press = (d: string) => {
    if (busy) return;
    setErr(null);
    if (d === 'del') pinRef.current = pinRef.current.slice(0, -1);
    else if (pinRef.current.length < 6) pinRef.current += d;
    setDigits('•'.repeat(pinRef.current.length));
    if (pinRef.current.length === 6) {
      const pin = pinRef.current;
      pinRef.current = '';
      void submit(pin);
    }
  };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (/^\d$/.test(e.key)) press(e.key);
      else if (e.key === 'Backspace') press('del');
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });
  useEffect(() => {
    if (!quick) setView('pass');
  }, [quick, setView]);

  const idx = Math.min(digits.length, 5);
  return (
    <div className="view on" id="vPin">
      <div className="dim small" style={{ marginBottom: 10 }}>
        Quick unlock on this device · 5 tries
      </div>
      <div
        className={`mfa${ok ? ' ok' : ''}${digits.length === 6 ? ' full' : ''}`}
        id="mfa"
        data-rui="MultifactorAuthentication"
        role="status"
        aria-label={`${digits.length} of 6 digits entered`}
      >
        {[0, 1, 2, 3, 4, 5].map((i) => (
          <div key={i} className={`bx${i < digits.length ? ' f' : ''}`}>
            <span>
              <Pix id="lock" size={24} />
            </span>
          </div>
        ))}
        <div className="mfa-hl" aria-hidden="true" style={{ '--i': idx } as React.CSSProperties}>
          <i key={digits.length} className="bump" />
          <b />
        </div>
      </div>
      {busy && !ok && <Deriving />}
      <Status msg={err} />
      <div className="pad" id="pad">
        {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((d) => (
          <button key={d} onClick={() => press(d)} disabled={busy}>
            {d}
          </button>
        ))}
        <button className="nb" onClick={() => setView('pass')}>
          Passphrase
        </button>
        <button onClick={() => press('0')} disabled={busy}>
          0
        </button>
        <button className="nb" onClick={() => press('del')} disabled={busy}>
          Delete
        </button>
      </div>
    </div>
  );
}

/** The eight groups of a recovery code. `readRef` gives the code without putting it in state. */
export function RecoveryBoxes({ readRef }: { readRef: React.MutableRefObject<() => string> }) {
  const boxes = useRef<(HTMLInputElement | null)[]>([]);
  useEffect(() => {
    readRef.current = () => boxes.current.map((b) => b?.value ?? '').join('-');
  }, [readRef]);
  const onBox = (i: number, el: HTMLInputElement) => {
    // Pasting the whole code fills every box.
    const clean = el.value.toUpperCase().replace(/[^0-9A-Z]/g, '');
    if (clean.length > 4) {
      const all = clean.match(/.{1,4}/g) ?? [];
      all.slice(0, 8 - i).forEach((g, k) => boxes.current[i + k] && (boxes.current[i + k]!.value = g));
      boxes.current[Math.min(7, i + all.length)]?.focus();
      return;
    }
    el.value = clean;
    if (clean.length === 4) boxes.current[i + 1]?.focus();
  };

  return (
    <>
      <span className="label" id="rcLabel">
        Recovery code
      </span>
      <div className="rc" role="group" aria-labelledby="rcLabel">
        {Array.from({ length: 8 }, (_, i) => (
          <input
            key={i}
            ref={(el) => {
              boxes.current[i] = el;
            }}
            className="field"
            placeholder="····"
            aria-label={`Group ${i + 1}`}
            autoComplete="off"
            spellCheck={false}
            onInput={(e) => onBox(i, e.currentTarget)}
          />
        ))}
      </div>
    </>
  );
}

function RecView({ setView }: { setView: (v: View) => void }) {
  const code = useRef<() => string>(() => '');
  const pass = useRef<HTMLInputElement | null>(null);
  const again = useRef<HTMLInputElement | null>(null);
  const [strength, check] = useStrength(pass);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const go = async () => {
    setErr(null);
    const rc = code.current();
    if (rc.replace(/-/g, '').length !== 32) return setErr('Enter all 8 groups of the recovery code.');
    if ((pass.current?.value ?? '') !== (again.current?.value ?? ''))
      return setErr("The two passphrases don't match.");
    if (!strength || strength.score < 3) return setErr('Pick a stronger new passphrase.');
    const np = take(pass);
    take(again);
    setBusy(true);
    try {
      await recoverProfile(rc, np);
    } catch (e) {
      setErr(describeError(e).startsWith('Wrong') ? "That recovery code didn't work." : describeError(e));
      setBusy(false);
    }
  };

  return (
    <div className="view on" id="vRec">
      <div className="muted small" style={{ marginBottom: 8, textAlign: 'left' }}>
        Enter the 8-group recovery code you saved when you created your profile. It lets you set a new
        passphrase.
      </div>
      <RecoveryBoxes readRef={code} />
      <PassField
        inputRef={pass}
        id="recPass"
        label="New passphrase"
        autoComplete="new-password"
        onInput={check}
      />
      <div style={{ height: 8 }} />
      <PassField
        inputRef={again}
        id="recPass2"
        label="Repeat passphrase"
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
          Recover &amp; set new passphrase
        </ShinyButton>
      )}
      <Status msg={err} />
      <div style={{ marginTop: 14 }}>
        <button className="linkish" onClick={() => setView('pass')}>
          Back to passphrase
        </button>
      </div>
    </div>
  );
}

/** The way out of a locked profile. Nothing is deleted except this device's copy of an account. */
function SwitchAccount() {
  const use = useProfile((s) => s.use);
  const [err, setErr] = useState<string | null>(null);
  return (
    <div style={{ marginTop: 14 }}>
      <button
        className="linkish"
        id="switchAccount"
        onClick={() =>
          use === 'account'
            ? void signOut().catch((e: unknown) => setErr(describeError(e)))
            : void openStart('choose')
        }
      >
        {use === 'account' ? 'Sign out or switch account' : 'Use a PacCrypt account instead'}
      </button>
      <Status msg={err} />
    </div>
  );
}

export function UnlockViews({ reason }: { reason: string | null }) {
  const quick = useProfile((s) => s.quick);
  const use = useProfile((s) => s.use);
  const [view, setView] = useState<View>(quick ? 'pin' : 'pass');
  // An account's recovery also replaces the sign-in, so it runs on the start screen.
  const show = (v: View) => (v === 'rec' && use === 'account' ? void openStart('rec') : setView(v));
  return (
    <>
      {reason && (
        <p className="dim small" id="lockReason" style={{ marginBottom: 10 }}>
          {reason}
        </p>
      )}
      {view === 'pass' && <PassView setView={show} />}
      {view === 'pin' && <PinView setView={show} />}
      {view === 'rec' && <RecView setView={show} />}
      <SwitchAccount />
    </>
  );
}
