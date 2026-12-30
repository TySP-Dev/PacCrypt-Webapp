/** The PacCrypt account: email, two-factor sign-in, where it is signed in, and leaving. */
import { useCallback, useEffect, useState } from 'react';
import { ago } from '../../app/download';
import { copyText } from '../../app/clipboard';
import { HoldButton } from '../../components/HoldButton';
import { SetRow } from '../../components/SetRow';
import { ValueRow } from '../../components/SecretRow';
import { crypto } from '../../crypto/client';
import type { QrMatrix } from '../../crypto/types';
import { api } from '../../net/api';
import { refreshAccount, useAccount } from '../../account/native';
import { forgetAccount } from '../../account/profile';
import { signOut } from '../../account/signin';
import { sure } from '../../account/Sure';
import { toast } from '../../state/toasts';
import { Qr } from '../vault/Qr';
import { useAct } from './useAct';

function Email() {
  const email = useAccount((s) => s.account!.email);
  const canMail = useAccount((s) => !!s.config?.email);
  const { busy, act } = useAct();
  const [step, setStep] = useState<null | 'address' | 'code'>(null);
  const [value, setValue] = useState('');
  const save = () =>
    act(async () => {
      if (step === 'address') {
        await sure(() => api('POST', '/account/email', { email: value.trim() }));
        setStep('code');
      } else {
        await api('POST', '/account/email/confirm', { code: value.trim() });
        await refreshAccount();
        setStep(null);
        toast('Your email address is confirmed.', { kind: 'ok' });
      }
      setValue('');
    });
  const remove = () =>
    act(async () => {
      await sure(() => api('POST', '/account/email', { email: '' }));
      await refreshAccount();
    }, 'Email address removed.');
  return (
    <>
      <SetRow
        icon="mail"
        title="Email (optional)"
        sub={
          email ??
          (canMail
            ? 'Only for security notices. It can’t reset your password'
            : 'This server doesn’t send email, so there is nothing to add')
        }
      >
        {email && (
          <button className="btn sm ghost" disabled={busy} onClick={() => void remove()}>
            Remove
          </button>
        )}
        {canMail && (
          <button className="btn sm" id="emailEdit" onClick={() => setStep(step ? null : 'address')}>
            {email ? 'Change' : 'Add'}
          </button>
        )}
      </SetRow>
      {step && (
        <div className="sub inline">
          <label className="label" htmlFor="emailField">
            {step === 'address' ? 'Email address' : 'The 6-digit code we just sent you'}
          </label>
          <input
            className="field"
            id="emailField"
            key={step}
            type={step === 'address' ? 'email' : 'text'}
            inputMode={step === 'address' ? 'email' : 'numeric'}
            autoComplete={step === 'address' ? 'email' : 'one-time-code'}
            value={value}
            maxLength={step === 'address' ? 200 : 6}
            onChange={(e) => setValue(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void save()}
          />
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn pri sm" id="emailSave" disabled={busy} onClick={() => void save()}>
              {step === 'address' ? 'Send a code' : 'Confirm'}
            </button>
            <button className="btn ghost sm" onClick={() => setStep(null)}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </>
  );
}

function TwoFactor() {
  const on = useAccount((s) => s.account!.twoFactor);
  const left = useAccount((s) => s.account!.backupCodesLeft);
  const { busy, act } = useAct();
  const [setup, setSetup] = useState<{ secret: string; qr: QrMatrix } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState('');
  const start = () =>
    act(async () => {
      const r = await sure(() => api<{ secret: string; uri: string }>('POST', '/account/2fa'));
      setSetup({ secret: r.secret, qr: await crypto.qrMatrix(r.uri) });
    });
  const confirm = () =>
    act(async () => {
      const r = await sure(() =>
        api<{ backupCodes: string[] }>('POST', '/account/2fa/confirm', { code: code.trim() }),
      );
      setSetup(null);
      setCode('');
      setCodes(r.backupCodes);
      await refreshAccount();
    });
  const off = () =>
    act(async () => {
      await sure(() => api('DELETE', '/account/2fa'));
      setCodes(null);
      await refreshAccount();
    }, 'Two-factor sign-in is off.');
  return (
    <>
      <SetRow
        icon="digits"
        title="Two-factor sign-in"
        sub={
          on
            ? `On · ${left} backup ${left === 1 ? 'code' : 'codes'} left`
            : 'Also asks for a code from an authenticator app when signing in'
        }
      >
        {on ? (
          <HoldButton
            className="btn sm ghost"
            id="tfaOff"
            label="Turn off two-factor sign-in"
            onHeld={() => void off()}
          >
            Turn off
          </HoldButton>
        ) : (
          <button className="btn sm" id="tfaOn" disabled={busy} onClick={() => void start()}>
            Set up
          </button>
        )}
      </SetRow>
      {setup && (
        <div className="sub inline">
          <p className="small">
            Scan this with an authenticator app on <b>another device</b>. Kept only in this vault, it
            can&apos;t help you sign in to it.
          </p>
          <Qr m={setup.qr} label="QR code for two-factor sign-in" caption="Scan with an authenticator" />
          <ValueRow id="tfaSecret" label="Or type" value={setup.secret} copied="Secret copied" wide />
          <label className="label" htmlFor="tfaCode" style={{ marginTop: 10 }}>
            The code it shows
          </label>
          <input
            className="field"
            id="tfaCode"
            value={code}
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={7}
            onChange={(e) => setCode(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void confirm()}
          />
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn pri sm" id="tfaSave" disabled={busy} onClick={() => void confirm()}>
              Turn on
            </button>
            <button className="btn ghost sm" onClick={() => setSetup(null)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {codes && (
        <div className="sub inline" role="status">
          <p className="small">
            <b>Backup codes.</b> Each one replaces your authenticator once. Keep them somewhere safe: they
            aren&apos;t shown again.
          </p>
          <ul className="codes" id="backupCodes">
            {codes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
          <div className="row">
            <button
              className="btn sm"
              onClick={() =>
                void copyText(codes.join('\n'), { label: 'Backup codes copied', clearAfterMs: 60_000 })
              }
            >
              Copy
            </button>
            <button className="btn ghost sm" id="codesDone" onClick={() => setCodes(null)}>
              I saved them
            </button>
          </div>
        </div>
      )}
    </>
  );
}

interface Session {
  id: string;
  kind: string;
  name: string;
  app: string | null;
  lastUsed: string;
  current: boolean;
}

function Sessions() {
  const [list, setList] = useState<Session[] | null>(null);
  const { busy, act } = useAct();
  const load = useCallback(
    () =>
      api<{ sessions: Session[] }>('GET', '/account/sessions').then(
        (r) => setList(r.sessions),
        () => setList([]),
      ),
    [],
  );
  useEffect(() => {
    void load();
  }, [load]);
  return (
    <div id="sessions">
      <h4>Signed in on</h4>
      {!list && <p className="tiny dim">Loading…</p>}
      {list?.map((s) => (
        <SetRow
          key={s.id}
          icon={/Phone|Android/.test(s.name) ? 'phone' : /iPad/.test(s.name) ? 'tablet' : 'laptop'}
          title={s.name || 'A browser'}
          sub={`${s.app ? `${s.app} · ` : ''}used ${ago(Date.parse(s.lastUsed))}`}
        >
          {s.current ? (
            <span className="pill ok">this device</span>
          ) : (
            <button
              className="btn sm ghost"
              disabled={busy}
              aria-label={`Sign out ${s.name || 'a browser'}`}
              onClick={() =>
                void act(async () => {
                  await api('DELETE', `/account/sessions/${s.id}`);
                  await load();
                }, 'That device was signed out.')
              }
            >
              Sign out
            </button>
          )}
        </SetRow>
      ))}
    </div>
  );
}

export function AccountCard() {
  const a = useAccount((s) => s.account)!;
  const { act } = useAct();
  return (
    <div className="glass card" id="accountCard">
      <div className="hdr">
        <h3>PacCrypt account</h3>
        <span className="dim">@{a.username}</span>
      </div>
      <Email />
      <TwoFactor />
      <Sessions />
      <SetRow
        icon="cross"
        title="Sign out"
        sub="Removes this device's encrypted copy and PIN. Your vault stays in your account"
      >
        <button className="btn sm" id="signOut" onClick={() => void act(signOut)}>
          Sign out
        </button>
      </SetRow>
      <SetRow
        icon="trash"
        title="Delete my account"
        sub="Deletes your vault, shares, chats and API keys from the server. There is no undo"
      >
        <HoldButton
          className="btn sm danger"
          id="deleteAccount"
          ms={2500}
          onHeld={() =>
            void act(async () => {
              await sure(() => api('DELETE', '/account'));
              await forgetAccount('Your account and everything in it was deleted.');
            })
          }
        >
          Hold to delete
        </HoldButton>
      </SetRow>
    </div>
  );
}
