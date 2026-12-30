/** The user's own settings, one section at a time. */
import { useRef, useState } from 'react';
import { PixelText } from '../../theme/PixelText';
import { HoldButton } from '../../components/HoldButton';
import { ago, fmtBytes, pickFile, saveBlob } from '../../app/download';
import { describeError } from '../../crypto/rpc';
import { crypto } from '../../crypto/client';
import type { Strength } from '../../crypto/types';
import { deviceId } from '../../account/device';
import {
  changePassphrase,
  DATA_SLOTS,
  deleteAllData,
  disableQuickUnlock,
  enableQuickUnlock,
  exportBackup,
  importBackup,
  newRecoveryCode,
  revokeOtherDevices,
  setField,
  useProfile,
  wipeThisDevice,
  type DataSlot,
} from '../../account/profile';
import { useMe } from '../../account/who';
import { StrengthMeter, useWord } from '../../account/LockFlow';
import { AccountCard } from '../profile/AccountCard';
import { SetRow } from '../../components/SetRow';
import { PatchworkCard } from '../profile/PatchworkCard';
import { KeysCard } from '../profile/KeysCard';
import { toast } from '../../state/toasts';
import { Pix } from '../../components/Pix';
import type { IconName } from '../../components/Pix';
import { KeyDial } from '../profile/KeyDial';
import { Tabs } from '../../components/Tabs';
import { useNav } from '../../state/nav';
import { useSections, type SectionId } from './sections';

const ACCENTS = ['#ffd400', '#22f3ff', '#ff3ea5', '#39ff88', '#a78bfa', '#ff8a3d'];
const AUTOLOCK = [1, 5, 10, 15, 30, 60];
const SLOT_COLORS: Record<string, string> = {
  keyring: '#ff8a3d',
  profile: '#ffd400',
  vault: '#22f3ff',
  notes: '#a78bfa',
  contacts: '#39ff88',
  history: '#ff3ea5',
  inbox: '#22f3ff',
};
/** What each save section is called on screen. */
const SECTION: Record<'keyring' | DataSlot, string> = {
  keyring: 'Locked keys',
  profile: 'Profile',
  vault: 'Vault',
  notes: 'Notes',
  contacts: 'Contacts',
  history: 'Activity',
  inbox: 'Inbox',
};
const SECTION_ICON: Record<'keyring' | DataSlot, IconName> = {
  keyring: 'lock',
  profile: 'me',
  vault: 'vault',
  notes: 'note',
  contacts: 'chat',
  history: 'scroll',
  inbox: 'mail',
};

function take(r: React.MutableRefObject<HTMLInputElement | null>) {
  const v = r.current?.value ?? '';
  if (r.current) r.current.value = '';
  return v;
}

function Inline({ children }: { children: React.ReactNode }) {
  return (
    <div className="sub" style={{ padding: 12, margin: '6px 0 10px' }}>
      {children}
    </div>
  );
}

function Preferences() {
  const f = useProfile((s) => s.fields);
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Look and feel</h3>
        <span className="dim">syncs to all your devices</span>
      </div>
      <div className="set">
        <span className="e">
          <Pix id="palette" size={24} />
        </span>
        <div className="grow">
          <b>Accent colour</b>
          <span>Arcade Pocket design</span>
        </div>
        <div className="row" role="radiogroup" aria-label="Accent colour" style={{ gap: 6 }}>
          {ACCENTS.map((c) => (
            <button
              key={c}
              role="radio"
              aria-checked={f.accent === c}
              aria-label={`Accent ${c}`}
              onClick={() => void setField('accent', c)}
              style={{
                width: 28,
                height: 28,
                borderRadius: '50%',
                background: c,
                border: f.accent === c ? '3px solid #fff' : '2px solid #0008',
                cursor: 'pointer',
              }}
            />
          ))}
        </div>
      </div>
      <div className="set">
        <span className="e">
          <Pix id="motion" size={24} />
        </span>
        <div className="grow">
          <b>Reduce motion</b>
          <span>Turns off scramble, orbit and glow animations</span>
        </div>
        <label className="sw">
          <input
            type="checkbox"
            checked={!!f.reducedMotion}
            onChange={(e) => void setField('reducedMotion', e.target.checked)}
            aria-label="Reduce motion"
          />
          <span />
        </label>
      </div>
      <SetRow icon="digits" title="Number key shortcuts" sub="Keys 1 to 5 open the tabs">
        <label className="sw">
          <input
            type="checkbox"
            id="shortcuts"
            checked={f.shortcuts !== false}
            aria-label="Number key shortcuts"
            onChange={(e) => void setField('shortcuts', e.target.checked)}
          />
          <span />
        </label>
      </SetRow>
    </div>
  );
}

function useLiveStrength() {
  const [s, setS] = useState<Strength | null>(null);
  const t = useRef<ReturnType<typeof setTimeout> | null>(null);
  const check = (v: string) => {
    if (t.current) clearTimeout(t.current);
    t.current = setTimeout(() => (v ? void crypto.passwordStrength(v).then(setS) : setS(null)), 150);
  };
  return [s, check, setS] as const;
}

function Security() {
  const word = useWord();
  const Word = word[0]!.toUpperCase() + word.slice(1);
  const f = useProfile((s) => s.fields);
  const quick = useProfile((s) => s.quick);
  const [open, setOpen] = useState<'pass' | 'pin' | 'rec' | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const p1 = useRef<HTMLInputElement | null>(null);
  const p2 = useRef<HTMLInputElement | null>(null);
  const [strength, check, setStrength] = useLiveStrength();

  const run = async (fn: () => Promise<void>, ok: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      setMsg({ ok: true, text: ok });
      setOpen(null);
    } catch (e) {
      setMsg({ ok: false, text: describeError(e) });
    } finally {
      setBusy(false);
    }
  };

  const savePass = () =>
    run(async () => {
      if ((p1.current?.value ?? '') !== (p2.current?.value ?? ''))
        throw new Error(`The two ${word}s don't match.`);
      if (!strength || strength.score < 3) throw new Error(`Pick a stronger ${word}.`);
      const v = take(p1);
      take(p2);
      setStrength(null);
      await changePassphrase(v);
    }, `${Word} changed and keys renewed. Your other devices need the new ${word}. Save the new recovery code.`);

  const savePin = () =>
    run(async () => {
      const a = take(p1);
      const b = take(p2);
      if (!/^\d{6}$/.test(a)) throw new Error('The PIN must be 6 digits.');
      if (a !== b) throw new Error("The two PINs don't match.");
      await enableQuickUnlock(a);
    }, 'Quick unlock is on for this device for 30 days.');

  return (
    <div className="glass card y" id="securityCard">
      <div className="hdr">
        <h3 style={{ color: 'var(--yellow)' }}>Security</h3>
        <span className={`pill ${f.recoveryConfirmed ? 'ok' : 'warn'}`}>
          {f.recoveryConfirmed ? 'recovery saved' : 'recovery not confirmed'}
        </span>
      </div>
      <div className="sub" style={{ padding: 14, marginBottom: 6 }}>
        <div className="tiny dim" style={{ marginBottom: 4, textAlign: 'center' }}>
          How your profile is locked
        </div>
        <KeyDial
          sections={(['keyring', ...DATA_SLOTS] as const).map((n) => ({
            name: SECTION[n],
            icon: SECTION_ICON[n],
          }))}
        />
      </div>

      <div className="set">
        <span className="e">
          <Pix id="clock" size={24} />
        </span>
        <div className="grow">
          <b>Auto-lock (minutes)</b>
          <span>Warns you 30 seconds before · Esc ×3 locks at once</span>
        </div>
        <div className="seg" id="autolock" role="radiogroup" aria-label="Auto-lock minutes">
          {AUTOLOCK.map((m) => (
            <button
              key={m}
              role="radio"
              aria-checked={f.autoLockMinutes === m}
              className={f.autoLockMinutes === m ? 'on' : ''}
              onClick={() => void setField('autoLockMinutes', m)}
            >
              {m}
            </button>
          ))}
        </div>
      </div>

      <SetRow
        icon="laptop"
        title="Lock when I leave the tab"
        sub="30 seconds after you switch to another tab or app"
      >
        <label className="sw">
          <input
            type="checkbox"
            id="lockHidden"
            checked={f.lockWhenHidden !== false}
            aria-label="Lock when I leave the tab"
            onChange={(e) => void setField('lockWhenHidden', e.target.checked)}
          />
          <span />
        </label>
      </SetRow>

      <div className="set">
        <span className="e">
          <Pix id="digits" size={24} />
        </span>
        <div className="grow">
          <b>Quick unlock with PIN</b>
          <span>
            A convenience for a device only you use: 6 digits, 5 tries, 30 days. Someone with this device and
            your account could guess a PIN offline, so use your {word} on shared devices.
          </span>
        </div>
        <label className="sw">
          <input
            type="checkbox"
            id="pinSwitch"
            checked={quick}
            aria-label="Quick unlock with PIN"
            onChange={(e) =>
              e.target.checked
                ? setOpen('pin')
                : void run(disableQuickUnlock, 'Quick unlock is off on this device.')
            }
          />
          <span />
        </label>
      </div>
      {open === 'pin' && (
        <Inline>
          <input
            ref={p1}
            className="field"
            id="pinNew"
            type="password"
            inputMode="numeric"
            maxLength={6}
            placeholder="6-digit PIN"
            aria-label="New PIN"
            autoComplete="off"
          />
          <div style={{ height: 8 }} />
          <input
            ref={p2}
            className="field"
            id="pinNew2"
            type="password"
            inputMode="numeric"
            maxLength={6}
            placeholder="Repeat PIN"
            aria-label="Repeat PIN"
            autoComplete="off"
            onKeyDown={(e) => e.key === 'Enter' && void savePin()}
          />
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn pri sm" id="pinSave" disabled={busy} onClick={() => void savePin()}>
              {busy ? 'Setting up…' : 'Turn on'}
            </button>
            <button className="btn ghost sm" onClick={() => setOpen(null)}>
              Cancel
            </button>
          </div>
        </Inline>
      )}

      <div className="set">
        <span className="e">
          <Pix id="receipt" size={24} />
        </span>
        <div className="grow">
          <b>Recovery code</b>
          <span>Resets a forgotten {word}. Hold to make a new one; the old one stops working</span>
        </div>
        <HoldButton
          className="btn sm ghost"
          id="recNew"
          label="New code"
          onHeld={() =>
            !busy &&
            void run(
              () => newRecoveryCode(),
              'New recovery code made, and your keys were renewed. Save the code now.',
            )
          }
        >
          New code
        </HoldButton>
      </div>

      <div className="set">
        <span className="e">
          <Pix id="key" size={24} />
        </span>
        <div className="grow">
          <b>Change {word}</b>
          <span>Renews your keys and recovery code. Other devices will ask for the new one</span>
        </div>
        <button className="btn sm" id="passChange" onClick={() => setOpen(open === 'pass' ? null : 'pass')}>
          Change
        </button>
      </div>
      {open === 'pass' && (
        <Inline>
          <input
            ref={p1}
            className="field"
            id="passNew"
            type="password"
            placeholder={`New ${word}`}
            aria-label={`New ${word}`}
            autoComplete="new-password"
            onInput={(e) => check(e.currentTarget.value)}
          />
          <div style={{ height: 8 }} />
          <input
            ref={p2}
            className="field"
            id="passNew2"
            type="password"
            placeholder={`Repeat new ${word}`}
            aria-label={`Repeat new ${word}`}
            autoComplete="new-password"
            onKeyDown={(e) => e.key === 'Enter' && void savePass()}
          />
          <StrengthMeter value={strength} />
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn pri sm" id="passSave" disabled={busy} onClick={() => void savePass()}>
              {busy ? 'Deriving key…' : `Change ${word}`}
            </button>
            <button className="btn ghost sm" onClick={() => setOpen(null)}>
              Cancel
            </button>
          </div>
        </Inline>
      )}
      {msg && (
        <p
          className={`status small ${msg.ok ? 'ok' : 'error'}`}
          role={msg.ok ? 'status' : 'alert'}
          id="securityMsg"
        >
          {msg.text}
        </p>
      )}
    </div>
  );
}

function Devices() {
  const devices = useProfile((s) => s.devices);
  const canManage = useProfile((s) => s.canManageKeys);
  const backend = useProfile((s) => s.backend);
  const word = useWord();
  const me = deviceId();
  const [busy, setBusy] = useState(false);
  return (
    <div className="glass card" id="devicesCard">
      <div className="hdr">
        <h3>Devices</h3>
        {backend === 'cloud' && (
          <HoldButton
            className="btn sm danger"
            id="revokeAll"
            onHeld={() => {
              if (!canManage)
                return toast(`Unlock with your ${word} (not the PIN) to revoke devices.`, {
                  kind: 'warn',
                });
              setBusy(true);
              void revokeOtherDevices()
                .then(() =>
                  toast(
                    `Keys renewed: every other device needs the ${word} again. Save the new recovery code.`,
                    { kind: 'ok' },
                  ),
                )
                .catch((e: unknown) => toast(describeError(e), { kind: 'error' }))
                .finally(() => setBusy(false));
            }}
          >
            {busy ? 'Re-encrypting…' : 'Hold: revoke all others'}
          </HoldButton>
        )}
      </div>
      {devices.length === 0 && (
        <p className="tiny dim">No device has quick unlock on. Every device uses your {word}.</p>
      )}
      {devices.map((d, i) => (
        <div key={d.id} className="set" style={i === 0 ? { borderTop: 0 } : undefined}>
          <span className="e">
            <Pix
              id={/Phone|Android/.test(d.name) ? 'phone' : /iPad/.test(d.name) ? 'tablet' : 'laptop'}
              size={24}
            />
          </span>
          <div className="grow">
            <b>{d.name}</b>
            <span>Quick unlock on · last unlock {ago(d.lastUnlock || d.added)}</span>
          </div>
          {d.id === me && <span className="pill ok">this device</span>}
        </div>
      ))}
      {!canManage && <p className="tiny dim">Unlocked with a PIN: changing keys needs your {word}.</p>}
    </div>
  );
}

function Storage() {
  const use = useProfile((s) => s.use);
  const bytes = useProfile((s) => s.slotBytes);
  const cap = useProfile((s) => s.slotCap);
  const of = `of ${fmtBytes(cap)}`;
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Storage</h3>
        <span className="dim">
          {use === 'account'
            ? 'Your PacCrypt account'
            : use === 'patchwork'
              ? 'Patchwork saves'
              : 'This browser only'}
        </span>
      </div>
      <div className="slots" id="slots">
        {(['keyring', ...DATA_SLOTS] as const).map((n) => {
          const b = bytes[n] ?? 0;
          const col = SLOT_COLORS[n];
          return (
            <div className="slot" key={n}>
              <div>
                <code>{SECTION[n]}</code>
                <br />
                <span className={`lk${n === 'keyring' ? ' h' : ''}`}>
                  {b ? (
                    <>
                      <Pix id="lock" /> encrypted
                    </>
                  ) : (
                    'nothing yet'
                  )}
                </span>
              </div>
              <div className="bar">
                <i
                  style={{
                    width: `${b ? Math.max((b / cap) * 100, 1.5) : 0}%`,
                    background: col,
                    boxShadow: `0 0 8px ${col}`,
                  }}
                />
              </div>
              <div className="sz">{b ? `${fmtBytes(b)} ${of}` : `0 ${of}`}</div>
            </div>
          );
        })}
      </div>
      <div className="tiny dim" style={{ marginTop: 12 }}>
        Everything is encrypted on this device before it is saved.
      </div>
    </div>
  );
}

function Backup() {
  const [mode, setMode] = useState<'export' | 'import' | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const pw1 = useRef<HTMLInputElement | null>(null);
  const pw2 = useRef<HTMLInputElement | null>(null);
  const me = useMe();
  const file = useRef<File | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);

  const doExport = async () => {
    setMsg(null);
    if ((pw1.current?.value ?? '').length < 10)
      return setMsg({ ok: false, text: 'Use a backup password of 10 or more characters.' });
    if (pw1.current?.value !== pw2.current?.value)
      return setMsg({ ok: false, text: "The two passwords don't match." });
    const pw = take(pw1);
    take(pw2);
    setBusy(true);
    try {
      const blob = await exportBackup(pw);
      const name = `${me.username ?? 'paccrypt'}-${new Date().toISOString().slice(0, 10)}.pacbackup`;
      saveBlob(blob, name);
      setMsg({
        ok: true,
        text: `Saved ${name} (${fmtBytes(blob.size)}). If no download appeared, your browser may have blocked it.`,
      });
      setMode(null);
    } catch (e) {
      setMsg({ ok: false, text: describeError(e) });
    } finally {
      setBusy(false);
    }
  };

  const doImport = async () => {
    setMsg(null);
    if (!file.current) return setMsg({ ok: false, text: 'Choose a .pacbackup file first.' });
    const pw = take(pw1);
    setBusy(true);
    try {
      const r = await importBackup(file.current, pw);
      setMsg({
        ok: true,
        text: `Restored from @${r.from}'s backup: ${r.changed.length ? r.changed.join(', ') : 'nothing new'}.`,
      });
      setMode(null);
      file.current = null;
      setFileName(null);
    } catch (e) {
      setMsg({ ok: false, text: describeError(e) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="glass card" id="backupCard">
      <div className="hdr">
        <h3>Backup</h3>
        <span className="pill">.pacbackup</span>
      </div>
      <div className="muted small" style={{ marginBottom: 12 }}>
        An encrypted copy of everything in your profile, which works with any PacCrypt account. You lock it
        with a backup password. Importing adds to what you have and doesn't erase anything.
      </div>
      <div className="row wrap">
        <button
          className="btn pri"
          id="backupExport"
          onClick={() => setMode(mode === 'export' ? null : 'export')}
        >
          <Pix id="down" /> Export backup
        </button>
        <button
          className="btn ghost"
          id="backupImport"
          onClick={() => setMode(mode === 'import' ? null : 'import')}
        >
          <Pix id="up" /> Import
        </button>
      </div>
      {mode === 'export' && (
        <Inline>
          <input
            ref={pw1}
            className="field"
            id="backupPw"
            type="password"
            placeholder="Backup password"
            aria-label="Backup password"
            autoComplete="new-password"
          />
          <div style={{ height: 8 }} />
          <input
            ref={pw2}
            className="field"
            id="backupPw2"
            type="password"
            placeholder="Repeat backup password"
            aria-label="Repeat backup password"
            autoComplete="new-password"
            onKeyDown={(e) => e.key === 'Enter' && void doExport()}
          />
          <button
            className="btn pri sm"
            id="backupGo"
            style={{ marginTop: 10 }}
            disabled={busy}
            onClick={() => void doExport()}
          >
            {busy ? 'Encrypting…' : 'Encrypt and save'}
          </button>
        </Inline>
      )}
      {mode === 'import' && (
        <Inline>
          <button
            className="btn sm"
            id="backupPick"
            onClick={() =>
              void pickFile('.pacbackup,application/octet-stream').then((f) => {
                file.current = f;
                setFileName(f?.name ?? null);
              })
            }
          >
            {fileName ?? 'Choose file…'}
          </button>
          <div style={{ height: 8 }} />
          <input
            ref={pw1}
            className="field"
            id="backupImportPw"
            type="password"
            placeholder="Backup password"
            aria-label="Backup password"
            autoComplete="off"
            onKeyDown={(e) => e.key === 'Enter' && void doImport()}
          />
          <button
            className="btn pri sm"
            id="backupImportGo"
            style={{ marginTop: 10 }}
            disabled={busy}
            onClick={() => void doImport()}
          >
            {busy ? 'Decrypting…' : 'Import'}
          </button>
        </Inline>
      )}
      {msg && (
        <p
          className={`status small ${msg.ok ? 'ok' : 'error'}`}
          role={msg.ok ? 'status' : 'alert'}
          id="backupMsg"
        >
          {msg.text}
        </p>
      )}
    </div>
  );
}

function Privacy() {
  const on = useProfile((s) => !!s.fields.historyOn);
  const use = useProfile((s) => s.use);
  return (
    <div className="glass card danger-zone" id="privacyCard">
      <div className="hdr">
        <h3 style={{ color: 'var(--red)' }}>Privacy</h3>
      </div>
      <div className="set">
        <span className="e">
          <Pix id="scroll" size={24} />
        </span>
        <div className="grow">
          <b>Private activity history</b>
          <span>Encrypted. Never message text, passwords or file names</span>
        </div>
        <label className="sw">
          <input
            type="checkbox"
            id="histSw"
            checked={on}
            aria-label="Private activity history"
            onChange={(e) => void setField('historyOn', e.target.checked)}
          />
          <span />
        </label>
      </div>
      <div className="set">
        <span className="e">
          <Pix id="broom" size={24} />
        </span>
        <div className="grow">
          <b>Wipe this device</b>
          <span>
            {use !== 'guest'
              ? 'Turns off PIN unlock and removes the offline copy here. Your saves stay'
              : 'Deletes the guest profile from this browser'}
          </span>
        </div>
        <HoldButton className="btn sm danger" id="wipeDevice" onHeld={() => void wipeThisDevice()}>
          Hold to wipe
        </HoldButton>
      </div>
      {use === 'patchwork' && (
        <div className="set">
          <span className="e">
            <Pix id="trash" size={24} />
          </span>
          <div className="grow">
            <b>Delete all my PacCrypt data</b>
            <span>Deletes everything PacCrypt keeps in your Patchwork saves. There is no undo</span>
          </div>
          <HoldButton
            className="btn sm danger"
            id="nuke"
            ms={2500}
            onHeld={() =>
              void deleteAllData().catch((e: unknown) =>
                toast(e instanceof Error ? e.message : describeError(e), {
                  kind: 'error',
                  title: 'Not deleted',
                }),
              )
            }
          >
            Hold to delete
          </HoldButton>
        </div>
      )}
    </div>
  );
}

function Account() {
  const use = useProfile((s) => s.use);
  return (
    <>
      {use === 'account' && <AccountCard />}
      <PatchworkCard />
    </>
  );
}

const PANEL: Record<SectionId, () => React.JSX.Element> = {
  account: Account,
  general: Preferences,
  security: () => (
    <>
      <Security />
      <Devices />
    </>
  ),
  data: () => (
    <>
      <Storage />
      <Backup />
    </>
  ),
  keys: KeysCard,
  privacy: Privacy,
};

export default function SettingsTab() {
  const sections = useSections();
  const pane = useNav((s) => s.pane);
  const go = useNav((s) => s.go);
  const id = sections.find((s) => s.id === pane)?.id ?? 'account';
  const Panel = PANEL[id];
  return (
    <section className="sec on" id="s-settings">
      <div className="sechead">
        <h2>
          <PixelText text="SETTINGS" px={5} />
        </h2>
        <p>How PacCrypt looks, locks and saves for you.</p>
      </div>
      <Tabs
        id="set"
        label="Settings sections"
        tabs={sections}
        value={id}
        onChange={(t) => go('settings', null, t)}
      >
        <Panel />
      </Tabs>
    </section>
  );
}
