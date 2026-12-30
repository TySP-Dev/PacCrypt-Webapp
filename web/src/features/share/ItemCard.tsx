import { useEffect, useState } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { QrMatrix, SharedItem, TimedCode } from '../../crypto/types';
import { logActivity, mutate, useProfile } from '../../account/profile';
import { LiveCode } from '../../components/LiveCode';
import { Pix } from '../../components/Pix';
import { SecretRow, ValueRow } from '../../components/SecretRow';
import { onLock } from '../../state/session';
import { toast } from '../../state/toasts';
import { Qr } from '../vault/Qr';
import { securityName } from '../vault/wifiItems';

const WHAT = { login: 'Login', wifi: 'Wi-Fi network', code: '2FA code' } as const;
const ICON = { login: 'key', wifi: 'wifi', code: 'clock' } as const;

/** Received entries already saved, so a chat that is opened again doesn't offer it twice. */
const savedHandles = new Set<number>();
onLock(() => savedHandles.clear());

/** `1:02:03` or `12:34` */
export const clock = (seconds: number) => {
  const two = (n: number) => String(n).padStart(2, '0');
  const h = Math.floor(seconds / 3600);
  const rest = `${two(Math.floor(seconds / 60) % 60)}:${two(seconds % 60)}`;
  return h ? `${h}:${rest}` : rest;
};

/** Codes for a limited time. Nothing after the end was ever sent, and what was is dropped then. */
function Timed({ item, end, name }: { item: SharedItem; end: number; name: string }) {
  const [now, setNow] = useState<TimedCode | null>(null);
  const over = now?.state === 'over';
  useEffect(() => {
    if (over) return;
    let live = true;
    const tick = () => {
      if (Date.now() >= end) {
        setNow({ state: 'over' });
        void crypto.itemCodeDrop(item.handle).catch(() => undefined);
        return;
      }
      crypto.itemCode(item.handle, Date.now()).then(
        (c) => live && setNow(c),
        () => undefined, // locked meanwhile
      );
    };
    const first = setTimeout(tick, 0);
    const timer = setInterval(tick, 1000);
    return () => {
      live = false;
      clearTimeout(first);
      clearInterval(timer);
    };
  }, [item.handle, end, over]);

  if (over)
    return (
      <p className="small dim" data-over>
        This code has expired. Ask for a new one if you still need it.
      </p>
    );
  if (now?.state === 'early')
    return (
      <p className="small warntext">This device&apos;s clock is behind. Set it right to see the code.</p>
    );
  const shown = now?.state === 'live' ? now : null;
  return (
    <LiveCode code={shown} name={name}>
      <span className="pill" data-ends>
        {shown ? `Ends in ${clock(shown.left)}` : '…'}
      </span>
    </LiveCode>
  );
}

/** A vault entry someone shared, laid out like the vault's own rows. All of it is shown as text. */
export function ItemCard({ item, canSave }: { item: SharedItem; canSave: boolean }) {
  const v = item.view;
  const unlocked = useProfile((s) => s.phase === 'unlocked');
  const [saved, setSaved] = useState(() => savedHandles.has(item.handle));
  const [qr, setQr] = useState<QrMatrix | null>(null);
  const [busy, setBusy] = useState(false);
  const warn = (e: unknown) => toast(describeError(e), { kind: 'warn' });

  const save = async () => {
    setBusy(true);
    try {
      await mutate('vault', () => crypto.itemSave(item.handle, Date.now()));
      savedHandles.add(item.handle);
      setSaved(true);
      logActivity('vault', `Saved ${v.name}, which someone shared`);
      toast(`Saved ${v.name} to your vault.`, { kind: 'ok' });
    } catch (e) {
      warn(e);
    } finally {
      setBusy(false);
    }
  };
  const password = v.type !== 'code' && (
    <SecretRow
      label="Password"
      has={v.password}
      load={() => crypto.itemPassword(item.handle)}
      copied={`Copied the ${v.name} password`}
    />
  );

  return (
    <div className="itemcard" data-item={v.type}>
      <div className="row">
        <span className="ic" aria-hidden="true">
          <Pix id={ICON[v.type]} size={24} />
        </span>
        <div className="grow">
          <b className="cut">{v.name}</b>
          <span className="tiny dim">
            {v.type === 'login' && v.code ? 'Login with 2FA code' : WHAT[v.type]}
          </span>
        </div>
      </div>
      {v.type === 'code' && <Timed item={item} end={v.end} name={v.label || v.name} />}
      {v.type === 'login' && (
        <div className="pair">
          <ValueRow label="Username" value={v.username} copied={`Copied the ${v.name} username`} />
          {password}
          {v.url && <ValueRow label="Website" value={v.url} copied="Copied the website" wide />}
        </div>
      )}
      {v.type === 'login' && v.code && (
        <div className="withcode">
          <span className="label">2FA code</span>
          <Timed item={item} end={v.code.end} name={v.code.label || v.code.name} />
        </div>
      )}
      {v.type === 'wifi' && (
        <div className="pair">
          <ValueRow
            label="Security"
            value={`${securityName(v.security)}${v.hidden ? ' · hidden' : ''}`}
            action={
              <button
                className="btn sm"
                aria-expanded={!!qr}
                onClick={() => (qr ? setQr(null) : void crypto.itemWifiQr(item.handle).then(setQr, warn))}
              >
                QR code
              </button>
            }
          />
          {password}
        </div>
      )}
      {qr && <Qr m={qr} label={`QR code to join ${v.name}`} caption="Scan to join" />}
      {v.type !== 'code' && v.note && <p className="itemnote small">{v.note}</p>}
      {canSave && unlocked && v.type !== 'code' && (
        <button className="btn sm y" data-save-item disabled={busy || saved} onClick={() => void save()}>
          {saved ? 'Saved to your vault' : 'Save to vault'}
        </button>
      )}
      {canSave && unlocked && v.type === 'login' && v.code && (
        <p className="tiny dim">Saves the login. The 2FA code is only lent to you.</p>
      )}
    </div>
  );
}
