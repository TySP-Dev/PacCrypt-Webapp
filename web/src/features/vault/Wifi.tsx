import { memo, useEffect, useRef, useState } from 'react';
import { deleteItem, logActivity, putItem, reveal, useProfile, type Item } from '../../account/profile';
import { EmptyState } from '../../components/EmptyState';
import { HoldButton } from '../../components/HoldButton';
import { Pix } from '../../components/Pix';
import { SecretRow, ValueRow } from '../../components/SecretRow';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { QrMatrix } from '../../crypto/types';
import { toast } from '../../state/toasts';
import { GeneratorOptions } from '../passwords/GeneratorOptions';
import { PasswordField, usePasswordField } from '../passwords/PasswordField';
import { colorFor } from './codes';
import { clearOpen, peekOpen } from './open';
import { Qr } from './Qr';
import { ShareItem } from './ShareItem';
import { nameFits, SECURITIES, securityName, wifiItems, type Security } from './wifiItems';

function WifiForm({ item, onDone }: { item: Item | null; onDone: () => void }) {
  const name = useRef<HTMLInputElement | null>(null);
  const note = useRef<HTMLTextAreaElement | null>(null);
  const [security, setSecurity] = useState<Security>(
    () => SECURITIES.find(([s]) => s === item?.security)?.[0] ?? 'wpa',
  );
  const [hidden, setHidden] = useState(!!item?.hidden);
  const [err, setErr] = useState<string | null>(null);
  const [settings, setSettings] = useState(false);
  const password = usePasswordField();
  const save = async () => {
    // Spaces count in a network name, so only an empty one is refused.
    const n = name.current?.value ?? '';
    if (!n.trim()) return setErr('Type the network name.');
    if (!nameFits(n)) return setErr('That network name is too long. The limit is 32 characters.');
    const typed = password.input.current?.value ?? '';
    if (security !== 'none' && !typed && !item?.password) return setErr('Type the Wi-Fi password.');
    if (typed.length > 64) return setErr('A Wi-Fi password has at most 64 characters.');
    const { value: pw } = password.take();
    try {
      await putItem('vault', {
        ...(item ? { id: item.id, created: item.created } : {}),
        type: 'wifi',
        name: n,
        security,
        hidden,
        // An open network keeps no password; otherwise the stored one stays unless a new one was typed.
        password: security === 'none' ? null : pw ? pw : { $keep: true },
        note: (note.current?.value ?? '').slice(0, 10_000),
      });
      logActivity('vault', item ? `Edited Wi-Fi ${n}` : `Saved Wi-Fi ${n}`);
      onDone();
    } catch (e) {
      setErr(describeError(e));
    }
  };
  return (
    <div className="sub entryform" id="wifiForm">
      <div className="pair">
        <input
          ref={name}
          className="field wide"
          id="wifiName"
          placeholder="Network name (SSID)"
          aria-label="Network name"
          autoComplete="off"
          spellCheck={false}
          defaultValue={String(item?.name ?? '')}
        />
        <div className="wide seg" role="radiogroup" aria-label="Security">
          {SECURITIES.map(([id, text]) => (
            <button
              key={id}
              role="radio"
              aria-checked={security === id}
              className={security === id ? 'on' : ''}
              onClick={() => setSecurity(id)}
            >
              {text}
            </button>
          ))}
        </div>
        {security !== 'none' && (
          <div className="wide">
            <PasswordField
              field={password}
              id="wifiPass"
              label="Password"
              placeholder={item?.password ? 'New password (optional)' : 'Password'}
              settings={settings}
              onSettings={() => setSettings(!settings)}
            />
          </div>
        )}
      </div>
      {settings && security !== 'none' && (
        <div className="sub genpanel" id="wifiGenPanel">
          <GeneratorOptions onChange={password.refresh} />
        </div>
      )}
      <div className="set">
        <div className="grow">
          <b>Hidden network</b>
          <span>It doesn&apos;t show its name to devices nearby</span>
        </div>
        <label className="sw">
          <input
            type="checkbox"
            id="wifiHidden"
            checked={hidden}
            onChange={(e) => setHidden(e.target.checked)}
            aria-label="Hidden network"
          />
          <span />
        </label>
      </div>
      <textarea
        ref={note}
        className="field"
        rows={2}
        placeholder="Note (optional)"
        aria-label="Note"
        defaultValue={String(item?.note ?? '')}
      />
      <div className="row formacts">
        <button className="btn pri sm" id="wifiSave" onClick={() => void save()}>
          Save
        </button>
        <button className="btn ghost sm" onClick={onDone}>
          Cancel
        </button>
        {item && (
          <HoldButton
            className="btn sm danger"
            onHeld={() => {
              void deleteItem('vault', item.id);
              onDone();
            }}
            label={`Delete ${String(item.name)}`}
          >
            Delete
          </HoldButton>
        )}
      </div>
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
    </div>
  );
}

export const WifiRow = memo(function WifiRow({ it, onEdit }: { it: Item; onEdit: (it: Item) => void }) {
  const [qr, setQr] = useState<QrMatrix | null>(null);
  const [sharing, setSharing] = useState(false);
  const n = String(it.name ?? 'Wi-Fi');
  const toggleQr = () => {
    if (qr) return setQr(null);
    crypto.vaultWifiQr(it.id).then(setQr, (e) => toast(describeError(e), { kind: 'warn' }));
  };
  const about = [it.hidden && 'hidden network', it.note && 'note attached'].filter(Boolean);
  return (
    <li data-wifi={it.id} className="login">
      <div className="top">
        <span className="ic" style={{ color: colorFor(it.id) }} aria-hidden="true">
          <Pix id="wifi" size={24} />
        </span>
        <div className="grow">
          <div className="n" data-tip={n}>
            {n}
          </div>
          {about.length > 0 && <div className="u">{about.join(' · ')}</div>}
        </div>
        <button
          className="btn sm ghost"
          aria-expanded={sharing}
          onClick={() => setSharing(!sharing)}
          aria-label={`Share ${n}`}
        >
          Share
        </button>
        <button className="btn sm ghost" onClick={() => onEdit(it)} aria-label={`Edit ${n}`}>
          Edit
        </button>
      </div>
      <div className="pair">
        <ValueRow
          label="Security"
          value={securityName(it.security)}
          action={
            <button
              className="btn sm"
              aria-expanded={!!qr}
              aria-label={`QR code for ${n}`}
              onClick={toggleQr}
            >
              QR code
            </button>
          }
        />
        <SecretRow
          label="Password"
          has={!!it.password}
          load={() => reveal('vault', it.id, 'password')}
          copied={`Copied the ${n} password`}
        />
      </div>
      {qr && (
        <div className="sub qrpanel">
          <Qr m={qr} label={`QR code to join ${n}`} caption="Scan to join" />
          <p className="tiny dim">
            Point a phone&apos;s camera at it to join {n}. Anyone who scans it gets the password.
          </p>
        </div>
      )}
      {sharing && <ShareItem it={it} title={n} onDone={() => setSharing(false)} />}
    </li>
  );
});

export function Wifi() {
  const vault = useProfile((s) => s.items.vault);
  const [editing, setEditing] = useState<Item | 'new' | null>(
    () => wifiItems(vault).find((i) => i.id === peekOpen()) ?? null,
  );
  useEffect(() => {
    clearOpen();
  }, []);
  const editId = editing && typeof editing === 'object' ? editing.id : null;
  const items = wifiItems(vault);
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Wi-Fi networks</h3>
        {items.length > 0 && !editing && (
          <button className="pill" id="wifiNew" onClick={() => setEditing('new')}>
            + Add
          </button>
        )}
      </div>
      {editing === 'new' && <WifiForm item={null} onDone={() => setEditing(null)} />}
      {!items.length && !editing && (
        <EmptyState
          icon="wifi"
          title="No Wi-Fi yet"
          action="+ Add a network"
          onAction={() => setEditing('new')}
        >
          Save a network and its password here, then show a QR code that guests scan to join.
        </EmptyState>
      )}
      <ul className="list" id="wifi">
        {items.map((it) =>
          it.id === editId ? (
            <li key={it.id} className="login">
              <WifiForm item={it} onDone={() => setEditing(null)} />
            </li>
          ) : (
            <WifiRow key={it.id} it={it} onEdit={setEditing} />
          ),
        )}
      </ul>
    </div>
  );
}
