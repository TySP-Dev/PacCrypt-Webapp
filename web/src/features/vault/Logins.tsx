import { memo, useEffect, useRef, useState } from 'react';
import { deleteItem, logActivity, putItem, reveal, useProfile, type Item } from '../../account/profile';
import { EmptyState } from '../../components/EmptyState';
import { HoldButton } from '../../components/HoldButton';
import { SecretRow, ValueRow } from '../../components/SecretRow';
import { describeError } from '../../crypto/rpc';
import { PasswordField, usePasswordField } from '../passwords/PasswordField';
import { GeneratorOptions } from '../passwords/GeneratorOptions';
import { colorFor } from './codes';
import { isSharePair, pairEnds } from '../share/ended';
import { fmtExpiry } from '../share/fragment';
import { ImportFile } from './ImportFile';
import { clearOpen, peekOpen } from './open';
import { ShareItem } from './ShareItem';
import { hasPendingPassword, takePendingPassword } from './pending';

function LoginForm({ item, onDone }: { item: Item | null; onDone: () => void }) {
  const name = useRef<HTMLInputElement | null>(null);
  const user = useRef<HTMLInputElement | null>(null);
  const url = useRef<HTMLInputElement | null>(null);
  const note = useRef<HTMLTextAreaElement | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [fromGen] = useState(() => (item ? null : takePendingPassword()));
  const password = usePasswordField(fromGen);
  const [settings, setSettings] = useState(false);
  // A share's two passwords: changing them here would not change the share.
  const pair = isSharePair(item);
  const save = async () => {
    const n = name.current?.value.trim() ?? '';
    if (!n) return setErr('Give the login a name.');
    const { value: pw, generated } = password.take();
    try {
      await putItem('vault', {
        ...(item ? { id: item.id, created: item.created } : {}),
        type: 'login',
        name: n.slice(0, 80),
        ...(pair ? { shareId: item!.shareId, expires: item!.expires, pickupPassword: { $keep: true } } : {}),
        username: (user.current?.value ?? '').slice(0, 200),
        url: (url.current?.value ?? '').slice(0, 300),
        // Leave the stored password alone unless a new one was typed.
        password: pw ? pw : item ? { $keep: true } : null,
        note: (note.current?.value ?? '').slice(0, 10_000),
        source: generated ? 'generator' : pw ? 'manual' : (item?.source ?? 'manual'),
      });
      logActivity('vault', item ? `Edited login ${n}` : `Saved a login for ${n}`);
      onDone();
    } catch (e) {
      setErr(describeError(e));
    }
  };
  return (
    <div className="sub entryform" id="loginForm">
      <div className="pair">
        <input
          ref={name}
          className={pair ? 'field wide' : 'field'}
          id="loginName"
          placeholder="Name, e.g. itch.io"
          aria-label="Name"
          defaultValue={String(item?.name ?? '')}
        />
        {!pair && (
          <>
            <input
              ref={url}
              className="field"
              placeholder="Website (optional)"
              aria-label="Website"
              defaultValue={String(item?.url ?? '')}
            />
            <input
              ref={user}
              className="field wide"
              id="loginUser"
              placeholder="Username or email"
              aria-label="Username"
              autoComplete="off"
              defaultValue={String(item?.username ?? '')}
            />
            <div className="wide">
              <PasswordField
                field={password}
                id="loginPass"
                label="Password"
                placeholder={item?.password ? 'New password (optional)' : 'Password'}
                settings={settings}
                onSettings={() => setSettings(!settings)}
              />
            </div>
          </>
        )}
      </div>
      {settings && (
        <div className="sub genpanel" id="loginGenPanel">
          <GeneratorOptions onChange={password.refresh} />
        </div>
      )}
      {fromGen && <p className="tiny dim">Filled in from the password generator.</p>}
      <textarea
        ref={note}
        className="field"
        rows={2}
        placeholder="Note (optional)"
        aria-label="Note"
        defaultValue={String(item?.note ?? '')}
      />
      <div className="row formacts">
        <button className="btn pri sm" id="loginSave" onClick={() => void save()}>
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

export const LoginRow = memo(function LoginRow({ it, onEdit }: { it: Item; onEdit: (it: Item) => void }) {
  const [sharing, setSharing] = useState(false);
  const n = String(it.name ?? 'Login');
  const pair = isSharePair(it);
  const ends = useProfile((s) => (pair ? pairEnds(it, s.items.vault) : 0));
  const about = [
    String(it.url ?? '')
      .replace(/^https?:\/\/(www\.)?/, '')
      .split(/[/?#]/)[0],
    pair
      ? // The date comes first: a phone cuts off the end of this line.
        ends
        ? `deleted on ${fmtExpiry(ends)} · passwords of a share`
        : 'passwords of a share · never expires'
      : it.source === 'generator' && 'from the password generator',
    it.note && 'note attached',
  ].filter((x) => x && x !== n);
  return (
    <li data-login={it.id} id={it.id} className="login">
      <div className="top">
        <span className="ic" style={{ color: colorFor(it.id) }}>
          {n[0]}
        </span>
        <div className="grow">
          <div className="n" data-tip={n}>
            {n}
          </div>
          {about.length > 0 && <div className="u">{about.join(' · ')}</div>}
        </div>
        {!pair && (
          <button
            className="btn sm ghost"
            aria-expanded={sharing}
            onClick={() => setSharing(!sharing)}
            aria-label={`Share ${n}`}
          >
            Share
          </button>
        )}
        <button className="btn sm ghost" onClick={() => onEdit(it)} aria-label={`Edit ${n}`}>
          Edit
        </button>
      </div>
      <div className="pair">
        {pair ? (
          <SecretRow
            label="Pickup password"
            load={() => reveal('vault', it.id, 'pickupPassword')}
            copied="Copied the pickup password"
          />
        ) : (
          <ValueRow label="Username" value={String(it.username ?? '')} copied={`Copied the ${n} username`} />
        )}
        <SecretRow
          label={pair ? 'Encryption password' : 'Password'}
          has={!!it.password}
          load={() => reveal('vault', it.id, 'password')}
          copied={pair ? 'Copied the encryption password' : `Copied the ${n} password`}
        />
      </div>
      {sharing && <ShareItem it={it} title={n} onDone={() => setSharing(false)} />}
    </li>
  );
});

export function Logins() {
  const vault = useProfile((s) => s.items.vault);
  const [editing, setEditing] = useState<Item | 'new' | 'import' | null>(() =>
    hasPendingPassword() ? 'new' : (vault.find((i) => i.type === 'login' && i.id === peekOpen()) ?? null),
  );
  useEffect(() => {
    clearOpen();
  }, []);
  const editId = editing && typeof editing === 'object' ? editing.id : null;
  const items = vault.filter((i) => i.type === 'login');
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Saved logins</h3>
        {/* An empty list has its own buttons, and an open form needs none. */}
        {items.length > 0 && !editing && (
          <div className="row" style={{ gap: 6 }}>
            <button className="pill" id="loginNew" onClick={() => setEditing('new')}>
              + Add
            </button>
            <button className="pill" id="loginImport" onClick={() => setEditing('import')}>
              Import
            </button>
          </div>
        )}
      </div>
      {editing === 'import' && <ImportFile onDone={() => setEditing(null)} />}
      {editing === 'new' && <LoginForm item={null} onDone={() => setEditing(null)} />}
      {!items.length && !editing && (
        <EmptyState
          icon="key"
          title="No logins yet"
          action="+ Add a login"
          onAction={() => setEditing('new')}
          extra={
            <button className="btn ghost" style={{ marginInline: 8 }} onClick={() => setEditing('import')}>
              Import from another app
            </button>
          }
        >
          Keep usernames and passwords here, or save one straight from the password generator.
        </EmptyState>
      )}
      <ul className="list" id="logins">
        {items.map((it) =>
          // Edited where it stands, so a long list doesn't jump back to the top.
          it.id === editId ? (
            <li key={it.id} className="login">
              <LoginForm item={it} onDone={() => setEditing(null)} />
            </li>
          ) : (
            <LoginRow key={it.id} it={it} onEdit={setEditing} />
          ),
        )}
      </ul>
    </div>
  );
}
