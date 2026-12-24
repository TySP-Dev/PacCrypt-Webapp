import { useRef, useState } from 'react';
import { deleteItem, logActivity, putItem, reveal, useProfile, type Item } from '../../account/profile';
import { EmptyState } from '../../components/EmptyState';
import { HoldButton } from '../../components/HoldButton';
import { copyText } from '../../app/clipboard';
import { describeError } from '../../crypto/rpc';
import { colorFor } from './codes';
import { hasPendingPassword, takePendingPassword } from './pending';

function LoginForm({ item, onDone }: { item: Item | null; onDone: () => void }) {
  const name = useRef<HTMLInputElement | null>(null);
  const user = useRef<HTMLInputElement | null>(null);
  const url = useRef<HTMLInputElement | null>(null);
  const pass = useRef<HTMLInputElement | null>(null);
  const note = useRef<HTMLTextAreaElement | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [fromGen] = useState(() => (item ? null : takePendingPassword()));
  const save = async () => {
    const n = name.current?.value.trim() ?? '';
    if (!n) return setErr('Give the login a name.');
    const pw = pass.current?.value ?? '';
    if (pass.current) pass.current.value = '';
    try {
      await putItem('vault', {
        ...(item ? { id: item.id, created: item.created } : {}),
        type: 'login',
        name: n.slice(0, 80),
        username: (user.current?.value ?? '').slice(0, 200),
        url: (url.current?.value ?? '').slice(0, 300),
        // Leave the stored password alone unless a new one was typed.
        password: pw ? pw : item ? { $keep: true } : '',
        note: (note.current?.value ?? '').slice(0, 2000),
        source: fromGen ? 'generator' : (item?.source ?? 'manual'),
      });
      logActivity('vault', item ? `Edited login ${n}` : `Saved a login for ${n}`);
      onDone();
    } catch (e) {
      setErr(describeError(e));
    }
  };
  return (
    <div className="sub" style={{ padding: 12, marginBottom: 10 }} id="loginForm">
      <input
        ref={name}
        className="field"
        id="loginName"
        placeholder="Name, e.g. itch.io"
        aria-label="Name"
        defaultValue={String(item?.name ?? '')}
      />
      <div className="row" style={{ gap: 8, marginTop: 8 }}>
        <input
          ref={user}
          className="field"
          id="loginUser"
          placeholder="Username or email"
          aria-label="Username"
          autoComplete="off"
          defaultValue={String(item?.username ?? '')}
        />
        <input
          ref={url}
          className="field"
          placeholder="Website (optional)"
          aria-label="Website"
          defaultValue={String(item?.url ?? '')}
        />
      </div>
      <input
        ref={pass}
        className="field"
        id="loginPass"
        type="password"
        style={{ marginTop: 8 }}
        placeholder={item ? 'New password (leave empty to keep)' : 'Password'}
        aria-label="Password"
        autoComplete="off"
        defaultValue={fromGen ?? ''}
      />
      {fromGen && <p className="tiny dim">Filled in from the password generator.</p>}
      <textarea
        ref={note}
        className="field"
        rows={2}
        style={{ marginTop: 8 }}
        placeholder="Note (optional)"
        aria-label="Note"
        defaultValue={String(item?.note ?? '')}
      />
      <div className="row" style={{ marginTop: 10 }}>
        <button className="btn pri sm" id="loginSave" onClick={() => void save()}>
          Save
        </button>
        <button className="btn ghost sm" onClick={onDone}>
          Cancel
        </button>
      </div>
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
    </div>
  );
}

function LoginRow({ it, onEdit }: { it: Item; onEdit: () => void }) {
  const [shown, setShown] = useState<string | null>(null);
  const n = String(it.name ?? 'Login');
  const copy = async () => {
    try {
      const pw = await reveal('vault', it.id, 'password');
      await copyText(pw, { label: `Copied the ${n} password`, clearAfterMs: 30_000 });
    } catch (e) {
      setShown(null);
      void e;
    }
  };
  const toggle = async () => {
    if (shown !== null) return setShown(null);
    setShown(await reveal('vault', it.id, 'password'));
    setTimeout(() => setShown(null), 15_000);
  };
  return (
    <li data-login={it.id}>
      <span className="ic" style={{ color: colorFor(it.id) }}>
        {n[0]}
      </span>
      <div className="grow">
        <div className="n">{n}</div>
        <div className="u">
          {String(it.username ?? '')}
          {it.source === 'generator' ? ' · from the password generator' : ''}
          {it.note ? ' · note attached' : ''}
        </div>
      </div>
      <button
        className="masked linkish"
        onClick={() => void toggle()}
        aria-label={shown ? 'Hide password' : 'Show password'}
      >
        {shown ?? '••••••'}
      </button>
      <button className="btn sm" onClick={() => void copy()}>
        Copy
      </button>
      <button className="btn sm ghost" onClick={onEdit} aria-label={`Edit ${n}`}>
        Edit
      </button>
      <HoldButton
        className="btn sm danger"
        onHeld={() => void deleteItem('vault', it.id)}
        label={`Delete ${n}`}
      >
        Delete
      </HoldButton>
    </li>
  );
}

export function Logins({ q }: { q: string }) {
  const vault = useProfile((s) => s.items.vault);
  const items = vault.filter(
    (i) =>
      i.type === 'login' &&
      (!q ||
        `${String(i.name)} ${String(i.username ?? '')} ${String(i.url ?? '')}`.toLowerCase().includes(q)),
  );
  const [editing, setEditing] = useState<Item | 'new' | null>(() => (hasPendingPassword() ? 'new' : null));
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Saved logins</h3>
        <button className="pill" id="loginNew" onClick={() => setEditing('new')}>
          + Add
        </button>
      </div>
      {editing && (
        <LoginForm
          key={editing === 'new' ? 'new' : editing.id}
          item={editing === 'new' ? null : editing}
          onDone={() => setEditing(null)}
        />
      )}
      {!items.length && !editing && !q && (
        <EmptyState
          icon="key"
          title="No logins yet"
          action="+ Add a login"
          onAction={() => setEditing('new')}
        >
          Keep usernames and passwords here, or save one straight from the password generator.
        </EmptyState>
      )}
      {!items.length && !editing && q && <p className="small dim">No logins match your search.</p>}
      <ul className="list" id="logins">
        {items.map((it) => (
          <LoginRow key={it.id} it={it} onEdit={() => setEditing(it)} />
        ))}
      </ul>
    </div>
  );
}
