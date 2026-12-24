import { useRef, useState } from 'react';
import { deleteItem, logActivity, putItem, reveal, useProfile, type Item } from '../../account/profile';
import { EmptyState } from '../../components/EmptyState';
import { HoldButton } from '../../components/HoldButton';
import { copyText } from '../../app/clipboard';
import { describeError } from '../../crypto/rpc';
import { toast } from '../../state/toasts';
import { Icon } from '../../app/Sprite';
import { makePassword } from '../passwords/generator';
import { GeneratorOptions } from '../passwords/GeneratorOptions';
import { colorFor } from './codes';
import { ImportFile } from './ImportFile';
import { hasPendingPassword, takePendingPassword } from './pending';

function LoginForm({ item, onDone }: { item: Item | null; onDone: () => void }) {
  const name = useRef<HTMLInputElement | null>(null);
  const user = useRef<HTMLInputElement | null>(null);
  const url = useRef<HTMLInputElement | null>(null);
  const pass = useRef<HTMLInputElement | null>(null);
  const note = useRef<HTMLTextAreaElement | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [fromGen] = useState(() => (item ? null : takePendingPassword()));
  /** The last generated password put in the field. */
  const made = useRef(fromGen);
  const [visible, setVisible] = useState(false);
  const [settings, setSettings] = useState(false);
  const isMade = () => !!made.current && pass.current?.value === made.current;
  const turn = useRef(0);
  const generate = async () => {
    const mine = ++turn.current;
    try {
      const pw = await makePassword();
      if (mine !== turn.current || !pass.current) return;
      pass.current.value = made.current = pw;
      setVisible(true);
      setErr(null);
    } catch (e) {
      setErr(describeError(e));
    }
  };
  const save = async () => {
    const n = name.current?.value.trim() ?? '';
    if (!n) return setErr('Give the login a name.');
    const pw = pass.current?.value ?? '';
    const generated = isMade();
    if (pass.current) pass.current.value = '';
    try {
      await putItem('vault', {
        ...(item ? { id: item.id, created: item.created } : {}),
        type: 'login',
        name: n.slice(0, 80),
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
    <div className="sub" style={{ padding: 12 }} id="loginForm">
      <div className="pair">
        <input
          ref={name}
          className="field"
          id="loginName"
          placeholder="Name, e.g. itch.io"
          aria-label="Name"
          defaultValue={String(item?.name ?? '')}
        />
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
        <div className="withbtns two wide">
          <input
            ref={pass}
            className="field"
            id="loginPass"
            type={visible ? 'text' : 'password'}
            placeholder={item?.password ? 'New password (optional)' : 'Password'}
            aria-label="Password"
            autoComplete="off"
            spellCheck={false}
            defaultValue={fromGen ?? ''}
            onChange={(e) => e.target.value !== made.current && setVisible(false)}
          />
          <span className="in">
            <button className="btn sm" id="loginGen" onClick={() => void generate()}>
              Generate
            </button>
            <button
              className="btn sm ghost sq"
              id="loginGenOpts"
              data-tip="Password settings"
              aria-label="Password settings"
              aria-expanded={settings}
              onClick={() => setSettings(!settings)}
            >
              <Icon id="sliders" small />
            </button>
          </span>
        </div>
      </div>
      {settings && (
        <div className="sub" style={{ padding: 12, marginTop: 8 }} id="loginGenPanel">
          {/* Only a generated password is replaced, never one that was typed. */}
          <GeneratorOptions onChange={() => isMade() && void generate()} />
        </div>
      )}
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

function LoginRow({ it, onEdit }: { it: Item; onEdit: () => void }) {
  const [shown, setShown] = useState<string | null>(null);
  const n = String(it.name ?? 'Login');
  const user = String(it.username ?? '');
  const copy = async () => {
    const pw = await reveal('vault', it.id, 'password').catch(() => '');
    if (pw) await copyText(pw, { label: `Copied the ${n} password`, clearAfterMs: 30_000 });
    else toast(`${n} has no password saved.`, { kind: 'warn' });
  };
  const toggle = async () => {
    if (shown !== null) return setShown(null);
    setShown(await reveal('vault', it.id, 'password'));
    setTimeout(() => setShown(null), 15_000);
  };
  const about = [
    String(it.url ?? '')
      .replace(/^https?:\/\/(www\.)?/, '')
      .split(/[/?#]/)[0],
    it.source === 'generator' && 'from the password generator',
    it.note && 'note attached',
  ].filter((x) => x && x !== n);
  return (
    <li data-login={it.id} className="login">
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
        <button className="btn sm ghost" onClick={onEdit} aria-label={`Edit ${n}`}>
          Edit
        </button>
      </div>
      <div className="pair">
        <div className="cred">
          <span className="k">Username</span>
          <span className="v" data-tip={user || undefined}>
            {user || <span className="dim">None</span>}
          </span>
          {user && (
            <button
              className="btn sm"
              aria-label="Copy username"
              onClick={() => void copyText(user, { label: `Copied the ${n} username` })}
            >
              Copy
            </button>
          )}
        </div>
        <div className="cred">
          <span className="k">Password</span>
          <span
            className={shown === null ? 'v' : 'v shown'}
            data-pw
            tabIndex={shown === null ? undefined : 0}
          >
            {it.password ? (shown ?? '••••••••') : <span className="dim">None</span>}
          </span>
          {!!it.password && (
            <>
              <button
                className="linkish"
                onClick={() => void toggle()}
                aria-label={shown !== null ? 'Hide password' : 'Show password'}
              >
                {shown !== null ? 'Hide' : 'Show'}
              </button>
              <button className="btn sm" aria-label="Copy password" onClick={() => void copy()}>
                Copy
              </button>
            </>
          )}
        </div>
      </div>
    </li>
  );
}

export function Logins({ q }: { q: string }) {
  const vault = useProfile((s) => s.items.vault);
  const [editing, setEditing] = useState<Item | 'new' | 'import' | null>(() =>
    hasPendingPassword() ? 'new' : null,
  );
  const editId = editing && typeof editing === 'object' ? editing.id : null;
  const all = vault.filter((i) => i.type === 'login');
  const items = all.filter(
    (i) =>
      !q ||
      i.id === editId ||
      `${String(i.name)} ${String(i.username ?? '')} ${String(i.url ?? '')}`.toLowerCase().includes(q),
  );
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Saved logins</h3>
        {/* An empty list has its own buttons, and an open form needs none. */}
        {all.length > 0 && !editing && (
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
      {!all.length && !editing && (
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
      {all.length > 0 && !items.length && !editing && (
        <p className="small dim">No logins match your search.</p>
      )}
      <ul className="list" id="logins">
        {items.map((it) =>
          // Edited where it stands, so a long list doesn't jump back to the top.
          it.id === editId ? (
            <li key={it.id}>
              <LoginForm item={it} onDone={() => setEditing(null)} />
            </li>
          ) : (
            <LoginRow key={it.id} it={it} onEdit={() => setEditing(it)} />
          ),
        )}
      </ul>
    </div>
  );
}
