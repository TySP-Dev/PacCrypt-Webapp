/** Overview, API keys, users, PacShares and the audit log. Admins see sizes and dates, never contents. */
import { useState, type ReactNode } from 'react';
import { ago, fmtBytes } from '../app/download';
import { HoldButton } from '../components/HoldButton';
import { api } from '../net/api';
import { sure } from '../account/Sure';
import { useAccount } from '../account/native';
import { SCOPES } from '../features/profile/KeysCard';
import { useAct } from '../features/profile/useAct';
import type { Section } from './Admin';
import { useList } from './useList';

const when = (iso: string | null) => (iso ? ago(Date.parse(iso)) : 'never');
const day = (iso: string) => new Date(iso).toLocaleDateString();
const many = (n: number, one: string, more = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : more}`;

function Err({ text }: { text: string | null }) {
  return text ? (
    <p className="status error small" role="alert">
      {text}
    </p>
  ) : null;
}

export function Card({ title, extra, children }: { title: string; extra?: ReactNode; children: ReactNode }) {
  return (
    <section className="glass card">
      <div className="hdr">
        <h2>{title}</h2>
        {extra}
      </div>
      {children}
    </section>
  );
}

function Pages({ page, more, onPage }: { page: number; more: boolean; onPage: (p: number) => void }) {
  if (!page && !more) return null;
  return (
    <nav className="row between" aria-label="Pages" style={{ marginTop: 12 }}>
      <button className="btn sm" disabled={!page} onClick={() => onPage(page - 1)}>
        Newer
      </button>
      <span className="small dim">Page {page + 1}</span>
      <button className="btn sm" disabled={!more} onClick={() => onPage(page + 1)}>
        Older
      </button>
    </nav>
  );
}

function Search({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <div className="startfield">
      <label className="label" htmlFor="admSearch">
        {label}
      </label>
      <input
        className="field"
        id="admSearch"
        type="search"
        value={value}
        maxLength={40}
        autoComplete="off"
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

// ---------------------------------------------------------------- overview

interface Numbers {
  users: number;
  activeUsers: number;
  pendingKeys: number;
  activeKeys: number;
  shares: number;
  shareBytes: number;
  apiCalls: number;
  emailReady: boolean;
  version: string;
}

export function Overview({ go }: { go: (s: Section) => void }) {
  const { data: n, err } = useList<Numbers>('/admin/overview');
  if (!n) return <Err text={err} />;
  const tiles: [string, string, Section, string][] = [
    ['Keys waiting', String(n.pendingKeys), 'keys', n.pendingKeys ? 'warn' : ''],
    ['Users', n.users.toLocaleString(), 'users', ''],
    ['Active this week', n.activeUsers.toLocaleString(), 'users', ''],
    ['Working API keys', n.activeKeys.toLocaleString(), 'keys', ''],
    ['API calls', n.apiCalls.toLocaleString(), 'keys', ''],
    ['PacShares up', n.shares.toLocaleString(), 'shares', ''],
    ['PacShare storage', fmtBytes(n.shareBytes), 'shares', ''],
    ['Email', n.emailReady ? 'Set up' : 'Off', 'settings', n.emailReady ? '' : 'warn'],
  ];
  return (
    <>
      <div className="numbers">
        {tiles.map(([label, value, to, cls]) => (
          <button key={label} className={`glass card num ${cls}`} onClick={() => go(to)}>
            <b>{value}</b>
            <span>{label}</span>
          </button>
        ))}
      </div>
      <p className="tiny dim">
        Server version {n.version}. Vaults, shares and chats are encrypted on people&apos;s devices, so nobody
        here can read them, and nobody can reset a master password.
      </p>
    </>
  );
}

// ---------------------------------------------------------------- API keys

interface Key {
  id: string;
  username: string;
  name: string;
  reason: string;
  scopes: string[];
  status: string;
  note: string;
  requestedAt: string;
  expiresAt: string | null;
  lastUsed: string | null;
  uses: number;
}

function Request({ k, onDone }: { k: Key; onDone: () => Promise<void> }) {
  const [scopes, setScopes] = useState(k.scopes);
  const [note, setNote] = useState('');
  const { busy, act } = useAct();
  const decide = (decision: 'approve' | 'deny') =>
    act(
      async () => {
        await sure(() => api('POST', `/admin/keys/${k.id}`, { decision, note, scopes }));
        await onDone();
      },
      decision === 'approve' ? 'Approved. Its owner can collect it now.' : 'Declined.',
    );
  return (
    <article className="sub reqcard" data-key={k.id}>
      <h3>
        {k.name} <span className="dim">@{k.username}</span>
      </h3>
      <p className="small">{k.reason}</p>
      <fieldset className="scopes">
        <legend className="label">Allow</legend>
        {k.scopes.map((s) => (
          <label key={s} className="scope">
            <input
              type="checkbox"
              checked={scopes.includes(s)}
              onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))}
            />
            <span>
              <b>{SCOPES[s]?.title ?? s}</b> <span className="dim">{SCOPES[s]?.sub}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <label className="label" htmlFor={`note-${k.id}`}>
        Note to @{k.username} (optional)
      </label>
      <input
        className="field"
        id={`note-${k.id}`}
        value={note}
        maxLength={500}
        autoComplete="off"
        onChange={(e) => setNote(e.target.value)}
      />
      <div className="row" style={{ marginTop: 10 }}>
        <button
          className="btn pri sm"
          disabled={busy || !scopes.length}
          onClick={() => void decide('approve')}
        >
          Approve
        </button>
        <button className="btn sm" disabled={busy} onClick={() => void decide('deny')}>
          Decline
        </button>
        <span className="tiny dim">asked {when(k.requestedAt)}</span>
      </div>
    </article>
  );
}

export function Keys() {
  const { data, err, load } = useList<{ keys: Key[] }>('/admin/keys');
  const { act } = useAct();
  const keys = data?.keys ?? [];
  const waiting = keys.filter((k) => k.status === 'pending');
  const rest = keys.filter((k) => k.status !== 'pending');
  return (
    <>
      <Card title="Waiting for you" extra={<span className="pill warn">{waiting.length}</span>}>
        <Err text={err} />
        {data && !waiting.length && <p className="small dim">No requests are waiting.</p>}
        {waiting.map((k) => (
          <Request key={k.id} k={k} onDone={load} />
        ))}
      </Card>
      <Card title="All keys">
        {data && !rest.length && <p className="small dim">No keys yet.</p>}
        <div className="tablewrap" hidden={!rest.length} tabIndex={0} role="region" aria-label="All API keys">
          <table>
            <thead>
              <tr>
                <th scope="col">Key</th>
                <th scope="col">Owner</th>
                <th scope="col">May</th>
                <th scope="col">Status</th>
                <th scope="col">Used</th>
                <th scope="col">
                  <span className="sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rest.map((k) => (
                <tr key={k.id} data-key={k.id}>
                  <th scope="row">{k.name}</th>
                  <td>@{k.username}</td>
                  <td>{k.scopes.map((s) => SCOPES[s]?.title ?? s).join(', ')}</td>
                  <td>
                    {k.status}
                    {k.expiresAt && k.status === 'active' ? `, until ${day(k.expiresAt)}` : ''}
                  </td>
                  <td>
                    {many(k.uses, 'time')}
                    {k.lastUsed ? `, ${when(k.lastUsed)}` : ''}
                  </td>
                  <td>
                    {['approved', 'active'].includes(k.status) && (
                      <HoldButton
                        className="btn sm danger"
                        label={`Revoke ${k.name}`}
                        onHeld={() =>
                          void act(async () => {
                            await sure(() => api('POST', `/admin/keys/${k.id}`, { decision: 'revoke' }));
                            await load();
                          }, 'Revoked. It stopped working at once.')
                        }
                      >
                        Revoke
                      </HoldButton>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}

// ---------------------------------------------------------------- users

interface User {
  id: string;
  username: string;
  createdOn: string;
  admin: boolean;
  suspended: boolean;
  twoFactor: boolean;
  patchwork: boolean;
  lastSeen: string | null;
  vaultBytes: number;
  shareBytes: number;
}

function UserRow({ u, onDone }: { u: User; onDone: () => Promise<void> }) {
  const me = useAccount((s) => s.account!.id);
  const { act } = useAct();
  const [open, setOpen] = useState(false);
  const run = (action: string, ok: string) =>
    void act(async () => {
      await sure(() => api('POST', `/admin/users/${u.id}`, { action }));
      await onDone();
    }, ok);
  const hold = (action: string, text: string, ok: string, danger = false) => (
    <HoldButton
      className={`btn sm ${danger ? 'danger' : 'ghost'}`}
      label={`${text} @${u.username}`}
      ms={danger ? 2500 : 1500}
      onHeld={() => run(action, ok)}
    >
      {text}
    </HoldButton>
  );
  return (
    <li className="sub reqcard" data-user={u.username}>
      <div className="row between wrap">
        <div>
          <b>@{u.username}</b> {u.admin && <span className="pill vio">admin</span>}{' '}
          {u.suspended && <span className="pill bad">suspended</span>}{' '}
          {u.twoFactor && <span className="pill ok">2FA</span>}{' '}
          {u.patchwork && <span className="pill">Patchwork</span>}
          <div className="tiny dim">
            Since {u.createdOn} · seen {when(u.lastSeen)} · vault {fmtBytes(u.vaultBytes)} · shares{' '}
            {fmtBytes(u.shareBytes)}
          </div>
        </div>
        {u.id === me ? (
          <span className="pill">you</span>
        ) : (
          <button className="btn sm" aria-expanded={open} onClick={() => setOpen(!open)}>
            Manage<span className="sr"> @{u.username}</span>
          </button>
        )}
      </div>
      {open && (
        <div className="row wrap" style={{ marginTop: 10 }}>
          {u.suspended
            ? hold('restore', 'Restore', 'Restored.')
            : hold('suspend', 'Suspend', 'Suspended and signed out everywhere.')}
          {hold('sign_out', 'Sign out everywhere', 'Signed out everywhere.')}
          {u.twoFactor && hold('2fa_off', 'Turn off 2FA', 'Two-factor sign-in is off for that account.')}
          {u.admin
            ? hold('remove_admin', 'Remove admin', 'No longer an admin.')
            : hold('make_admin', 'Make admin', 'Now an admin.')}
          {hold('delete', 'Delete account', 'The account was deleted.', true)}
        </div>
      )}
    </li>
  );
}

export function Users() {
  const [q, setQ] = useState('');
  const [page, setPage] = useState(0);
  const { data, err, load } = useList<{ more: boolean; users: User[] }>(
    `/admin/users?${new URLSearchParams({ q, page: String(page) })}`,
  );
  return (
    <Card title="Users">
      <Search
        label="Find by username"
        value={q}
        onChange={(v) => {
          setQ(v);
          setPage(0);
        }}
      />
      <Err text={err} />
      {data && !data.users.length && <p className="small dim">Nobody by that name.</p>}
      <ul className="plain" id="userList">
        {data?.users.map((u) => (
          <UserRow key={u.id} u={u} onDone={load} />
        ))}
      </ul>
      <Pages page={page} more={!!data?.more} onPage={setPage} />
    </Card>
  );
}

// ---------------------------------------------------------------- shares

interface Share {
  id: string;
  username: string;
  bytes: number;
  createdAt: string;
  expiresAt: string;
  maxDownloads: number | null;
  downloads: number;
}

export function Shares() {
  const [q, setQ] = useState('');
  const [page, setPage] = useState(0);
  const { data, err, load } = useList<{ more: boolean; shares: Share[] }>(
    `/admin/shares?${new URLSearchParams({ q, page: String(page) })}`,
  );
  const { act } = useAct();
  return (
    <Card title="PacShares on the server">
      <Search
        label="Find by sender"
        value={q}
        onChange={(v) => {
          setQ(v);
          setPage(0);
        }}
      />
      <Err text={err} />
      {data && !data.shares.length && <p className="small dim">No shares are up.</p>}
      <div
        className="tablewrap"
        hidden={!data?.shares.length}
        tabIndex={0}
        role="region"
        aria-label="PacShares"
      >
        <table>
          <thead>
            <tr>
              <th scope="col">Share</th>
              <th scope="col">Sender</th>
              <th scope="col">Size</th>
              <th scope="col">Downloads</th>
              <th scope="col">Ends</th>
              <th scope="col">
                <span className="sr">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {data?.shares.map((s) => (
              <tr key={s.id}>
                <th scope="row">{s.id.slice(0, 6)}…</th>
                <td>@{s.username}</td>
                <td>{fmtBytes(s.bytes)}</td>
                <td>
                  {s.downloads}
                  {s.maxDownloads ? ` of ${s.maxDownloads}` : ''}
                </td>
                <td>{day(s.expiresAt)}</td>
                <td>
                  <HoldButton
                    className="btn sm danger"
                    label={`End the share from @${s.username}`}
                    onHeld={() =>
                      void act(async () => {
                        await sure(() => api('DELETE', `/admin/shares/${s.id}`));
                        await load();
                      }, 'Ended, and its file was deleted.')
                    }
                  >
                    End
                  </HoldButton>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pages page={page} more={!!data?.more} onPage={setPage} />
    </Card>
  );
}

// ---------------------------------------------------------------- audit

export function Audit() {
  const [page, setPage] = useState(0);
  const { data, err } = useList<{
    more: boolean;
    events: { at: string; actor: string; action: string; subject: string }[];
  }>(`/admin/audit?page=${page}`);
  return (
    <Card title="Audit log">
      <Err text={err} />
      {data && !data.events.length && <p className="small dim">Nothing has happened yet.</p>}
      <div
        className="tablewrap"
        hidden={!data?.events.length}
        tabIndex={0}
        role="region"
        aria-label="Audit log"
      >
        <table>
          <thead>
            <tr>
              <th scope="col">When</th>
              <th scope="col">Who</th>
              <th scope="col">What</th>
              <th scope="col">On</th>
            </tr>
          </thead>
          <tbody>
            {data?.events.map((e, i) => (
              <tr key={`${e.at}/${i}`}>
                <td>{new Date(e.at).toLocaleString()}</td>
                <td>{e.actor}</td>
                <td>{e.action}</td>
                <td>{e.subject}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pages page={page} more={!!data?.more} onPage={setPage} />
    </Card>
  );
}
