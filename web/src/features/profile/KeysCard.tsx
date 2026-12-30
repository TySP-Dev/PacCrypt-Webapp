/** API keys for other services: ask, wait for an admin, collect the key once, revoke. */
import { useCallback, useEffect, useState } from 'react';
import { HoldButton } from '../../components/HoldButton';
import { SetRow } from '../../components/SetRow';
import { ValueRow } from '../../components/SecretRow';
import { ago } from '../../app/download';
import { api } from '../../net/api';
import { useAccount } from '../../account/native';
import { sure } from '../../account/Sure';
import { useAct } from './useAct';

export const SCOPES: Record<string, { title: string; sub: string }> = {
  encrypt: { title: 'Encrypt', sub: 'Text and files, on the server' },
  decrypt: { title: 'Decrypt', sub: 'Text and files, on the server' },
  'pacshare:write': { title: 'Send PacShares', sub: 'Create and end shares' },
  'pacshare:read': { title: 'Open PacShares', sub: 'List yours and open any you have the passwords for' },
  'vault:read': { title: 'Read my vault', sub: 'Encrypted sections only' },
  'vault:write': { title: 'Write my vault', sub: 'Encrypted sections only' },
};

interface Key {
  id: string;
  name: string;
  scopes: string[];
  status: 'pending' | 'approved' | 'active' | 'denied' | 'revoked' | 'expired';
  note: string | null;
  requestedAt: string;
  expiresAt: string | null;
  lastUsed: string | null;
  uses: number;
}

const STATUS: Record<Key['status'], string> = {
  pending: 'Waiting for an admin',
  approved: 'Approved. Collect it now',
  active: 'Active',
  denied: 'Not approved',
  revoked: 'Revoked',
  expired: 'Expired',
};

function RequestForm({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [scopes, setScopes] = useState<string[]>([]);
  const { busy, act } = useAct();
  const send = () =>
    act(async () => {
      if (!name.trim() || !reason.trim()) throw new Error('Fill in the name and what it is for.');
      if (!scopes.length) throw new Error('Choose at least one thing the key may do.');
      await sure(() => api('POST', '/keys', { name: name.trim(), reason: reason.trim(), scopes }));
      onDone();
    }, 'Sent. An admin has to approve it before you get a key.');
  return (
    <div className="sub inline" id="keyForm">
      <label className="label" htmlFor="keyName">
        Name
      </label>
      <input
        className="field"
        id="keyName"
        value={name}
        maxLength={60}
        autoComplete="off"
        onChange={(e) => setName(e.target.value)}
      />
      <label className="label" htmlFor="keyReason" style={{ marginTop: 10 }}>
        What is it for? The admin reads this (at least 10 characters)
      </label>
      <textarea
        className="field"
        id="keyReason"
        value={reason}
        maxLength={500}
        rows={3}
        onChange={(e) => setReason(e.target.value)}
      />
      <fieldset className="scopes">
        <legend className="label">The key may</legend>
        {Object.entries(SCOPES).map(([id, s]) => (
          <label key={id} className="scope">
            <input
              type="checkbox"
              value={id}
              checked={scopes.includes(id)}
              onChange={(e) => setScopes(e.target.checked ? [...scopes, id] : scopes.filter((x) => x !== id))}
            />
            <span>
              <b>{s.title}</b> <span className="dim">{s.sub}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <p className="tiny dim">
        Encrypt and decrypt through a key happen on the server: it sees the text, file and password while it
        works, and keeps none of them. PacCrypt itself never does that.
      </p>
      <button className="btn pri sm" id="keySend" disabled={busy} onClick={() => void send()}>
        Request the key
      </button>
    </div>
  );
}

export function KeysCard() {
  const open = useAccount((s) => !!s.config?.apiRequests);
  const [keys, setKeys] = useState<Key[]>([]);
  const [form, setForm] = useState(false);
  const [made, setMade] = useState<string | null>(null);
  const { busy, act } = useAct();
  const load = useCallback(
    () =>
      api<{ keys: Key[] }>('GET', '/keys').then(
        (r) => setKeys(r.keys),
        () => undefined,
      ),
    [],
  );
  useEffect(() => {
    void load();
  }, [load]);
  return (
    <div className="glass card" id="keysCard">
      <div className="hdr">
        <h3>API keys</h3>
        {open && (
          <button className="btn sm" id="keyNew" aria-expanded={form} onClick={() => setForm(!form)}>
            {form ? 'Close' : 'Request a key'}
          </button>
        )}
      </div>
      <p className="tiny dim">
        For services that use PacCrypt. PacCrypt&apos;s own apps and extension don&apos;t need one.
        {!open && ' This server isn’t taking new requests at the moment.'}
      </p>
      {form && (
        <RequestForm
          onDone={() => {
            setForm(false);
            void load();
          }}
        />
      )}
      {made && (
        <div className="sub inline" role="status">
          <p className="small">
            <b>Copy your key now.</b> It isn&apos;t shown again.
          </p>
          <ValueRow id="keyValue" label="API key" value={made} copied="API key copied" wide />
          <button className="btn ghost sm" onClick={() => setMade(null)}>
            I saved it
          </button>
        </div>
      )}
      {keys.map((k) => (
        <SetRow
          key={k.id}
          icon="key"
          title={k.name}
          sub={`${STATUS[k.status]}${k.note ? `: ${k.note}` : ''} · ${k.scopes.map((s) => SCOPES[s]?.title ?? s).join(', ')}${
            k.status === 'active'
              ? ` · used ${k.uses} ${k.uses === 1 ? 'time' : 'times'}${k.lastUsed ? `, last ${ago(Date.parse(k.lastUsed))}` : ''}`
              : ''
          }`}
        >
          {k.status === 'approved' && (
            <button
              className="btn pri sm"
              data-claim
              disabled={busy}
              onClick={() =>
                void act(async () => {
                  setMade((await sure(() => api<{ key: string }>('POST', `/keys/${k.id}/claim`))).key);
                  await load();
                })
              }
            >
              Collect key
            </button>
          )}
          {['pending', 'approved', 'active'].includes(k.status) && (
            <HoldButton
              className="btn sm ghost"
              label={`${k.status === 'pending' ? 'Cancel' : 'Revoke'} ${k.name}`}
              onHeld={() =>
                void act(async () => {
                  await api('DELETE', `/keys/${k.id}`);
                  await load();
                }, 'That key no longer works.')
              }
            >
              {k.status === 'pending' ? 'Cancel' : 'Revoke'}
            </HoldButton>
          )}
        </SetRow>
      ))}
    </div>
  );
}
