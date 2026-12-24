import { EmptyState } from '../../components/EmptyState';
import { HoldButton } from '../../components/HoldButton';
import { useRef, useState } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import { deleteItem, logActivity, mutate, useProfile, type Item } from '../../account/profile';
import { copyText } from '../../app/clipboard';
import { unlock as unlockAchievement } from '../../app/rewards';
import { useNav } from '../../state/nav';
import { setEncryptKey } from './keyHandoff';
import { Pix } from '../../components/Pix';

export function rsaItems(items: Item[]) {
  return items.filter((i) => i.type === 'rsa');
}

/** Stores the key behind a handle in the vault. */
export async function saveKeyToVault(handle: number, name: string) {
  const id = await mutate('vault', () => crypto.vaultRsaSave(handle, name, Date.now()));
  logActivity('vault', `Saved RSA key ${name}`);
  void unlockAchievement('key-master');
  return id;
}

export function Keys({ q }: { q: string }) {
  const vault = useProfile((s) => s.items.vault);
  const items = rsaItems(vault).filter((i) => !q || String(i.name).toLowerCase().includes(q));
  const go = useNav((s) => s.go);
  const [busy, setBusy] = useState<string | null>(null);
  const [mode, setMode] = useState<'import' | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const pem = useRef<HTMLTextAreaElement | null>(null);
  const keyName = useRef<HTMLInputElement | null>(null);

  const generate = async () => {
    setErr(null);
    setBusy('Generating an RSA-4096 key… this takes a few seconds.');
    try {
      const h = await crypto.rsaGenerate(4096);
      await saveKeyToVault(h, `RSA-4096 ${new Date().toISOString().slice(0, 10)}`);
      void crypto.keyDrop(h);
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(null);
    }
  };

  const doImport = async () => {
    setErr(null);
    const text = pem.current?.value ?? '';
    if (pem.current) pem.current.value = '';
    try {
      const h = await crypto.rsaImport(text);
      await saveKeyToVault(h, keyName.current?.value.trim() || 'Imported key');
      void crypto.keyDrop(h);
      setMode(null);
    } catch (e) {
      setErr(describeError(e));
    }
  };

  const use = async (it: Item) => {
    const h = await crypto.vaultRsaOpen(it.id);
    setEncryptKey(h);
    go('tools', 't-text');
  };

  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Keys</h3>
        <div className="row" style={{ gap: 6 }}>
          <button className="pill" id="keyGen" disabled={!!busy} onClick={() => void generate()}>
            + Generate
          </button>
          <button className="pill" onClick={() => setMode(mode ? null : 'import')}>
            Import PEM
          </button>
        </div>
      </div>
      {busy && (
        <p className="small dim" role="status">
          {busy}
        </p>
      )}
      {mode === 'import' && (
        <div className="sub" style={{ padding: 12, marginBottom: 10 }}>
          <input ref={keyName} className="field" placeholder="Name" aria-label="Key name" />
          <textarea
            ref={pem}
            className="field"
            rows={5}
            style={{ marginTop: 8 }}
            placeholder="-----BEGIN …-----"
            aria-label="PEM to import"
            spellCheck={false}
          />
          <button className="btn pri sm" style={{ marginTop: 10 }} onClick={() => void doImport()}>
            Import
          </button>
        </div>
      )}
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
      {!items.length && !busy && (
        <EmptyState icon="key" title="No keys yet" action="+ Make a key" onAction={() => void generate()}>
          With an RSA key, people can encrypt text for you without sharing a password.
        </EmptyState>
      )}
      <ul className="list" id="keys">
        {items.map((it) => (
          <li key={it.id}>
            <span className="ic">
              <Pix id="key" size={24} />
            </span>
            <div className="grow">
              <div className="n">{String(it.name)}</div>
              <div className="u">
                {String(it.fingerprint ?? '').slice(0, 19)}… · {Number(it.bits)} bits
                {it.hasPrivate ? '' : ' · public only'}
              </div>
            </div>
            <button className="btn sm" onClick={() => void use(it)}>
              Use
            </button>
            <button
              className="btn sm ghost"
              onClick={() => void copyText(String(it.publicPem ?? ''), { label: 'Public key copied' })}
            >
              Copy public
            </button>
            <HoldButton
              className="btn sm danger"
              onHeld={() => void deleteItem('vault', it.id)}
              label={`Delete ${String(it.name)}`}
            >
              Delete
            </HoldButton>
          </li>
        ))}
      </ul>
    </div>
  );
}
