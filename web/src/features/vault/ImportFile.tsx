import { useEffect, useState } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { ImportFound } from '../../crypto/types';
import { logActivity, saveImport } from '../../account/profile';
import { pickFile } from '../../app/download';
import { unlock as unlockAchievement } from '../../app/rewards';
import { Pix } from '../../components/Pix';

const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function what(f: ImportFound) {
  return [
    f.logins.length && count(f.logins.length, 'login'),
    f.codes.length && count(f.codes.length, '2FA code'),
  ]
    .filter(Boolean)
    .join(' and ');
}

/** Things the player should know before throwing the file away. */
function Skipped({ f }: { f: ImportFound }) {
  return (
    <>
      {f.duplicates > 0 && (
        <p className="tiny dim">Skipping {count(f.duplicates, 'entry', 'entries')} you already have.</p>
      )}
      {f.other > 0 && (
        <p className="tiny dim">
          Skipping {count(f.other, 'other item')}, such as cards, notes and empty entries.
        </p>
      )}
      {f.failed.length > 0 && (
        <p className="tiny warn" id="importFailed">
          2FA codes that couldn&apos;t be read, so add them yourself: {f.failed.join(', ')}
        </p>
      )}
      {f.shortened.length > 0 && (
        <p className="tiny warn">Notes too long to keep whole: {f.shortened.join(', ')}</p>
      )}
    </>
  );
}

/**
 * Imports another password manager's export. The file is read inside WASM, which keeps the
 * passwords and secrets there; this only ever sees names, and nothing is saved until Import.
 */
export function ImportFile({ onDone }: { onDone: () => void }) {
  const [found, setFound] = useState<ImportFound | null>(null);
  const [done, setDone] = useState<{ text: string; saved: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      void crypto.vaultImportCancel().catch(() => undefined);
    };
  }, []);

  const run = async (fn: () => Promise<void>) => {
    setErr(null);
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setFound(null);
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };
  const choose = async () => {
    const f = await pickFile('.csv,.json,.txt,.2fas,text/csv,application/json,text/plain');
    if (f) await run(async () => setFound(await crypto.vaultImportRead(f)));
  };
  const save = (f: ImportFound) =>
    run(async () => {
      const saved = await saveImport();
      if (f.codes.length) void unlockAchievement('first-totp');
      logActivity('vault', `Imported ${what(f)}`);
      setDone({ text: `Imported ${what(f)}.`, saved });
    });

  const names = found
    ? [
        ...found.logins.map((x) => ({ ...x, icon: 'key' as const })),
        ...found.codes.map((x) => ({ ...x, icon: 'clock' as const })),
      ]
    : [];
  return (
    <div className="sub importer" id="importer">
      <b>Import from another app</b>
      {done ? (
        <>
          <p className="small status ok" role="status">
            {done.text}
          </p>
          <p className="small dim">
            {done.saved
              ? 'Now delete the file you imported. Anyone who opens it can read your passwords.'
              : "It isn't saved yet. Keep the file until the status says Synced, then delete it: anyone who opens it can read your passwords."}
          </p>
          <div className="row">
            <button className="btn pri sm" onClick={onDone}>
              Done
            </button>
          </div>
        </>
      ) : found ? (
        <>
          <p className="small" role="status">
            {names.length ? `Found ${what(found)}.` : 'Nothing new to import.'}
          </p>
          {names.length > 0 && (
            <ul className="found" tabIndex={0} aria-label="What will be imported">
              {names.slice(0, 200).map((x, i) => (
                <li key={i}>
                  <Pix id={x.icon} />
                  <span>{x.name}</span>
                  <span className="dim">{x.user}</span>
                </li>
              ))}
              {names.length > 200 && <li className="dim">and {names.length - 200} more</li>}
            </ul>
          )}
          <Skipped f={found} />
          <div className="row">
            {names.length > 0 && (
              <button className="btn pri sm" id="importSave" disabled={busy} onClick={() => void save(found)}>
                {busy ? 'Importing…' : `Import ${names.length}`}
              </button>
            )}
            <button className="btn ghost sm" disabled={busy} onClick={onDone}>
              {names.length ? 'Cancel' : 'Close'}
            </button>
          </div>
        </>
      ) : (
        <>
          <p className="small dim">
            In your old app, export your passwords as CSV, then choose that file here. It is read on this
            device and never uploaded.
          </p>
          <p className="tiny dim">
            Works with Bitwarden, 1Password, LastPass, KeePass, Dashlane, NordPass, Proton Pass, Apple
            Passwords and browsers. For 2FA codes, unencrypted exports from Aegis, 2FAS, Ente, andOTP and
            Raivo work too.
          </p>
          <div className="row">
            <button className="btn pri sm" id="importChoose" disabled={busy} onClick={() => void choose()}>
              {busy ? 'Reading…' : 'Choose a file'}
            </button>
            <button className="btn ghost sm" onClick={onDone}>
              Cancel
            </button>
          </div>
        </>
      )}
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
    </div>
  );
}
