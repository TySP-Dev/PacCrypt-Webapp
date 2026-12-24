import { useState } from 'react';
import { useProfile } from '../../account/profile';
import { describeError } from '../../crypto/rpc';
import { toast } from '../../state/toasts';
import { crypto } from '../../crypto/client';
import { rsaItems, saveKeyToVault } from './Keys';

/** "From vault" / "Save to vault" next to Import PEM in the Encrypt tool. */
export function EncryptKeyActions({ current, use }: { current: number | null; use: (h: number) => void }) {
  const vault = useProfile((s) => s.items.vault);
  const keys = rsaItems(vault);
  const [saved, setSaved] = useState<number | null>(null);
  return (
    <>
      {keys.length > 0 && (
        <select
          className="field"
          aria-label="Use a key from the vault"
          value=""
          style={{ width: 'auto' }}
          onChange={(e) => {
            const id = e.target.value;
            if (id)
              void crypto
                .vaultRsaOpen(id)
                .then(use, (err: unknown) => toast(describeError(err), { kind: 'error' }));
          }}
        >
          <option value="">From vault…</option>
          {keys.map((k) => (
            <option key={k.id} value={k.id}>
              {String(k.name)}
            </option>
          ))}
        </select>
      )}
      {current !== null && saved !== current && (
        <button
          className="btn sm"
          onClick={() =>
            void saveKeyToVault(current, `RSA key ${new Date().toISOString().slice(0, 10)}`).then(
              () => {
                setSaved(current);
                toast('Key saved in your vault.', { kind: 'ok' });
              },
              (err: unknown) => toast(describeError(err), { kind: 'error' }),
            )
          }
        >
          Save to vault
        </button>
      )}
    </>
  );
}
