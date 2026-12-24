import { useState } from 'react';
import { PixelText } from '../../theme/PixelText';
import { Icon } from '../../app/Sprite';
import { useNav } from '../../state/nav';
import { Authenticator } from './Authenticator';
import { Logins } from './Logins';
import { Notes } from './Notes';
import { Keys } from './Keys';

const PANES = [
  ['codes', 'Authenticator'],
  ['logins', 'Logins'],
  ['notes', 'Notes'],
  ['keys', 'Keys'],
] as const;

export default function VaultTab() {
  const pane = useNav((s) => s.pane) ?? 'codes';
  const go = useNav((s) => s.go);
  const [q, setQ] = useState('');
  const query = q.trim().toLowerCase();
  return (
    <section className="sec on" id="s-vault">
      <div className="sechead">
        <h2>
          <PixelText text="VAULT" px={5} />
        </h2>
        <p>Codes, logins, notes and keys. Patchwork only ever stores ciphertext.</p>
      </div>
      <div className="search">
        <Icon id="search" small />
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search your vault"
          aria-label="Search vault"
          id="vaultSearch"
        />
      </div>
      <div className="seg" id="vseg" role="tablist" style={{ marginBottom: 14 }}>
        {PANES.map(([id, label]) => (
          <button
            key={id}
            role="tab"
            aria-selected={pane === id}
            className={pane === id ? 'on' : ''}
            data-pane={id}
            onClick={() => go('vault', null, id)}
          >
            {label}
          </button>
        ))}
      </div>
      <div className="vpane" role="tabpanel">
        {pane === 'codes' && <Authenticator q={query} />}
        {pane === 'logins' && <Logins q={query} />}
        {pane === 'notes' && <Notes q={query} />}
        {pane === 'keys' && <Keys q={query} />}
      </div>
    </section>
  );
}
