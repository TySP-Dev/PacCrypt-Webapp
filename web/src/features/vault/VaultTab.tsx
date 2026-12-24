import { useState, type ReactNode } from 'react';
import { useProfile, type Item } from '../../account/profile';
import { PixelText } from '../../theme/PixelText';
import { Icon } from '../../app/Sprite';
import { Pix } from '../../components/Pix';
import { useNav } from '../../state/nav';
import { Authenticator, CodeRow } from './Authenticator';
import { LoginRow, Logins } from './Logins';
import { NoteCard, Notes } from './Notes';
import { Keys } from './Keys';
import { Wifi, WifiRow } from './Wifi';
import { openNext } from './open';
import { searchVault } from './search';

const PANES = [
  ['codes', 'Codes'],
  ['logins', 'Logins'],
  ['wifi', 'Wi-Fi'],
  ['notes', 'Notes'],
  ['keys', 'Keys'],
] as const;
type Pane = (typeof PANES)[number][0];

function Results({ query, onOpen }: { query: string; onOpen: (pane: Pane, id?: string) => void }) {
  const vault = useProfile((s) => s.items.vault);
  const notes = useProfile((s) => s.items.notes);
  const found = searchVault(query, vault, notes);
  const total = Object.values(found).reduce((n, list: Item[]) => n + list.length, 0);
  const group = (title: string, list: Item[], children: ReactNode) =>
    list.length > 0 && (
      <>
        <div className="label" data-group={title}>
          {title} · {list.length}
        </div>
        {children}
      </>
    );
  return (
    <div className="glass card" id="vaultResults">
      <div className="hdr">
        <h3>Search results</h3>
        <span className="small dim" role="status">
          {total ? `${total} found` : 'Nothing found'}
        </span>
      </div>
      {!total && (
        <p className="small dim">Nothing in your codes, logins, Wi-Fi, notes or keys matches “{query}”.</p>
      )}
      {group(
        'Codes',
        found.codes,
        <div className="totps" id="totp">
          {found.codes.map((it) => (
            <CodeRow key={it.id} it={it} />
          ))}
        </div>,
      )}
      {group(
        'Logins',
        found.logins,
        <ul className="list" id="logins">
          {found.logins.map((it) => (
            <LoginRow key={it.id} it={it} onEdit={() => onOpen('logins', it.id)} />
          ))}
        </ul>,
      )}
      {group(
        'Wi-Fi',
        found.wifi,
        <ul className="list" id="wifi">
          {found.wifi.map((it) => (
            <WifiRow key={it.id} it={it} onEdit={() => onOpen('wifi', it.id)} />
          ))}
        </ul>,
      )}
      {group(
        'Notes',
        found.notes,
        <div className="notes" id="notes">
          {found.notes.map((it) => (
            <NoteCard key={it.id} n={it} onOpen={() => onOpen('notes', it.id)} />
          ))}
        </div>,
      )}
      {group(
        'Keys',
        found.keys,
        <ul className="list" id="keys">
          {found.keys.map((it) => (
            <li key={it.id}>
              <span className="ic">
                <Pix id="key" size={24} />
              </span>
              <div className="grow">
                <div className="n">{String(it.name)}</div>
                <div className="u">{Number(it.bits)} bits</div>
              </div>
              <button className="btn sm ghost" onClick={() => onOpen('keys')}>
                Open
              </button>
            </li>
          ))}
        </ul>,
      )}
    </div>
  );
}

export default function VaultTab() {
  const pane = useNav((s) => s.pane) ?? 'codes';
  const go = useNav((s) => s.go);
  const [q, setQ] = useState('');
  const query = q.trim();
  const show = (p: Pane, id?: string) => {
    if (id) openNext(id);
    setQ('');
    go('vault', null, p);
  };
  return (
    <section className="sec on" id="s-vault">
      <div className="sechead">
        <h2>
          <PixelText text="VAULT" px={5} />
        </h2>
        <p>Your codes, logins, Wi-Fi, notes and keys. Only you can read them.</p>
      </div>
      <div className="search">
        <Icon id="search" small />
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search your whole vault"
          aria-label="Search vault"
          id="vaultSearch"
        />
      </div>
      <div className="seg" id="vseg" role="tablist" style={{ marginBottom: 14 }}>
        {PANES.map(([id, label]) => {
          const on = !query && pane === id;
          return (
            <button
              key={id}
              role="tab"
              aria-selected={on}
              className={on ? 'on' : ''}
              data-pane={id}
              onClick={() => show(id)}
            >
              {label}
            </button>
          );
        })}
      </div>
      {query ? (
        <Results query={query} onOpen={show} />
      ) : (
        <div className="vpane" role="tabpanel">
          {pane === 'codes' && <Authenticator />}
          {pane === 'logins' && <Logins />}
          {pane === 'wifi' && <Wifi />}
          {pane === 'notes' && <Notes />}
          {pane === 'keys' && <Keys />}
        </div>
      )}
    </section>
  );
}
