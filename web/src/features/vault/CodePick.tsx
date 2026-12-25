import { useState } from 'react';
import type { Item } from '../../account/profile';
import { Icon } from '../../app/Sprite';
import { Pix } from '../../components/Pix';
import { colorFor } from './codes';

/** One card and the gap below it, and how much of the list shows at once: the cut-off card says there is more. */
const ROW = 60;
const SHOWN = 4.5;

/** Picks one saved 2FA code, on the same cards as friends. Once chosen, only that one stays. */
export function CodePick({
  codes,
  match,
  picked,
  onPick,
}: {
  codes: Item[];
  /** The code that seems to belong to the login, or ''. It comes first. */
  match: string;
  picked: string;
  onPick: (id: string) => void;
}) {
  const chosen = codes.find((c) => c.id === picked);
  const [open, setOpen] = useState(!chosen);
  // After the player's own choice, the focus follows to what took its place.
  const [touched, setTouched] = useState(false);
  const [q, setQ] = useState('');
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const list =
    !open && chosen
      ? [chosen]
      : codes
          .filter((c) => {
            const text = `${String(c.issuer ?? '')} ${String(c.label ?? '')}`.toLowerCase();
            return words.every((w) => text.includes(w));
          })
          .sort((a, b) => +(b.id === match) - +(a.id === match));
  const pick = (id: string) => {
    onPick(id);
    show(false);
  };
  const show = (v: boolean) => {
    setQ('');
    setTouched(true);
    setOpen(v);
  };
  return (
    <div id="shareCodeId">
      <span className="label">{open ? 'Choose a 2FA code' : '2FA code'}</span>
      {open && codes.length > 1 && (
        <div className="search">
          <Icon id="search" small />
          <input
            id="codeSearch"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key !== 'Enter' || !words.length || !list[0]) return;
              // Or this same key press would also press the card that takes the focus.
              e.preventDefault();
              pick(list[0].id);
            }}
            placeholder="Search 2FA codes"
            aria-label="Search 2FA codes"
            autoComplete="off"
            spellCheck={false}
          />
        </div>
      )}
      <div
        className="friendlist"
        role="group"
        aria-label="Which 2FA code"
        // One height while searching, so nothing below moves as the list gets shorter.
        style={open ? { height: Math.min(codes.length, SHOWN) * ROW - 8 } : undefined}
      >
        {list.length === 0 && (
          <div className="small dim" role="status">
            No 2FA codes match your search.
          </div>
        )}
        {list.map((c, i) => {
          const name = String(c.issuer || c.label || 'Account');
          const on = c.id === picked;
          return (
            <div key={`${open}/${c.id}`} className={`friend${on ? ' on' : ''}`} data-code={name}>
              <button
                className="pick"
                aria-pressed={on}
                autoFocus={touched && !q && i === 0}
                onClick={() => {
                  if (open) pick(c.id);
                  else if (codes.length > 1) show(true);
                }}
              >
                <span className="ic" aria-hidden="true" style={{ background: colorFor(c.id) }}>
                  {name[0]}
                </span>
                <span className="who">
                  <span>{name}</span>
                  <small className={c.id === match ? 'v' : ''}>
                    {[c.issuer && c.label, c.id === match && 'matches login'].filter(Boolean).join(' · ') ||
                      '2FA code'}
                  </small>
                </span>
              </button>
              {on && (open || codes.length === 1) && (
                <span className="okmark">
                  <Pix id="check" />
                </span>
              )}
              {!open && codes.length > 1 && (
                <button className="btn sm ghost" onClick={() => show(true)}>
                  Change
                </button>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
