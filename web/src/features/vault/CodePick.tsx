import { useState } from 'react';
import type { Item } from '../../account/profile';
import { Pix } from '../../components/Pix';
import { colorFor } from './codes';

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
  const list = !open && chosen ? [chosen] : [...codes].sort((a, b) => +(b.id === match) - +(a.id === match));
  const show = (v: boolean) => {
    setTouched(true);
    setOpen(v);
  };
  return (
    <div id="shareCodeId">
      <span className="label">{open ? 'Choose a 2FA code' : '2FA code'}</span>
      <div className="friendlist" role="group" aria-label="Which 2FA code">
        {list.map((c, i) => {
          const name = String(c.issuer || c.label || 'Account');
          const on = c.id === picked;
          return (
            <div key={`${open}/${c.id}`} className={`friend${on ? ' on' : ''}`} data-code={name}>
              <button
                className="pick"
                aria-pressed={on}
                autoFocus={touched && i === 0}
                onClick={() => {
                  if (open) onPick(c.id);
                  show(!open && codes.length > 1);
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
