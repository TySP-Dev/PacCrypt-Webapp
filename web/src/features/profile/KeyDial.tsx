import { Fragment } from 'react';
import { Pix } from '../../components/Pix';
import type { PixName } from '../../components/pix-art';

type Node = [name: string, icon: PixName, color: string];

const KEYS: Node[] = [
  ['Account key', 'user', 'var(--yellow)'],
  ['Passphrase', 'digits', 'var(--magenta)'],
  ['Data key', 'key', 'var(--cyan)'],
];
const STEPS: [...Node, note: string][] = [
  ['Master key', 'lock', 'var(--yellow)', 'Argon2id'],
  ['Data key', 'key', 'var(--cyan)', 'random'],
  ['Your data', 'files', 'var(--green)', 'encrypted'],
];

const at = (i: number, n: number, color?: string) =>
  ({ '--at': `${(i * 100) / n}%`, '--turn': `${(i * 360) / n}deg`, '--c': color }) as React.CSSProperties;

function Step({ name, icon, color, note }: { name: string; icon: PixName; color: string; note: string }) {
  return (
    <span className="kstep" style={{ '--c': color } as React.CSSProperties}>
      <Pix id={icon} size={24} />
      <b>{name}</b>
      <small>{note}</small>
    </span>
  );
}

/** How the profile is locked: two secrets make the master key, which opens the data key, which opens each section. */
export function KeyDial({ sections }: { sections: { name: string; icon: PixName }[] }) {
  return (
    <>
      <div
        className="orbit"
        data-rui="OrbitRings"
        role="img"
        aria-label={`Key hierarchy: the account key and passphrase make the master key, which locks the data key, which locks each section: ${sections.map((s) => s.name).join(', ')}`}
      >
        <div className="oring r2">
          {sections.map((s, i) => (
            <i key={s.name} className="ray" style={at(i, sections.length)} />
          ))}
        </div>
        <div className="oring r1">
          {KEYS.map(([n, , c], i) => (
            <i key={n} className={`ray${n === 'Data key' ? '' : ' in'}`} style={at(i, KEYS.length, c)} />
          ))}
        </div>
        {KEYS.map(([n, icon, c], i) => (
          <span key={n} className="onode k" style={at(i, KEYS.length, c)}>
            <Pix id={icon} />
          </span>
        ))}
        {sections.map((s, i) => (
          <span key={s.name} className="onode s" style={at(i, sections.length)}>
            <Pix id={s.icon} />
            <b>{s.name}</b>
          </span>
        ))}
        <div className="core">
          <Pix id="lock" size={24} />
          <span>MASTER</span>
          <span>KEY</span>
        </div>
      </div>
      <div className="keymap">
        <div className="kgroup">
          <Step name="Account key" icon="user" color="var(--yellow)" note="private save" />
          <em>+</em>
          <Step name="Passphrase" icon="digits" color="var(--magenta)" note="only you" />
        </div>
        <em className="kdown">
          <Pix id="right" />
        </em>
        <div className="kgroup">
          {STEPS.map(([name, icon, color, note], i) => (
            <Fragment key={name}>
              {i > 0 && (
                <em>
                  <Pix id="right" />
                </em>
              )}
              <Step name={name} icon={icon} color={color} note={note} />
            </Fragment>
          ))}
        </div>
      </div>
    </>
  );
}
