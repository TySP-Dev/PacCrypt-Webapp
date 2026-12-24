import { useEffect } from 'react';
import type { PasswordOptions } from '../../crypto/types';
import { MAX_LENGTH, MIN_LENGTH, setOptions, startGenerator, useGenerator } from './generator';

const SETS: { key: keyof PasswordOptions; label: string }[] = [
  { key: 'lower', label: 'a-z' },
  { key: 'upper', label: 'A-Z' },
  { key: 'digits', label: '0-9' },
  { key: 'symbols', label: '!@#' },
  { key: 'excludeAmbiguous', label: 'No look-alikes' },
];

/** Length and character sets. `onChange` runs after a change. */
export function GeneratorOptions({ onChange }: { onChange?: () => void }) {
  const opts = useGenerator((s) => s.opts);
  const err = useGenerator((s) => s.err);
  useEffect(() => {
    startGenerator();
  }, []);
  if (!opts) return null;
  const change = (c: Partial<PasswordOptions>) => {
    setOptions(c);
    onChange?.();
  };
  return (
    <div className="genopts">
      <div className="row between small">
        <span className="dim">Length</span>
        <b id="lenV">{opts.length}</b>
      </div>
      <input
        type="range"
        min={MIN_LENGTH}
        max={MAX_LENGTH}
        value={opts.length}
        aria-label="Length"
        onChange={(e) => change({ length: Number(e.target.value) })}
      />
      <div className="chk" style={{ marginTop: 10 }}>
        {SETS.map((s) => (
          <button
            key={s.key}
            className={opts[s.key] ? 'on' : ''}
            aria-pressed={!!opts[s.key]}
            onClick={() => change({ [s.key]: !opts[s.key] })}
          >
            {s.label}
          </button>
        ))}
      </div>
      {err && (
        <p className="status small error" role="alert">
          {err}
        </p>
      )}
    </div>
  );
}
