import { useCallback, useEffect, useState } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { PasswordOptions } from '../../crypto/types';
import { useSettings } from '../../state/settings';
import { ScrambleText } from '../../components/rui/effects';
import { copyText } from '../../app/clipboard';
import { toast } from '../../state/toasts';
import { Pix } from '../../components/Pix';

const SETS: { key: keyof PasswordOptions; label: string }[] = [
  { key: 'lower', label: 'a-z' },
  { key: 'upper', label: 'A-Z' },
  { key: 'digits', label: '0-9' },
  { key: 'symbols', label: '!@#' },
  { key: 'excludeAmbiguous', label: 'No look-alikes' },
];

/** Password generator. Generation happens in Rust (OS randomness, rejection-free uniform picks). */
export function PasswordTool({ onSave }: { onSave?: (password: string) => void }) {
  const length0 = useSettings((s) => s.settings.passwordDefaultLength);
  const [opts, setOpts] = useState<PasswordOptions>({
    length: length0,
    lower: true,
    upper: true,
    digits: true,
    symbols: true,
    excludeAmbiguous: false,
    exclude: '',
  });
  const [pw, setPw] = useState('');
  const [bits, setBits] = useState(0);
  const [err, setErr] = useState('');

  const gen = useCallback(async (o: PasswordOptions) => {
    try {
      const [p, b] = await Promise.all([crypto.passwordGenerate(o), crypto.passwordEntropy(o)]);
      setPw(p);
      setBits(Math.round(b));
      setErr('');
    } catch (e) {
      setErr(describeError(e));
    }
  }, []);

  useEffect(() => {
    void gen(opts);
  }, [opts, gen]);

  const lvl = bits >= 100 ? 4 : bits >= 70 ? 3 : bits >= 45 ? 2 : 1;
  return (
    <div className="glass card m" id="t-pass">
      <div className="hdr">
        <h3 style={{ color: 'var(--magenta)' }}>Password generator</h3>
        <span className="pill vio" id="pwBits">
          ~ {bits} bits
        </span>
      </div>
      <ScrambleText id="pwOut" className="pw" text={pw || '········'} duration={550} />
      <div className="strength" role="img" aria-label={`Strength ${lvl} of 4`}>
        {[0, 1, 2, 3].map((k) => (
          <i key={k} className={k < lvl ? 'f' : ''} />
        ))}
      </div>
      <div className="row between small" style={{ marginTop: 12 }}>
        <span className="dim">Length</span>
        <b id="lenV">{opts.length}</b>
      </div>
      <input
        type="range"
        min={8}
        max={64}
        value={opts.length}
        aria-label="Length"
        onChange={(e) => setOpts({ ...opts, length: Number(e.target.value) })}
      />
      <div className="chk" style={{ marginTop: 10 }}>
        {SETS.map((s) => (
          <button
            key={s.key}
            className={opts[s.key] ? 'on' : ''}
            aria-pressed={!!opts[s.key]}
            onClick={() => setOpts({ ...opts, [s.key]: !opts[s.key] })}
          >
            {s.label}
          </button>
        ))}
      </div>
      {err && <p className="status small error">{err}</p>}
      <div className="row wrap" style={{ marginTop: 14 }}>
        <button className="btn ghost" id="regen" onClick={() => void gen(opts)}>
          <Pix id="redo" /> New
        </button>
        <button
          className="btn ghost"
          onClick={() => void copyText(pw, { clearAfterMs: 30_000 })}
          disabled={!pw}
        >
          Copy
        </button>
        <button
          className="btn pri"
          disabled={!pw}
          onClick={() =>
            onSave ? onSave(pw) : toast('Unlock your profile to save logins in the vault.', { kind: 'warn' })
          }
        >
          Save to vault
        </button>
      </div>
    </div>
  );
}
