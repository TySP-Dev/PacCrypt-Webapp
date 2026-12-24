import { useEffect } from 'react';
import { ScrambleText } from '../../components/rui/effects';
import { copyText } from '../../app/clipboard';
import { toast } from '../../state/toasts';
import { Pix } from '../../components/Pix';
import { regenerate, startGenerator, useGenerator } from './generator';
import { GeneratorOptions } from './GeneratorOptions';

/** Password generator. Generation happens in Rust (OS randomness, rejection-free uniform picks). */
export function PasswordTool({ onSave }: { onSave?: (password: string) => void }) {
  const { pw, bits } = useGenerator();
  useEffect(() => {
    startGenerator();
  }, []);

  const lvl = !pw ? 0 : bits >= 100 ? 4 : bits >= 70 ? 3 : bits >= 45 ? 2 : 1;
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
      <div style={{ marginTop: 12 }}>
        <GeneratorOptions />
      </div>
      <div className="row wrap" style={{ marginTop: 14 }}>
        <button className="btn ghost" id="regen" onClick={() => void regenerate()}>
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
