import { useRef, useState, type KeyboardEvent } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import { ALGORITHMS, type AlgId, type RsaInfo, type TextAlg } from '../../crypto/types';
import { useSettings } from '../../state/settings';

type Mode = 'encrypt' | 'decrypt';

/**
 * Text encrypt/decrypt with all four algorithms. Passwords go to the worker and the field is
 * cleared at once. Output is rendered as text only.
 */
export function EncryptTool({ onEncrypted }: { onEncrypted?: () => void }) {
  const settings = useSettings((s) => s.settings);
  const [mode, setMode] = useState<Mode>('encrypt');
  const [alg, setAlg] = useState<TextAlg | 'auto'>(settings.defaultAlgorithm);
  const [input, setInput] = useState('');
  const [output, setOutput] = useState<string | null>(null);
  const [status, setStatus] = useState<{ kind: 'idle' | 'busy' | 'ok' | 'error'; text: string }>({
    kind: 'idle',
    text: '',
  });
  const [rsa, setRsa] = useState<{ handle: number; info: RsaInfo } | null>(null);
  const [innerAlg, setInnerAlg] = useState<AlgId>('aes_gcm');
  const pwRef = useRef<HTMLInputElement>(null);
  const pemRef = useRef<HTMLTextAreaElement>(null);

  const isRsa = alg === 'rsa_hybrid';
  const busy = status.kind === 'busy';

  async function loadKey(handlePromise: Promise<number>, what: string) {
    setStatus({ kind: 'busy', text: what });
    try {
      const handle = await handlePromise;
      if (rsa) void crypto.keyDrop(rsa.handle);
      setRsa({ handle, info: await crypto.rsaInfo(handle) });
      setStatus({ kind: 'ok', text: 'Key ready.' });
    } catch (e) {
      setStatus({ kind: 'error', text: describeError(e) });
    }
  }

  async function run() {
    if (busy) return;
    const password = pwRef.current?.value ?? '';
    if (pwRef.current) pwRef.current.value = '';
    if (!input.trim() && mode === 'decrypt')
      return setStatus({ kind: 'error', text: 'Paste the encrypted text first.' });
    if (!isRsa && !password) return setStatus({ kind: 'error', text: 'Enter a password.' });
    if (isRsa && !rsa) return setStatus({ kind: 'error', text: 'Generate or import an RSA key first.' });
    setStatus({ kind: 'busy', text: mode === 'encrypt' ? 'Encrypting…' : 'Decrypting…' });
    try {
      if (mode === 'encrypt') {
        const out = isRsa
          ? await crypto.rsaEncryptText(rsa!.handle, input, innerAlg)
          : await crypto.encryptText(alg as AlgId, input, password, settings.pbkdf2Iterations);
        setOutput(out);
        setStatus({ kind: 'ok', text: 'Encrypted. Share the text and send the password another way.' });
        onEncrypted?.();
      } else {
        const out = isRsa
          ? await crypto.rsaDecryptText(rsa!.handle, input)
          : await crypto.decryptText(alg as AlgId | 'auto', input, password, settings.pbkdf2Iterations);
        setOutput(out.text);
        setStatus({ kind: 'ok', text: `Decrypted (${out.algorithm.replace('_', '-').toUpperCase()}).` });
      }
    } catch (e) {
      setOutput(null);
      setStatus({ kind: 'error', text: describeError(e) });
    }
  }

  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Enter' && (e.target instanceof HTMLInputElement || e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void run();
    }
  };

  return (
    <section className="tool encrypt-tool" aria-label="Encrypt and decrypt text">
      <div className="seg" role="tablist" aria-label="Mode">
        {(['encrypt', 'decrypt'] as const).map((m) => (
          <button
            key={m}
            role="tab"
            aria-selected={mode === m}
            className={mode === m ? 'on' : ''}
            onClick={() => {
              setMode(m);
              setOutput(null);
              setStatus({ kind: 'idle', text: '' });
            }}
          >
            {m === 'encrypt' ? 'Encrypt' : 'Decrypt'}
          </button>
        ))}
      </div>

      <div className="algs" role="radiogroup" aria-label="Algorithm">
        {mode === 'decrypt' && (
          <button
            role="radio"
            aria-checked={alg === 'auto'}
            className={alg === 'auto' ? 'on' : ''}
            onClick={() => setAlg('auto')}
          >
            Auto
          </button>
        )}
        {ALGORITHMS.map((a) => (
          <button
            key={a.id}
            role="radio"
            aria-checked={alg === a.id}
            className={alg === a.id ? 'on' : ''}
            title={a.note}
            onClick={() => setAlg(a.id)}
            data-alg={a.id}
          >
            {a.label}
          </button>
        ))}
      </div>

      <label className="field">
        <span>{mode === 'encrypt' ? 'Message' : 'Encrypted text'}</span>
        <textarea
          id="enc-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={onKey}
          rows={5}
          spellCheck={mode === 'encrypt'}
          placeholder={mode === 'encrypt' ? 'Type a secret…' : 'Paste PacCrypt ciphertext…'}
        />
      </label>

      {isRsa ? (
        <div className="rsa-key">
          {rsa ? (
            <p className="keyline">
              <b>{rsa.info.hasPrivate ? 'Key pair' : 'Public key'}</b> · {rsa.info.bits}-bit ·{' '}
              <code>{rsa.info.fingerprint}</code>
            </p>
          ) : (
            <p className="hint">Generate a key pair, or paste a PEM key.</p>
          )}
          <div className="row">
            <button
              disabled={busy}
              onClick={() =>
                loadKey(crypto.rsaGenerate(4096), 'Generating a 4096-bit key (this can take a while)…')
              }
            >
              Generate key pair
            </button>
            {mode === 'encrypt' && (
              <select
                value={innerAlg}
                onChange={(e) => setInnerAlg(e.target.value as AlgId)}
                aria-label="Inner cipher"
              >
                <option value="aes_gcm">AES-GCM inside</option>
                <option value="xchacha">XChaCha20 inside</option>
                <option value="aes_cbc">AES-CBC inside</option>
              </select>
            )}
          </div>
          <textarea
            ref={pemRef}
            rows={3}
            placeholder="-----BEGIN PUBLIC KEY----- or PRIVATE KEY-----"
            aria-label="PEM key"
          />
          <button
            disabled={busy}
            onClick={() => {
              const pem = pemRef.current?.value ?? '';
              if (pemRef.current) pemRef.current.value = '';
              if (pem.trim()) void loadKey(crypto.rsaImport(pem), 'Importing key…');
            }}
          >
            Import PEM
          </button>
          {rsa && (
            <details>
              <summary>Public key</summary>
              <pre className="pem">{rsa.info.publicPem}</pre>
            </details>
          )}
        </div>
      ) : (
        <label className="field">
          <span>Password</span>
          <input
            id="enc-password"
            ref={pwRef}
            type="password"
            autoComplete="off"
            onKeyDown={onKey}
            placeholder="Never sent anywhere"
          />
        </label>
      )}

      <button id="enc-run" className="primary" disabled={busy} onClick={() => void run()}>
        {busy ? 'Working…' : mode === 'encrypt' ? 'Encrypt' : 'Decrypt'}
      </button>

      <p className={`status ${status.kind}`} role="status" aria-live="polite">
        {status.text}
      </p>

      {output !== null && (
        <div className="output">
          <pre id="enc-output" tabIndex={0} data-empty={output === '' || undefined}>
            {output}
          </pre>
          <button onClick={() => void navigator.clipboard?.writeText(output)}>Copy</button>
        </div>
      )}
    </section>
  );
}
