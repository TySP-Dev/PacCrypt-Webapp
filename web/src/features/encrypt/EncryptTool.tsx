import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { takeEncryptKey, useKeyHandoff } from '../vault/keyHandoff';
import { clearDraft, getDraft, saveDraftSoon } from '../../account/drafts';
import { logActivity } from '../../account/profile';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import { ALGORITHMS, type AlgId, type RsaInfo, type TextAlg } from '../../crypto/types';
import { useSettings } from '../../state/settings';
import { BarsLoader, RandomSequence, ScrambleText, ShinyButton } from '../../components/rui/effects';
import { FillButton } from '../passwords/FillButton';
import { copyText } from '../../app/clipboard';

type Mode = 'encrypt' | 'decrypt';

/**
 * Text encrypt/decrypt with all four algorithms. Passwords go to the worker and the field is
 * cleared at once. Output is rendered as text only.
 */
export function EncryptTool({
  onEncrypted,
  extraKeyActions,
}: {
  onEncrypted?: () => void;
  /** Extra buttons next to Import PEM (Phase 5: "Use a key from my vault"). */
  extraKeyActions?: (current: number | null, use: (handle: number) => void) => React.ReactNode;
}) {
  const settings = useSettings((s) => s.settings);
  const [mode, setMode] = useState<Mode>('encrypt');
  const [alg, setAlg] = useState<TextAlg | 'auto'>(settings.defaultAlgorithm);
  // Resumes an encrypted draft from the profile, if there is one.
  const [input, setInput] = useState(() => getDraft('encrypt')?.text ?? '');
  const [output, setOutput] = useState<string | null>(null);
  const [status, setStatus] = useState<{ kind: 'idle' | 'busy' | 'ok' | 'error'; text: string }>({
    kind: 'idle',
    text: '',
  });
  const [rsa, setRsa] = useState<{ handle: number; info: RsaInfo } | null>(null);
  const [innerAlg, setInnerAlg] = useState<AlgId>('aes_gcm');
  const pwRef = useRef<HTMLInputElement>(null);
  const pemRef = useRef<HTMLTextAreaElement>(null);

  // A key handed over from the vault's "Use" button switches the tool to RSA.
  const handed = useKeyHandoff((s) => s.handle);
  useEffect(() => {
    if (handed === null) return;
    const h = takeEncryptKey();
    if (h === null) return;
    setAlg('rsa_hybrid');
    void loadKey(Promise.resolve(h), 'Loading key…');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [handed]);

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
        clearDraft('encrypt');
        logActivity(
          'encrypt',
          `Encrypted text · ${isRsa ? 'RSA hybrid' : alg.replace('_', '-').toUpperCase()}`,
        );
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
    <div className="glass card encwrap" id="t-text">
      <RandomSequence />
      <div className="hdr">
        <h3>{mode === 'encrypt' ? 'Encrypt text' : 'Decrypt text'}</h3>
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
                if (m === 'encrypt' && alg === 'auto') setAlg(settings.defaultAlgorithm);
              }}
            >
              {m === 'encrypt' ? 'Encrypt' : 'Decrypt'}
            </button>
          ))}
        </div>
      </div>

      <div className="algos" role="radiogroup" aria-label="Algorithm">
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
            data-tip={a.note}
            onClick={() => setAlg(a.id)}
            data-alg={a.id}
          >
            {a.label}
          </button>
        ))}
      </div>

      <textarea
        className="field"
        id="enc-input"
        aria-label={mode === 'encrypt' ? 'Message' : 'Encrypted text'}
        value={input}
        onChange={(e) => {
          setInput(e.target.value);
          if (mode === 'encrypt')
            saveDraftSoon('encrypt', {
              title: 'Text to encrypt',
              text: e.target.value,
              tab: 'tools',
              focus: 't-text',
            });
        }}
        onKeyDown={onKey}
        rows={5}
        spellCheck={mode === 'encrypt'}
        placeholder={mode === 'encrypt' ? 'Type a secret… (Ctrl+Enter to run)' : 'Paste PacCrypt ciphertext…'}
      />

      {isRsa ? (
        <div className="rsa-key sub">
          {rsa ? (
            <p className="keyline small">
              <b>{rsa.info.hasPrivate ? 'Key pair' : 'Public key'}</b> · {rsa.info.bits}-bit ·{' '}
              <code>{rsa.info.fingerprint}</code>
            </p>
          ) : (
            <p className="hint small dim">
              Generate a key pair, use one from your vault, or paste a PEM key.
            </p>
          )}
          <div className="row wrap">
            <button
              className="btn sm"
              disabled={busy}
              onClick={() =>
                loadKey(crypto.rsaGenerate(4096), 'Generating a 4096-bit key. This can take a little while…')
              }
            >
              Generate key pair
            </button>
            {mode === 'encrypt' && (
              <select
                className="field sel"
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
            className="field"
            ref={pemRef}
            rows={3}
            placeholder="-----BEGIN PUBLIC KEY----- or PRIVATE KEY-----"
            aria-label="PEM key"
          />
          <div className="row wrap">
            <button
              className="btn sm"
              disabled={busy}
              onClick={() => {
                const pem = pemRef.current?.value ?? '';
                if (pemRef.current) pemRef.current.value = '';
                if (pem.trim()) void loadKey(crypto.rsaImport(pem), 'Importing key…');
              }}
            >
              Import PEM
            </button>
            {extraKeyActions?.(rsa?.handle ?? null, (h) => void loadKey(Promise.resolve(h), 'Loading key…'))}
          </div>
          {rsa && (
            <details>
              <summary className="small">Public key</summary>
              <pre className="pem">{rsa.info.publicPem}</pre>
            </details>
          )}
        </div>
      ) : (
        <div className="row wrap" style={{ marginTop: 12 }}>
          <div className={mode === 'encrypt' ? 'withbtns' : undefined} style={{ flex: '1 1 260px' }}>
            <input
              className="field"
              id="enc-password"
              ref={pwRef}
              type="password"
              autoComplete="off"
              onKeyDown={onKey}
              aria-label="Password"
              placeholder="Password"
            />
            {mode === 'encrypt' && (
              <span className="in">
                <FillButton onFill={(p) => pwRef.current && (pwRef.current.value = p)} />
              </span>
            )}
          </div>
          <ShinyButton id="enc-run" disabled={busy} onClick={() => void run()}>
            {busy ? 'Working…' : mode === 'encrypt' ? 'Encrypt' : 'Decrypt'}
          </ShinyButton>
        </div>
      )}
      {isRsa && (
        <ShinyButton
          id="enc-run"
          className="block"
          style={{ marginTop: 12 }}
          disabled={busy}
          onClick={() => void run()}
        >
          {busy ? 'Working…' : mode === 'encrypt' ? 'Encrypt' : 'Decrypt'}
        </ShinyButton>
      )}

      {status.kind === 'busy' && <BarsLoader label={status.text} />}
      <p
        className={`status small ${status.kind}`}
        role="status"
        aria-live="polite"
        hidden={status.kind === 'busy'}
      >
        {status.text}
      </p>

      {output !== null && (
        <>
          <ScrambleText id="enc-output" className={`out ${output === '' ? 'empty' : ''}`} text={output} />
          <div className="row between tiny dim wrap" style={{ marginTop: 8 }}>
            <span>
              {mode === 'encrypt' ? 'Base64, safe to paste anywhere' : 'Shown as plain text, never as HTML'}
            </span>
            <button className="pill" onClick={() => void copyText(output)}>
              Copy
            </button>
          </div>
        </>
      )}
    </div>
  );
}
