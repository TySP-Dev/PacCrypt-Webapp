import { useRef, useState } from 'react';
import { withProgress } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { AlgId, FileFormat, FileResult } from '../../crypto/types';
import { fmtBytes, pickFiles, saveBlob } from '../../app/download';
import { recordEncrypt } from '../../app/rewards';
import { logActivity } from '../../account/profile';
import { useSettings } from '../../state/settings';
import { Pix } from '../../components/Pix';
import type { PixName } from '../../components/pix-art';

interface Job {
  id: number;
  file: File;
  progress: number;
  state: 'queued' | 'working' | 'done' | 'error';
  result?: FileResult;
  error?: string;
}

const ICON = (n: string): PixName =>
  /\.(png|jpe?g|gif|webp)$/i.test(n)
    ? 'image'
    : /\.(ogg|mp3|wav|flac)$/i.test(n)
      ? 'music'
      : /\.(zip|7z|tar|gz)$/i.test(n)
        ? 'zip'
        : 'doc';

let nextId = 1;

/** Single and bulk file encryption in the worker, with progress. The password is used once per run. */
export function FileTool() {
  const settings = useSettings((s) => s.settings);
  const [mode, setMode] = useState<'encrypt' | 'decrypt'>('encrypt');
  const [alg, setAlg] = useState<AlgId>('xchacha');
  const [format, setFormat] = useState<FileFormat>('v2');
  const [jobs, setJobs] = useState<Job[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const pw = useRef<HTMLInputElement | null>(null);

  const add = (files: File[]) => {
    if (!files.length) return;
    setJobs((j) => [
      ...j.filter((x) => x.state !== 'done'),
      ...files.map((file) => ({ id: nextId++, file, progress: 0, state: 'queued' as const })),
    ]);
  };
  const patch = (id: number, p: Partial<Job>) =>
    setJobs((js) => js.map((j) => (j.id === id ? { ...j, ...p } : j)));

  const run = async () => {
    setErr(null);
    const password = pw.current?.value ?? '';
    if (pw.current) pw.current.value = '';
    if (!password) return setErr('Enter a password.');
    const todo = jobs.filter((j) => j.state === 'queued' || j.state === 'error');
    if (!todo.length) return setErr('Add one or more files first.');
    setBusy(true);
    let done = 0;
    for (const j of todo) {
      patch(j.id, { state: 'working', progress: 0, error: undefined });
      const c = withProgress((p) => patch(j.id, { progress: p }));
      try {
        const result =
          mode === 'encrypt'
            ? await c.encryptFile(j.file, j.file.name, {
                password,
                algorithm: alg,
                format: alg === 'aes_cbc' ? 'v1' : format,
                iterations: settings.pbkdf2Iterations,
                memoryMiB: settings.argon2MemoryMiB,
              })
            : await c.decryptFile(j.file, j.file.name, password, settings.pbkdf2Iterations);
        patch(j.id, { state: 'done', progress: 1, result });
        done++;
      } catch (e) {
        patch(j.id, { state: 'error', error: describeError(e) });
      }
    }
    if (mode === 'encrypt' && done) {
      recordEncrypt(done);
      logActivity('encrypt', `Encrypted ${done} file${done === 1 ? '' : 's'}`);
    }
    setBusy(false);
  };

  const results = jobs.filter((j) => j.result);
  return (
    <div className="glass card" id="t-files">
      <div className="hdr">
        <h3 style={{ color: 'var(--green)' }}>Files</h3>
        <div className="seg" role="tablist">
          {(['encrypt', 'decrypt'] as const).map((m) => (
            <button
              key={m}
              role="tab"
              aria-selected={mode === m}
              className={mode === m ? 'on' : ''}
              onClick={() => setMode(m)}
            >
              {m === 'encrypt' ? 'Encrypt' : 'Decrypt'}
            </button>
          ))}
        </div>
      </div>
      {mode === 'encrypt' && (
        <div className="row wrap" style={{ gap: 8, marginBottom: 10 }}>
          <div className="seg" role="radiogroup" aria-label="File algorithm">
            {(
              [
                ['xchacha', 'XChaCha20'],
                ['aes_gcm', 'AES-GCM'],
                ['aes_cbc', 'AES-CBC (v1)'],
              ] as const
            ).map(([a, l]) => (
              <button
                key={a}
                role="radio"
                aria-checked={alg === a}
                className={alg === a ? 'on' : ''}
                onClick={() => setAlg(a)}
              >
                {l}
              </button>
            ))}
          </div>
          {alg !== 'aes_cbc' && (
            <div className="seg" role="radiogroup" aria-label="File format">
              <button
                role="radio"
                aria-checked={format === 'v2'}
                className={format === 'v2' ? 'on' : ''}
                onClick={() => setFormat('v2')}
              >
                v2 · any size
              </button>
              <button
                role="radio"
                aria-checked={format === 'v1'}
                className={format === 'v1' ? 'on' : ''}
                onClick={() => setFormat('v1')}
              >
                v1 compatible
              </button>
            </div>
          )}
        </div>
      )}
      <button
        className="drop"
        id="fileDrop"
        style={{ width: '100%' }}
        onClick={() => void pickFiles().then(add)}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          add(Array.from(e.dataTransfer.files));
        }}
      >
        <div className="e">
          <Pix id="files" size={24} />
        </div>
        <b>Drop files here or choose them</b>
        <div className="tiny">Encrypted on this device. Nothing is uploaded.</div>
      </button>
      {jobs.length > 0 && (
        <ul className="list files" id="fileJobs" style={{ marginTop: 10 }}>
          {jobs.map((j) => (
            <li key={j.id} data-file={j.file.name}>
              <span className="ic">
                <Pix id={ICON(j.file.name)} size={24} />
              </span>
              <div className="grow">
                <div className="n">
                  {j.result ? j.result.name : j.file.name}{' '}
                  <span className="tiny dim">· {fmtBytes(j.result?.blob.size ?? j.file.size)}</span>
                </div>
                <div className="prog">
                  <i style={{ width: `${Math.round(j.progress * 100)}%` }} />
                </div>
                {j.error && (
                  <div className="tiny" style={{ color: 'var(--red)' }} role="alert">
                    {j.error}
                  </div>
                )}
              </div>
              {j.state === 'done' && j.result ? (
                <button className="btn sm" onClick={() => saveBlob(j.result!.blob, j.result!.name)}>
                  Save
                </button>
              ) : (
                <span className={`pill${j.state === 'error' ? ' bad' : ''}`}>
                  {j.state === 'working' ? `${Math.round(j.progress * 100)}%` : j.state}
                </span>
              )}
              {!busy && (
                <button
                  className="btn sm ghost"
                  aria-label={`Remove ${j.file.name}`}
                  onClick={() => setJobs((js) => js.filter((x) => x.id !== j.id))}
                >
                  <Pix id="cross" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      <div className="pwrow" style={{ marginTop: 12 }}>
        <input
          ref={pw}
          className="field"
          id="filePw"
          type="password"
          placeholder="Password"
          aria-label="File password"
          autoComplete="off"
          onKeyDown={(e) => e.key === 'Enter' && void run()}
        />
      </div>
      <div className="row wrap" style={{ marginTop: 10 }}>
        <button className="btn pri" id="fileRun" disabled={busy} onClick={() => void run()}>
          {!busy && <Pix id={mode === 'encrypt' ? 'lock' : 'unlock'} />}{' '}
          {busy ? 'Working…' : mode === 'encrypt' ? 'Encrypt files' : 'Decrypt files'}
        </button>
        {results.length > 1 && (
          <button
            className="btn ghost"
            onClick={() => results.forEach((j) => saveBlob(j.result!.blob, j.result!.name))}
          >
            Save all ({results.length})
          </button>
        )}
      </div>
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
      <p className="tiny dim" style={{ marginTop: 8 }}>
        {mode === 'encrypt'
          ? 'Pick “v1 compatible” only if the other person still uses the old PacCrypt (files up to 512 MB).'
          : 'Opens .paccrypt files and v1 .encrypted files. If no download appears, Patchwork may be blocking downloads: try Direct play.'}
      </p>
    </div>
  );
}
