import { useEffect, useRef, useState, type ReactNode } from 'react';
import { crypto } from '../../crypto/client';
import { CryptoError, describeError } from '../../crypto/rpc';
import type { SharedFile, SharedItem, ShareMeta } from '../../crypto/types';
import { copyText } from '../../app/clipboard';
import { fmtBytes, saveBlob } from '../../app/download';
import { FileDrop } from '../../components/FileDrop';
import { FileRow } from '../../components/FileRow';
import { ReadyHead } from '../../components/ReadyHead';
import { countText, totalOf } from './files';
import { fmtExpiry, shareFragment } from './fragment';
import { download, hostedInfo } from './hosted';
import { ItemCard } from './ItemCard';
import { Pix } from '../../components/Pix';

type Source = { kind: 'link' | 'hosted'; fragment: string } | { kind: 'file'; file: File };

const sourceOf = (fragment: string): Source => ({
  kind: fragment.startsWith('ps2.') ? 'hosted' : 'link',
  fragment,
});

function take(r: React.MutableRefObject<HTMLInputElement | null>) {
  const v = r.current?.value ?? '';
  if (r.current) r.current.value = '';
  return v;
}

/** What the pickup password shows of the contents. */
const about = (m: ShareMeta) =>
  m.kind === 'text'
    ? { icon: 'mail' as const, title: 'A private message' }
    : m.kind === 'item' || m.kind === 'code'
      ? { icon: 'key' as const, title: m.name }
      : { icon: m.kind === 'files' ? ('files' as const) : ('doc' as const), title: m.name };

/** One after the other: a browser drops downloads that all start at once. */
async function saveAll(files: SharedFile[]) {
  for (const f of files) {
    saveBlob(f.blob, f.name);
    await new Promise((r) => setTimeout(r, 200));
  }
}

function Envelope({ meta }: { meta: ShareMeta }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const t = setTimeout(() => setOpen(true), 60);
    return () => clearTimeout(t);
  }, []);
  return (
    <div className={`env${open ? ' open' : ''}`} data-rui="InteractiveEnvelope" aria-hidden="true">
      <div className="env-back" />
      <div className="env-letter">
        <span className="tiny dim">share {meta.shareId}</span>
        <b>
          <Pix id={about(meta).icon} /> {about(meta).title}
        </b>
        {fmtBytes(meta.size)} · from {meta.sender || 'someone'}
      </div>
      <svg className="env-front" viewBox="0 0 230 132" preserveAspectRatio="none">
        <path
          d="M1 46 L115 96 L229 46 V131 H1 Z"
          fill="#111845"
          stroke="#22f3ff"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <path d="M1 131 L92 84 M229 131 L138 84" stroke="#1d2a6b" strokeWidth="2" />
      </svg>
      <svg className="env-flap" viewBox="0 0 230 78" preserveAspectRatio="none">
        <path
          d="M1 1 H229 L115 76 Z"
          fill="#18225e"
          stroke="#22f3ff"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <circle cx="115" cy="62" r="10" fill="#ff3ea5" />
        <path d="M115 62 L124 56 A10 10 0 0 1 124 68 Z" fill="#18225e" />
      </svg>
    </div>
  );
}

/**
 * The recipient's four steps (PLAN §7.4): link or file → pickup password → release code
 * (+ authenticator code) → encryption password → download. Nothing is stored.
 */
export function Pickup({ initial }: { initial?: string | null }) {
  const [source, setSource] = useState<Source | null>(initial ? sourceOf(initial) : null);
  const [step, setStep] = useState(initial ? 1 : 0);
  const [meta, setMeta] = useState<ShareMeta | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [text, setText] = useState<string | null>(null);
  const [item, setItem] = useState<SharedItem | null>(null);
  const [files, setFiles] = useState<SharedFile[]>([]);
  const root = useRef<HTMLDivElement | null>(null);
  const lastStep = useRef(step);
  const link = useRef<HTMLInputElement | null>(null);
  const pickupPw = useRef<HTMLInputElement | null>(null);
  const code = useRef<HTMLInputElement | null>(null);
  const otp = useRef<HTMLInputElement | null>(null);
  const encPw = useRef<HTMLInputElement | null>(null);
  const releaseCode = useRef('');
  /** A hosted share, downloaded once: a mistyped password mustn't use up another download. */
  const fetched = useRef<File | null>(null);
  const [size, setSize] = useState<number | null>(null);

  // Drop the opened share from WASM when leaving.
  useEffect(() => () => void (meta && crypto.keyDrop(meta.handle).catch(() => undefined)), [meta]);

  useEffect(() => () => void (item && crypto.keyDrop(item.handle).catch(() => undefined)), [item]);

  // The next field is ready to type in. Not on arrival: that would open a phone's keyboard.
  useEffect(() => {
    if (lastStep.current === step) return;
    lastStep.current = step;
    root.current?.querySelector<HTMLInputElement>('.step.on input')?.focus();
  }, [step]);

  // Says straight away when a link has ended, before anyone looks for the passwords.
  useEffect(() => {
    if (source?.kind !== 'hosted') return;
    hostedInfo(source.fragment).then(
      (i) => setSize(i.bytes),
      (e: unknown) => setErr(describeError(e)),
    );
  }, [source]);

  const reset = () => {
    fetched.current = null;
    setSize(null);
    if (meta) void crypto.keyDrop(meta.handle).catch(() => undefined);
    setSource(null);
    setMeta(null);
    setStep(0);
    setErr(null);
    setText(null);
    setItem(null);
    setFiles([]);
    releaseCode.current = '';
  };

  const run = async (fn: () => Promise<void>) => {
    setErr(null);
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      setErr(e instanceof CryptoError && e.code === 'bad_password' ? null : describeError(e));
      if (e instanceof CryptoError && e.code === 'bad_password')
        setErr(
          step === 1
            ? "That pickup password didn't work."
            : "That didn't work: check the release code and the encryption password.",
        );
    } finally {
      setBusy(false);
    }
  };

  const fromLink = () => {
    const frag = shareFragment(link.current?.value ?? '');
    if (!frag)
      return setErr(
        'Paste the whole PacShare link (it contains #ps1. or #ps2.), or choose a .pacshare file.',
      );
    setErr(null);
    setSource(sourceOf(frag));
    setStep(1);
  };

  const openMeta = () =>
    run(async () => {
      const pw = take(pickupPw);
      if (source!.kind === 'hosted') fetched.current ??= await download(source!.fragment);
      const m = await crypto.pacshareOpen(
        source!.kind === 'link'
          ? source!.fragment
          : source!.kind === 'file'
            ? source!.file
            : fetched.current!,
        pw,
      );
      if (m.expires && Date.now() > m.expires) {
        void crypto.keyDrop(m.handle);
        throw new Error(`This share expired on ${fmtExpiry(m.expires)}. Ask the sender for a new one.`);
      }
      setMeta(m);
      setStep(m.release || m.totp ? 2 : 3);
    });

  const checkCode = () =>
    run(async () => {
      if (meta!.release) {
        const c = (code.current?.value ?? '').toUpperCase().replace(/[^0-9A-Z]/g, '');
        if (c.length !== 10) throw new Error('A release code has 10 characters, like K7P2Q-X9MDA.');
        releaseCode.current = c;
      }
      if (meta!.totp) {
        const ok = await crypto.pacshareCheckTotp(meta!.handle, take(otp), Date.now());
        if (!ok) throw new Error('That authenticator code is wrong or too old. Ask for the current one.');
      }
      setStep(3);
    });

  const decrypt = () =>
    run(async () => {
      if (meta!.kind === 'item' || meta!.kind === 'code') {
        setItem(await crypto.pacshareOpenItem(meta!.handle, take(encPw), releaseCode.current));
        releaseCode.current = '';
        setStep(4);
        return;
      }
      if (meta!.kind === 'files') {
        setFiles(await crypto.pacshareDecryptFiles(meta!.handle, take(encPw), releaseCode.current));
      } else {
        const blob = await crypto.pacshareDecrypt(meta!.handle, take(encPw), releaseCode.current, meta!.mime);
        if (meta!.kind === 'text') setText(await blob.text());
        else {
          const name = meta!.name || 'pacshare-file';
          setFiles([{ name, blob }]);
          saveBlob(blob, name);
        }
      }
      releaseCode.current = '';
      setStep(4);
    });

  const fromFile = (f: File) => {
    setErr(null);
    setSource({ kind: 'file', file: f });
    setStep(1);
  };

  const enter = (fn: () => void) => (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !busy) fn();
  };

  if (step === 4 && meta) {
    const title =
      text !== null ? 'Message opened' : item ? `${meta.name} opened` : `${countText(files.length)} opened`;
    return (
      <div className="ready" id="pickupFlow">
        <ReadyHead title={title}>
          <span className="pill sid">{meta.shareId}</span>
          <span className="pill">from {meta.sender || 'someone'}</span>
        </ReadyHead>
        <section id="pkDone">
          {item && <ItemCard item={item} canSave />}
          {text !== null && (
            <>
              <pre className="out" id="pkText">
                {text}
              </pre>
              <button
                className="btn sm"
                id="pkCopy"
                onClick={() => void copyText(text, { label: 'Message copied' })}
              >
                Copy
              </button>
            </>
          )}
          {files.length > 0 && (
            <>
              {files.length > 1 && (
                <div className="row between">
                  <span className="small dim">{fmtBytes(totalOf(files.map((f) => f.blob)))} in all</span>
                  <button className="btn sm y" id="pkSaveAll" onClick={() => void saveAll(files)}>
                    Save all
                  </button>
                </div>
              )}
              <ul className="list files scrolls" tabIndex={0} aria-label="Files in this share">
                {files.map((f) => (
                  <FileRow key={f.name} name={f.name} size={f.blob.size} ready>
                    <button
                      className="btn sm"
                      aria-label={`Save ${f.name}${files.length > 1 ? '' : ' again'}`}
                      onClick={() => saveBlob(f.blob, f.name)}
                    >
                      {files.length > 1 ? 'Save' : 'Save again'}
                    </button>
                  </FileRow>
                ))}
              </ul>
              <p className="tiny dim">
                {files.length > 1
                  ? 'If your browser asks, allow it to save several files.'
                  : 'It was saved to your downloads. If nothing appeared, press Save again.'}
              </p>
            </>
          )}
        </section>
        <button className="linkish" onClick={reset}>
          Start over
        </button>
      </div>
    );
  }

  const go = (id: string, label: string, fn: () => void) => (
    <span className="in">
      <button className="btn sm y" id={id} disabled={busy} onClick={fn}>
        {busy ? 'Wait…' : label}
      </button>
    </span>
  );
  const stepRow = (i: number, title: string, hint: string, body: ReactNode, after?: ReactNode) => (
    <div className={`step${step === i ? ' on' : step > i ? ' done' : ''}`}>
      <span className="num">{step > i ? <Pix id="check" /> : i + 1}</span>
      <div className="grow">
        <b>{title}</b> <span className="tiny dim">{hint}</span>
        {step === i && (
          <div className="act">
            {body}
            {err && (
              <p className="status error small" role="alert" id="pkErr">
                {err}
              </p>
            )}
          </div>
        )}
        {after}
      </div>
    </div>
  );
  return (
    <div id="pickupFlow" ref={root}>
      <div className="steps" data-rui="TimelineProgress">
        {stepRow(
          0,
          'Link or file',
          source?.kind === 'file' ? source.file.name : size ? fmtBytes(size) : '',
          <>
            <div className="withbtns wideb">
              <input
                ref={link}
                className="field"
                id="pkLink"
                placeholder="Paste the link"
                aria-label="PacShare link"
                autoComplete="off"
                onKeyDown={enter(fromLink)}
              />
              {go('pkLinkGo', 'Continue', fromLink)}
            </div>
            <FileDrop
              id="pkFile"
              icon="box"
              title="Or choose a .pacshare file"
              slim
              single
              accept=".pacshare,application/octet-stream"
              onFiles={([f]) => f && fromFile(f)}
            />
          </>,
        )}
        {stepRow(
          1,
          'Pickup password',
          'from the sender',
          <div className="withbtns wideb">
            <input
              ref={pickupPw}
              className="field"
              id="pkPickup"
              type="password"
              placeholder="Password"
              aria-label="Pickup password"
              autoComplete="off"
              onKeyDown={enter(() => void openMeta())}
            />
            {go('pkOpen', 'Open', () => void openMeta())}
          </div>,
          meta && (
            <div className="meta-box" id="pkMeta">
              <Envelope meta={meta} />
              <div className="row wrap">
                <span className="metaic">
                  <Pix id={about(meta).icon} size={24} />
                </span>
                <div className="grow">
                  <b>{about(meta).title}</b>
                  <div className="tiny dim">
                    {fmtBytes(meta.size)} · from {meta.sender || 'someone'} · share {meta.shareId}
                  </div>
                </div>
                {meta.expires > 0 && <span className="pill warn">expires {fmtExpiry(meta.expires)}</span>}
              </div>
              {meta.note && <p className="small metanote">“{meta.note}”</p>}
              {meta.release && step === 2 && (
                <p className="small">
                  Ask {meta.sender || 'the sender'} for the <b>release code</b> for share{' '}
                  <b>{meta.shareId}</b>.
                </p>
              )}
            </div>
          ),
        )}
        {stepRow(
          2,
          meta?.totp && !meta.release ? 'Authenticator code' : 'Release code',
          meta && !meta.release && !meta.totp ? 'not needed' : 'from the sender',
          meta && (
            <>
              {meta.release && (
                <div className="withbtns wideb">
                  <input
                    ref={code}
                    className="field codein"
                    id="pkCode"
                    maxLength={11}
                    placeholder="XXXXX-XXXXX"
                    aria-label="Release code"
                    autoComplete="off"
                    onKeyDown={enter(() => (meta.totp ? otp.current?.focus() : void checkCode()))}
                  />
                  {!meta.totp && go('pkCodeGo', 'Continue', () => void checkCode())}
                </div>
              )}
              {meta.totp && (
                <>
                  <span className="label">Authenticator code · checked in this browser only</span>
                  <div className="withbtns wideb">
                    <input
                      ref={otp}
                      className="field codein"
                      id="pkOtp"
                      inputMode="numeric"
                      maxLength={7}
                      placeholder="••• •••"
                      aria-label="Authenticator code"
                      autoComplete="off"
                      onKeyDown={enter(() => void checkCode())}
                    />
                    {go('pkCodeGo', 'Continue', () => void checkCode())}
                  </div>
                </>
              )}
            </>
          ),
        )}
        {stepRow(
          3,
          'Encryption password',
          'sent separately',
          <div className="withbtns wideb">
            <input
              ref={encPw}
              className="field"
              id="pkEnc"
              type="password"
              placeholder="Password"
              aria-label="Encryption password"
              autoComplete="off"
              onKeyDown={enter(() => void decrypt())}
            />
            {go('pkDecrypt', 'Decrypt', () => void decrypt())}
          </div>,
        )}
      </div>
      {step > 0 && (
        <button className="linkish" onClick={reset}>
          Start over
        </button>
      )}
    </div>
  );
}
