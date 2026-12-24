import { useEffect, useRef, useState } from 'react';
import { crypto } from '../../crypto/client';
import { CryptoError, describeError } from '../../crypto/rpc';
import type { SharedItem, ShareMeta } from '../../crypto/types';
import { fmtBytes, pickFile, saveBlob } from '../../app/download';
import { Icon } from '../../app/Sprite';
import { fmtExpiry } from './fragment';
import { ItemCard } from './ItemCard';
import { Pix } from '../../components/Pix';

type Source = { kind: 'link'; fragment: string } | { kind: 'file'; file: File };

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
      : { icon: 'doc' as const, title: m.name };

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
  const [source, setSource] = useState<Source | null>(initial ? { kind: 'link', fragment: initial } : null);
  const [step, setStep] = useState(initial ? 1 : 0);
  const [meta, setMeta] = useState<ShareMeta | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [text, setText] = useState<string | null>(null);
  const [item, setItem] = useState<SharedItem | null>(null);
  const [doneMsg, setDoneMsg] = useState<string | null>(null);
  const link = useRef<HTMLInputElement | null>(null);
  const pickupPw = useRef<HTMLInputElement | null>(null);
  const code = useRef<HTMLInputElement | null>(null);
  const otp = useRef<HTMLInputElement | null>(null);
  const encPw = useRef<HTMLInputElement | null>(null);
  const releaseCode = useRef('');

  // Drop the opened share from WASM when leaving.
  useEffect(() => () => void (meta && crypto.keyDrop(meta.handle).catch(() => undefined)), [meta]);

  useEffect(() => () => void (item && crypto.keyDrop(item.handle).catch(() => undefined)), [item]);

  const reset = () => {
    if (meta) void crypto.keyDrop(meta.handle).catch(() => undefined);
    setSource(null);
    setMeta(null);
    setStep(0);
    setErr(null);
    setText(null);
    setItem(null);
    setDoneMsg(null);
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
    const v = (link.current?.value ?? '').trim();
    const i = v.indexOf('#ps1.');
    const frag = i >= 0 ? v.slice(i + 1) : v.startsWith('ps1.') ? v : null;
    if (!frag)
      return setErr('Paste the whole PacShare link (it contains #ps1.), or choose a .pacshare file.');
    setErr(null);
    setSource({ kind: 'link', fragment: frag });
    setStep(1);
  };

  const openMeta = () =>
    run(async () => {
      const m = await crypto.pacshareOpen(
        source!.kind === 'link' ? source!.fragment : source!.file,
        take(pickupPw),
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
        setDoneMsg('Decrypted. Close this tab to clear it.');
        setStep(4);
        return;
      }
      const blob = await crypto.pacshareDecrypt(meta!.handle, take(encPw), releaseCode.current, meta!.mime);
      releaseCode.current = '';
      if (code.current) code.current.value = '';
      if (meta!.kind === 'text') {
        setText(await blob.text());
        setDoneMsg('Decrypted. Close this tab to clear it.');
      } else {
        saveBlob(blob, meta!.name || 'pacshare-file');
        setDoneMsg(`${meta!.name} decrypted and downloaded. Close this tab to clear everything.`);
      }
      setStep(4);
    });

  const cls = (i: number) => `step${step === i ? ' on' : step > i ? ' done' : ''}`;
  const pct = Math.min(step, 3) / 3;
  return (
    <div className="pickup" id="pickupFlow">
      <div className="urlbar">
        <span className="dots">
          <i />
          <i />
          <i />
        </span>
        <Icon id="lock" small />
        <span>
          {source?.kind === 'link'
            ? `${location.host}/#ps1.${source.fragment.slice(4, 14)}…`
            : source?.kind === 'file'
              ? source.file.name
              : location.host}
        </span>
      </div>
      <div className="pkbody">
        <div className="row" style={{ gap: 12, marginBottom: 6 }}>
          <svg width="34" height="34" aria-hidden="true" style={{ flex: 'none' }}>
            <use href="#i-logo" />
          </svg>
          <div>
            <b style={{ fontSize: 15, color: 'var(--yellow)' }}>Someone sent you something private</b>
            <div className="tiny dim">Decrypted here, in your browser. Nothing is uploaded or stored.</div>
          </div>
        </div>
        <div className="steps" data-rui="TimelineProgress" style={{ '--p': pct } as React.CSSProperties}>
          <span className="tl-line" aria-hidden="true" />
          <span
            className="tl-fill"
            aria-hidden="true"
            style={{ height: `calc(${pct * 100}% - ${pct * 40}px)` }}
          />
          <div className={cls(0)}>
            <span className="num">1</span>
            <div className="grow">
              <b>Link or file</b>
              {step === 0 && (
                <div className="act">
                  <input
                    ref={link}
                    className="field"
                    id="pkLink"
                    placeholder="Paste the link"
                    aria-label="PacShare link"
                    onKeyDown={(e) => e.key === 'Enter' && fromLink()}
                  />
                  <div className="row between" style={{ marginTop: 8 }}>
                    <button
                      className="linkish tiny"
                      id="pkFile"
                      onClick={() =>
                        void pickFile('.pacshare,application/octet-stream').then((f) => {
                          if (!f) return;
                          setSource({ kind: 'file', file: f });
                          setStep(1);
                        })
                      }
                    >
                      or choose a .pacshare file
                    </button>
                    <button className="btn sm y" onClick={fromLink}>
                      Continue
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
          <div className={cls(1)}>
            <span className="num">2</span>
            <div className="grow">
              <b>Pickup password</b>
              {step === 1 && (
                <div className="act">
                  <input
                    ref={pickupPw}
                    className="field"
                    id="pkPickup"
                    type="password"
                    placeholder="From the sender"
                    aria-label="Pickup password"
                    autoComplete="off"
                    onKeyDown={(e) => e.key === 'Enter' && void openMeta()}
                  />
                  <div className="row" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                    <button className="btn sm y" id="pkOpen" disabled={busy} onClick={() => void openMeta()}>
                      {busy ? 'Opening…' : 'Show details'}
                    </button>
                  </div>
                </div>
              )}
              {meta && (
                <div className="meta-box" style={{ display: 'block' }} id="pkMeta">
                  <Envelope meta={meta} />
                  <div className="row wrap" style={{ gap: 12 }}>
                    <span style={{ color: 'var(--yellow)' }}>
                      <Pix id={about(meta).icon} size={36} />
                    </span>
                    <div className="grow" style={{ minWidth: 150 }}>
                      <b>{about(meta).title}</b>
                      <div className="tiny dim">
                        {fmtBytes(meta.size)} · from {meta.sender || 'someone'} · share {meta.shareId}
                      </div>
                    </div>
                    {meta.expires > 0 && <span className="pill warn">expires {fmtExpiry(meta.expires)}</span>}
                  </div>
                  {meta.note && (
                    <p className="small" style={{ marginTop: 8, color: 'var(--yellow)' }}>
                      “{meta.note}”
                    </p>
                  )}
                  {meta.release && step === 2 && (
                    <p className="small" style={{ marginTop: 8 }}>
                      Ask {meta.sender || 'the sender'} for the <b>release code</b> for share{' '}
                      <b>{meta.shareId}</b>.
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
          <div className={cls(2)}>
            <span className="num">3</span>
            <div className="grow">
              <b>Release code</b> <span className="tiny dim">from the sender</span>
              {step === 2 && meta && (
                <div className="act">
                  {meta.release ? (
                    <input
                      ref={code}
                      className="field"
                      id="pkCode"
                      maxLength={11}
                      placeholder="XXXXX-XXXXX"
                      aria-label="Release code"
                      autoComplete="off"
                      style={{ letterSpacing: '.18em', textAlign: 'center', textTransform: 'uppercase' }}
                    />
                  ) : (
                    <p className="tiny dim">This share has no release code.</p>
                  )}
                  {meta.totp && (
                    <div style={{ marginTop: 8 }}>
                      <span className="tiny dim">Authenticator code · checked in this browser only</span>
                      <input
                        ref={otp}
                        className="field"
                        id="pkOtp"
                        inputMode="numeric"
                        maxLength={7}
                        placeholder="••• •••"
                        aria-label="Authenticator code"
                        autoComplete="off"
                        style={{ letterSpacing: '.3em', textAlign: 'center' }}
                      />
                    </div>
                  )}
                  <div className="row" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                    <button
                      className="btn sm y"
                      id="pkCodeGo"
                      disabled={busy}
                      onClick={() => void checkCode()}
                    >
                      Continue
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
          <div className={cls(3)}>
            <span className="num">4</span>
            <div className="grow">
              <b>Encryption password</b>
              {step === 3 && (
                <div className="act">
                  <input
                    ref={encPw}
                    className="field"
                    id="pkEnc"
                    type="password"
                    placeholder="Sent separately"
                    aria-label="Encryption password"
                    autoComplete="off"
                    onKeyDown={(e) => e.key === 'Enter' && void decrypt()}
                  />
                  <div className="row" style={{ justifyContent: 'flex-end', marginTop: 8 }}>
                    <button
                      className="btn sm y"
                      id="pkDecrypt"
                      disabled={busy}
                      onClick={() => void decrypt()}
                    >
                      {busy ? 'Decrypting…' : meta?.kind === 'file' ? 'Decrypt & download' : 'Decrypt'}
                    </button>
                  </div>
                </div>
              )}
              {step === 4 && (
                <div className="meta-box" style={{ display: 'block' }} id="pkDone">
                  <Pix id="check" /> {doneMsg}
                  {item && <ItemCard item={item} canSave />}
                  {text !== null && (
                    <pre className="out" id="pkText" style={{ whiteSpace: 'pre-wrap', marginTop: 8 }}>
                      {text}
                    </pre>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
        {err && (
          <p className="status error small" role="alert" id="pkErr">
            {err}
          </p>
        )}
        <div className="row between wrap" style={{ marginTop: 10 }}>
          <button className="linkish" onClick={reset}>
            Start over
          </button>
        </div>
      </div>
    </div>
  );
}
