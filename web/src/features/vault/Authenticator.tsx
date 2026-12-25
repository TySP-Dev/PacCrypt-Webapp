import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { TotpShown } from '../../crypto/types';
import { deleteItem, logActivity, mutate, putItem, useProfile, type Item } from '../../account/profile';
import { unlock as unlockAchievement } from '../../app/rewards';
import { HoldButton } from '../../components/HoldButton';
import { PixelText } from '../../theme/PixelText';
import { colorFor, copyCode, spaced, totpItems, useCodes } from './codes';
import { EmptyState } from '../../components/EmptyState';
import { ImportFile } from './ImportFile';
import { starred, toggleStar } from './favourites';
import { Qr } from './Qr';
import { ShareItem } from './ShareItem';
import { Pix } from '../../components/Pix';

const C = 2 * Math.PI * 12;

function name(i: Item) {
  return String(i.issuer || i.label || 'Account');
}

function Pellets({ left, period }: { left: number; period: number }) {
  const total = 15;
  const rem = Math.ceil((left / period) * total);
  return (
    <div className={`pellets${left <= 5 ? ' warn' : ''}`} aria-hidden="true">
      <svg className="pkey" viewBox="0 0 11 5">
        <use href="#i-pixkey" />
      </svg>
      {Array.from({ length: total }, (_, k) => (
        <i key={k} className={`${k >= rem ? 'eaten' : ''} ${k === total - 1 ? 'big' : ''}`} />
      )).reverse()}
    </div>
  );
}

/** Reverse UI StackedCards, re-implemented: the front card shows the code; swipe or arrows shuffle. */
function Deck({ items }: { items: Item[] }) {
  const codes = useCodes((s) => s.codes);
  const [order, setOrder] = useState<string[]>([]);
  const drag = useRef<{ x: number; y: number; dx: number; dy: number; el: HTMLElement } | null>(null);
  const deckRef = useRef<HTMLDivElement>(null);
  // Keep the order in step with the accounts (new ones go to the back).
  const ids = items.map((i) => i.id);
  const ord = [...order.filter((id) => ids.includes(id)), ...ids.filter((id) => !order.includes(id))];
  const shuffle = (dir: 1 | -1) =>
    setOrder(dir > 0 ? [...ord.slice(1), ord[0]!] : [ord[ord.length - 1]!, ...ord.slice(0, -1)]);

  useEffect(() => {
    deckRef.current?.querySelector<HTMLElement>('.dcard.front')?.style.removeProperty('transform');
  });

  if (!items.length) return null;
  return (
    <>
      <div className="deck" id="deck" data-rui="StackedCards" ref={deckRef}>
        {items.map((it) => {
          const p = ord.indexOf(it.id);
          // Only four show. The last one is kept too: it is where a swiped card fades away to.
          if (p > 3 && p < items.length - 1) return null;
          const c = codes[it.id];
          const col = colorFor(it.id);
          const warn = !!c && c.remaining <= 5;
          return (
            <div
              key={it.id}
              className={`dcard${p === 0 ? ' front' : ''}`}
              style={
                {
                  '--c': col,
                  zIndex: 10 - p,
                  opacity: p > 3 ? 0 : 1,
                  transform: `translateY(${p * 13}px) scale(${1 - p * 0.05}) rotate(${p === 0 ? 0 : p % 2 ? 2.5 : -2.5}deg)`,
                } as React.CSSProperties
              }
              tabIndex={p === 0 ? 0 : -1}
              role="button"
              aria-hidden={p !== 0}
              data-tip="Enter copies, arrow keys shuffle"
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  void copyCode(it);
                }
                if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                  e.preventDefault();
                  shuffle(e.key === 'ArrowRight' ? 1 : -1);
                }
              }}
              onPointerDown={(e) => {
                if (p !== 0) return;
                drag.current = { x: e.clientX, y: e.clientY, dx: 0, dy: 0, el: e.currentTarget };
                e.currentTarget.setPointerCapture(e.pointerId);
                e.currentTarget.classList.add('drag');
              }}
              onPointerMove={(e) => {
                const d = drag.current;
                if (!d) return;
                d.dx = e.clientX - d.x;
                d.dy = e.clientY - d.y;
                d.el.style.transform = `translate(${d.dx}px,${d.dy}px) rotate(${d.dx / 14}deg)`;
              }}
              onPointerUp={() => {
                const d = drag.current;
                if (!d) return;
                drag.current = null;
                d.el.classList.remove('drag');
                const dist = Math.hypot(d.dx, d.dy);
                d.el.style.removeProperty('transform');
                if (dist < 6) void copyCode(it);
                else if (dist > 80) shuffle(1);
                else setOrder([...ord]);
              }}
              onPointerCancel={() => {
                if (drag.current) drag.current.el.classList.remove('drag');
                drag.current = null;
                setOrder([...ord]);
              }}
            >
              <div className="row between">
                <div className="row">
                  <span className="ic">{name(it)[0]}</span>
                  <div>
                    <div className="n">{name(it)}</div>
                    <div className="u">
                      {String(it.label ?? '')} · {Number(it.period ?? 30)}s
                    </div>
                  </div>
                </div>
                <span className="tiny" style={{ color: warn ? 'var(--magenta)' : undefined }}>
                  {c ? `${c.remaining}s` : ''}
                </span>
              </div>
              <div className="pcode" style={{ color: warn ? '#ff3ea5' : col }}>
                {c && p === 0 && (
                  <>
                    <PixelText text={spaced(c.code)} px={6} color={warn ? '#ff3ea5' : col} label={false} />
                    <span className="sr">{c.code}</span>
                  </>
                )}
              </div>
              {c && <Pellets left={c.remaining} period={c.period} />}
              <div className="dhint">tap to copy · swipe to shuffle</div>
            </div>
          );
        })}
      </div>
      <div className="deckbar">
        <button className="btn sm ghost" onClick={() => shuffle(-1)}>
          <Pix id="left" /> Back
        </button>
        <button className="btn sm ghost" onClick={() => shuffle(1)}>
          Next <Pix id="right" />
        </button>
      </div>
    </>
  );
}

export const CodeRow = memo(function CodeRow({ it, mini }: { it: Item; mini?: boolean }) {
  const c = useCodes((s) => s.codes[it.id]);
  const col = colorFor(it.id);
  const warn = !!c && c.remaining <= 5;
  const [flash, setFlash] = useState(false);
  const copy = () => {
    setFlash(true);
    setTimeout(() => setFlash(false), 900);
    void copyCode(it);
  };
  if (mini)
    return (
      <button className="mini acctq" onClick={copy} data-tip="Copy this code">
        <span className="ic" aria-hidden="true" style={{ background: col }}>
          {name(it)[0]}
        </span>
        <span className="grow">
          <span className="n">{name(it)}</span>
          <span className="u">{String(it.label ?? '')}</span>
        </span>
        <span className="c">
          <span className={warn ? 'warn' : ''}>{c ? spaced(c.code) : '--- ---'}</span>
          <small>{c?.remaining ?? '–'}s left</small>
        </span>
      </button>
    );
  return (
    <button
      className={`acct${flash ? ' flash' : ''}`}
      onClick={copy}
      data-totp={it.id}
      data-tip="Copy this code"
    >
      <span className="ic" aria-hidden="true" style={{ background: col }}>
        {name(it)[0]}
      </span>
      <span className="grow">
        <span className="n">{name(it)}</span>
        <br />
        <span className="u">
          {String(it.label ?? '')} · {Number(it.period ?? 30)}s
          {it.alg && it.alg !== 'SHA1' ? ` · ${String(it.alg)}` : ''}
        </span>
      </span>
      <span className={`code${warn ? ' warn' : ''}`} data-code>
        {c ? spaced(c.code) : '--- ---'}
      </span>
      <span className="ring" aria-hidden="true">
        <svg width="30" height="30">
          <circle cx="15" cy="15" r="12" fill="none" stroke="#141a45" strokeWidth="4" />
          <circle
            cx="15"
            cy="15"
            r="12"
            fill="none"
            stroke={warn ? '#ff3ea5' : col}
            strokeWidth="4"
            strokeDasharray={C}
            strokeDashoffset={c ? (C * (1 - c.remaining / c.period)).toFixed(2) : 0}
          />
        </svg>
        <span>{c?.remaining ?? ''}</span>
      </span>
      <span className="copied" aria-hidden="true">
        COPIED
      </span>
    </button>
  );
});

type AddMode = 'uri' | 'secret' | 'new' | 'import' | null;

function AddAccount({
  first,
  onShown,
}: {
  first: boolean;
  onShown: (s: TotpShown & { title: string }) => void;
}) {
  const [mode, setMode] = useState<AddMode>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const secret = useRef<HTMLInputElement | HTMLTextAreaElement | null>(null);
  const label = useRef<HTMLInputElement | null>(null);
  const issuer = useRef<HTMLInputElement | null>(null);

  const add = async () => {
    setErr(null);
    setBusy(true);
    const lbl = label.current?.value ?? '';
    const iss = issuer.current?.value ?? '';
    try {
      if (mode === 'new') {
        const r = await mutate('vault', () =>
          crypto.vaultTotpNew(lbl || 'me', iss || 'PacCrypt', Date.now()),
        );
        onShown({ ...r, title: iss || 'PacCrypt' });
      } else {
        const input = secret.current?.value ?? '';
        if (secret.current) secret.current.value = '';
        await mutate('vault', () => crypto.vaultTotpAdd(input, lbl, iss, Date.now()));
      }
      void unlockAchievement('first-totp');
      logActivity('vault', 'Added an authenticator account');
      setMode(null);
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {first && !mode && (
        <EmptyState
          icon="clock"
          title="No codes yet"
          action="+ Add a code"
          onAction={() => setMode('secret')}
        >
          Open a site's “set up authenticator” page, then add the secret it shows you.
        </EmptyState>
      )}
      <div className="addacct">
        <button onClick={() => setMode(mode === 'uri' ? null : 'uri')} aria-pressed={mode === 'uri'}>
          Paste URI
        </button>
        <button onClick={() => setMode(mode === 'secret' ? null : 'secret')} aria-pressed={mode === 'secret'}>
          Enter secret
        </button>
        <button onClick={() => setMode(mode === 'new' ? null : 'new')} aria-pressed={mode === 'new'}>
          New + QR
        </button>
        <button onClick={() => setMode(mode === 'import' ? null : 'import')} aria-pressed={mode === 'import'}>
          Import file
        </button>
      </div>
      {mode === 'import' && <ImportFile onDone={() => setMode(null)} />}
      {mode && mode !== 'import' && (
        <div className="sub" style={{ padding: 12, marginTop: 10 }} id="addTotp">
          {mode === 'uri' && (
            <textarea
              ref={(el) => {
                secret.current = el;
              }}
              className="field"
              id="totpUri"
              rows={3}
              placeholder="otpauth://totp/…"
              aria-label="otpauth link"
              spellCheck={false}
            />
          )}
          {mode === 'secret' && (
            <input
              ref={(el) => {
                secret.current = el;
              }}
              className="field"
              id="totpSecret"
              placeholder="Base32 secret, e.g. JBSW Y3DP EHPK 3PXP"
              aria-label="Secret"
              autoComplete="off"
              spellCheck={false}
            />
          )}
          {mode !== 'uri' && (
            <div className="row" style={{ gap: 8, marginTop: 8 }}>
              <input
                ref={issuer}
                className="field"
                id="totpIssuer"
                placeholder={mode === 'new' ? 'Service (PacCrypt)' : 'Service, e.g. GitHub'}
                aria-label="Service"
              />
              <input
                ref={label}
                className="field"
                id="totpLabel"
                placeholder="Account, e.g. pixelfox"
                aria-label="Account name"
              />
            </div>
          )}
          {mode === 'new' && (
            <p className="tiny dim" style={{ marginTop: 8 }}>
              Makes a new 160-bit secret and shows its QR, for setting up a site that asks you to scan one.
            </p>
          )}
          <button
            className="btn pri sm"
            id="totpAdd"
            style={{ marginTop: 10 }}
            disabled={busy}
            onClick={() => void add()}
          >
            {mode === 'new' ? 'Create' : 'Add'}
          </button>
          {err && (
            <p className="status error small" role="alert">
              {err}
            </p>
          )}
        </div>
      )}
    </>
  );
}

function ShowQr({ shown, onClose }: { shown: TotpShown & { title: string }; onClose: () => void }) {
  return (
    <div className="sub qrpanel" id="totpQr">
      <Qr m={shown.qr} label={`QR code for ${shown.title}`} caption="Scan with an authenticator" />
      <p className="tiny dim">Or type the secret:</p>
      <code className="small" style={{ wordBreak: 'break-all' }}>
        {shown.secret.match(/.{1,4}/g)?.join(' ')}
      </code>
      <div>
        <button className="btn sm" onClick={onClose}>
          Hide
        </button>
      </div>
    </div>
  );
}

export function Authenticator() {
  const vault = useProfile((s) => s.items.vault);
  const items = useMemo(() => totpItems(vault), [vault]);
  const [shown, setShown] = useState<(TotpShown & { title: string }) | null>(null);
  const [edit, setEdit] = useState(false);
  const [sharing, setSharing] = useState<string | null>(null);
  const fields = useProfile((s) => s.fields);
  const stars = starred(fields, items);

  const show = async (it: Item) => setShown({ ...(await crypto.vaultTotpShow(it.id)), title: name(it) });
  const rename = (it: Item, label: string) =>
    void putItem('vault', { ...it, label, otpSecret: { $keep: true } });

  return (
    <div className="glass card y">
      <div className="hdr">
        <h3 style={{ color: 'var(--yellow)' }}>Authenticator</h3>
        {items.length > 0 && (
          <button className="pill" onClick={() => setEdit(!edit)} aria-pressed={edit}>
            {edit ? 'Done' : 'Edit'}
          </button>
        )}
      </div>
      {!edit && <Deck items={items} />}
      {items.length > 0 && <div className="label">All codes</div>}
      <div className="totps" id="totp">
        {items.map((it) =>
          edit ? (
            <div className="acct" key={it.id}>
              <span className="ic" style={{ background: colorFor(it.id) }}>
                {name(it)[0]}
              </span>
              <span className="grow">
                <span className="n">{name(it)}</span>
                <input
                  className="field"
                  defaultValue={String(it.label ?? '')}
                  aria-label={`Account name for ${name(it)}`}
                  onBlur={(e) => rename(it, e.target.value)}
                />
              </span>
              <button className="btn sm ghost" onClick={() => void show(it)}>
                QR
              </button>
              <HoldButton
                className="btn sm danger"
                onHeld={() => void deleteItem('vault', it.id)}
                label={`Delete ${name(it)}`}
              >
                Delete
              </HoldButton>
            </div>
          ) : (
            <div className="starred" key={it.id}>
              <CodeRow it={it} />
              <button
                className="star"
                aria-pressed={stars.includes(it)}
                aria-label={`Show ${name(it)} in Quick codes`}
                data-tip={stars.includes(it) ? 'Remove from Quick codes' : 'Show in Quick codes'}
                onClick={() => void toggleStar(it, items)}
              >
                <Pix id="star" size={24} />
              </button>
              <button
                className="star sharebtn"
                aria-expanded={sharing === it.id}
                aria-label={`Share ${name(it)}`}
                data-tip="Share this code for a while"
                onClick={() => setSharing(sharing === it.id ? null : it.id)}
              >
                <Pix id="share" size={24} />
              </button>
              {sharing === it.id && <ShareItem it={it} title={name(it)} onDone={() => setSharing(null)} />}
            </div>
          ),
        )}
      </div>
      {shown && <ShowQr shown={shown} onClose={() => setShown(null)} />}
      <AddAccount first={!items.length} onShown={setShown} />
    </div>
  );
}
