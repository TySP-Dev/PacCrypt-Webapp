import { HoldButton } from '../../components/HoldButton';
import { useRef, useState } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { QrMatrix, ShareCreated } from '../../crypto/types';
import { logActivity, mutate, putItem, reveal, useProfile, type Item } from '../../account/profile';
import { copyText } from '../../app/clipboard';
import { fmtBytes, pickFile, saveBlob } from '../../app/download';
import { unlock as unlockAchievement } from '../../app/rewards';
import { isMember, usePlatform } from '../../patchwork/store';
import { useSettings } from '../../state/settings';
import { GeneratorOptions } from '../passwords/GeneratorOptions';
import { PasswordField, usePasswordField } from '../passwords/PasswordField';
import { PixelText } from '../../theme/PixelText';
import { Qr } from '../vault/Qr';
import { spaced, useCodes } from '../vault/codes';
import { fmtExpiry, shareBase } from './fragment';
import { Pix } from '../../components/Pix';

const DAY = 86_400_000;

export function PacShareSend() {
  const platform = usePlatform();
  const member = isMember(platform);
  const nick = useProfile((s) => s.fields.nickname);
  const mib = useSettings((s) => s.settings.argon2MemoryMiB);
  const [kind, setKind] = useState<'file' | 'text'>('file');
  const [file, setFile] = useState<File | null>(null);
  const [release, setRelease] = useState(true);
  const [totp, setTotp] = useState(false);
  const [expiry, setExpiry] = useState(7);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [made, setMade] = useState<(ShareCreated & { link: string; qr: QrMatrix | null }) | null>(null);
  const text = useRef<HTMLTextAreaElement | null>(null);
  const p1 = usePasswordField();
  const p2 = usePasswordField();
  const [settings, setSettings] = useState(false);
  /** Generated passwords of the share just made, so they can still be copied. Only kept while it shows. */
  const [kept, setKept] = useState<{ label: string; pw: string }[]>([]);
  const note = useRef<HTMLInputElement | null>(null);
  const label = useRef<HTMLInputElement | null>(null);

  const build = async () => {
    setErr(null);
    setMade(null);
    setKept([]);
    const body = kind === 'text' ? (text.current?.value ?? '') : null;
    if (kind === 'file' && !file) return setErr('Choose a file to share.');
    if (kind === 'text' && !body) return setErr('Write the message to share.');
    const pickup = p1.input.current?.value ?? '';
    const enc = p2.input.current?.value ?? '';
    if (pickup.length < 6 || enc.length < 8)
      return setErr('Use a pickup password of 6+ characters and an encryption password of 8+.');
    if (pickup === enc)
      return setErr('Use two different passwords: the pickup password only opens the label.');
    const keep = [
      { label: 'pickup password', pw: pickup, made: p1.take().generated },
      { label: 'encryption password', pw: enc, made: p2.take().generated },
    ].filter((k) => k.made);
    setBusy(true);
    try {
      const blob = kind === 'text' ? new Blob([body!], { type: 'text/plain' }) : file!;
      // mutate() refreshes the vault view and schedules the save of the new share record.
      const r = await mutate('vault', () =>
        crypto.pacshareCreate(
          blob,
          {
            kind,
            name: kind === 'text' ? 'message.txt' : file!.name,
            mime: kind === 'text' ? 'text/plain' : file!.type,
            note: note.current?.value ?? '',
            sender:
              (typeof nick === 'string' && nick) ||
              (member ? (platform.player.displayName ?? platform.player.username ?? '') : 'A PacCrypt user'),
            label: label.current?.value || (kind === 'text' ? 'Message' : file!.name),
            pickupPassword: pickup,
            encryptionPassword: enc,
            release,
            totp,
            expires: expiry ? Date.now() + expiry * DAY : 0,
            alg: 'xchacha',
          },
          mib,
          Date.now(),
        ),
      );
      if (text.current) text.current.value = '';
      const link = r.fragment ? `${shareBase()}#${r.fragment}` : '';
      const qr = link && link.length < 1800 ? await crypto.qrMatrix(link) : null;
      if (!r.fragment) saveBlob(r.blob, `${r.shareId}.pacshare`);
      setMade({ ...r, link, qr });
      setKept(keep);
      void unlockAchievement('pacshare-sent');
      logActivity('share', `Created share ${r.shareId}`);
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div id="ps-send">
      <div className="seg" role="radiogroup" aria-label="What to share" style={{ marginBottom: 10 }}>
        {(['file', 'text'] as const).map((k) => (
          <button
            key={k}
            role="radio"
            aria-checked={kind === k}
            className={kind === k ? 'on' : ''}
            onClick={() => setKind(k)}
          >
            {k === 'file' ? 'File' : 'Text'}
          </button>
        ))}
      </div>
      {kind === 'file' ? (
        <button
          className="drop"
          id="psPick"
          style={{ padding: 18, width: '100%' }}
          onClick={() => void pickFile('*/*').then((f) => f && setFile(f))}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const f = e.dataTransfer.files[0];
            if (f) setFile(f);
          }}
        >
          <div className="e">
            <Pix id="box" size={24} />
          </div>
          <b>Drop a file or choose one</b>
          <div className="tiny">
            {file ? `${file.name} · ${fmtBytes(file.size)} selected` : 'Up to 256 MB'}
          </div>
        </button>
      ) : (
        <textarea
          ref={text}
          className="field"
          id="psText"
          rows={4}
          placeholder="The message to share"
          aria-label="Message to share"
        />
      )}
      <div className="twocol" style={{ marginTop: 12 }}>
        <div>
          <span className="label">Pickup password</span>
          <PasswordField
            field={p1}
            id="psPickup"
            label="Pickup password"
            settings={settings}
            onSettings={() => setSettings(!settings)}
            stack
            copy
          />
        </div>
        <div>
          <span className="label">Encryption password</span>
          <PasswordField
            field={p2}
            id="psEnc"
            label="Encryption password"
            settings={settings}
            onSettings={() => setSettings(!settings)}
            stack
            copy
          />
        </div>
      </div>
      {settings && (
        <div className="sub" style={{ padding: 12, marginTop: 8 }} id="psGenPanel">
          <GeneratorOptions
            onChange={() => {
              p1.refresh();
              p2.refresh();
            }}
          />
        </div>
      )}
      <div className="tiny dim" style={{ margin: '6px 2px 0' }}>
        The pickup password shows the details; the encryption password opens the contents. Send them through
        different channels.
      </div>
      <div className="twocol" style={{ marginTop: 8 }}>
        <input ref={label} className="field" placeholder="Label (optional)" aria-label="Label" />
        <input
          ref={note}
          className="field"
          placeholder="Note (optional)"
          aria-label="Note for the recipient"
          maxLength={500}
        />
      </div>
      <div className="set" style={{ borderTop: 0, marginTop: 4 }}>
        <span className="e">
          <Pix id="key" size={24} />
        </span>
        <div className="grow">
          <b>Require release code</b>
          <span>
            Kept only in your encrypted vault and needed to decrypt. Read it to them when they ask, or revoke
            the share first
          </span>
        </div>
        <label className="sw">
          <input
            type="checkbox"
            id="psRelease"
            checked={release}
            onChange={(e) => setRelease(e.target.checked)}
            aria-label="Require release code"
          />
          <span />
        </label>
      </div>
      {!member && (
        <div className="tiny" style={{ color: 'var(--orange)', margin: '0 2px 4px' }}>
          Guest mode: release codes are kept in this browser only. Sign in to keep them in your cloud saves.
        </div>
      )}
      <div className="set">
        <span className="e">
          <Pix id="clock" size={24} />
        </span>
        <div className="grow">
          <b>Also require an authenticator code</b>
          <span>
            Browser-checked only, so someone with a modified browser could skip it. Rotates every 30 s
          </span>
        </div>
        <span className="pill warn">browser-checked</span>
        <label className="sw">
          <input
            type="checkbox"
            id="psTotp"
            checked={totp}
            onChange={(e) => setTotp(e.target.checked)}
            aria-label="Also require an authenticator code"
          />
          <span />
        </label>
      </div>
      <div className="set">
        <span className="e">
          <Pix id="calendar" size={24} />
        </span>
        <div className="grow">
          <b>Expires</b>
          <span>PacCrypt won't open the share after this. It can't be changed later</span>
        </div>
        <div className="seg" role="radiogroup" aria-label="Expiry">
          {[1, 7, 30, 0].map((d) => (
            <button
              key={d}
              role="radio"
              aria-checked={expiry === d}
              className={expiry === d ? 'on' : ''}
              onClick={() => setExpiry(d)}
            >
              {d ? `${d}d` : 'never'}
            </button>
          ))}
        </div>
      </div>
      <div className="row wrap" style={{ marginTop: 12 }}>
        <button
          className="btn rainbow shiny"
          id="psBuild"
          data-rui="RainbowShineButton"
          disabled={busy}
          onClick={() => void build()}
        >
          {!busy && <Pix id="share" />} {busy ? 'Encrypting…' : 'Create share'}
        </button>
      </div>
      {err && (
        <p className="status error small" role="alert" id="psErr">
          {err}
        </p>
      )}
      {made && (
        <div className="sub" style={{ padding: 12, marginTop: 12 }} id="psMade">
          <b>
            Share <span className="sid">{made.shareId}</span> is ready
          </b>
          {kept.length > 0 && (
            <div className="explain" style={{ marginTop: 8 }} id="psKept">
              <span>
                <Pix id="key" size={24} />
              </span>
              <div>
                Copy the generated passwords now. They aren&apos;t saved, and the share can&apos;t be opened
                without them.
                <div className="row wrap" style={{ marginTop: 10, gap: 8 }}>
                  {kept.map((k) => (
                    <button
                      key={k.label}
                      className="btn sm"
                      onClick={() =>
                        void copyText(k.pw, { label: `Copied the ${k.label}`, clearAfterMs: 30_000 })
                      }
                    >
                      Copy {k.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}
          {made.link ? (
            <>
              <div className="lpwrap" data-rui="LinkPreview" style={{ marginTop: 8 }}>
                <div className="out" id="psLink" tabIndex={0} style={{ wordBreak: 'break-all' }}>
                  {made.link}
                </div>
                <div className="lpcard" aria-hidden="true">
                  <div className="lpthumb">
                    <svg width="40" height="40">
                      <use href="#i-logo" />
                    </svg>
                  </div>
                  <div className="lpbody">
                    <b>Someone sent you something private</b>Open in your browser. No account needed.
                    Decrypted on your device; nothing is uploaded.
                  </div>
                </div>
              </div>
              <div className="row wrap" style={{ marginTop: 8, gap: 8 }}>
                <button
                  className="btn sm"
                  onClick={() =>
                    void copyText(made.link, { label: 'Link copied (no passwords or release code in it)' })
                  }
                >
                  Copy link
                </button>
                <button
                  className="btn sm ghost"
                  onClick={() => saveBlob(made.blob, `${made.shareId}.pacshare`)}
                >
                  Also save as .pacshare
                </button>
              </div>
              {made.qr && (
                <div style={{ marginTop: 10, width: 160 }}>
                  <Qr m={made.qr} size={160} label={`QR code for share ${made.shareId}`} />
                </div>
              )}
              <div className="tiny dim" style={{ marginTop: 6 }}>
                The data rides in the link's #fragment, which browsers never send to a server. The release
                code is never in the link.
              </div>
            </>
          ) : (
            <p className="small" style={{ marginTop: 6 }}>
              Saved as <b>{made.shareId}.pacshare</b> ({fmtBytes(made.size)}). Send the file any way you like.
              If no download appeared, Patchwork blocked it: open PacCrypt with Direct play and try again.
              <button
                className="btn sm"
                style={{ marginLeft: 8 }}
                onClick={() => saveBlob(made.blob, `${made.shareId}.pacshare`)}
              >
                Save again
              </button>
            </p>
          )}
        </div>
      )}
    </div>
  );
}

const STATUS: Record<string, [string, string]> = {
  waiting: ['warn', 'waiting for release'],
  released: ['ok', 'released'],
  open: ['', 'two-password'],
  revoked: ['bad', 'revoked'],
};

function ShareRow({ it }: { it: Item }) {
  const [code, setCode] = useState<string | null>(null);
  const otp = useCodes((s) => s.codes[it.id]);
  const status = String(it.status ?? 'waiting');
  const revoked = status === 'revoked';
  const [cls, txt] = STATUS[status] ?? ['', status];
  const expires = Number(it.expires ?? 0);
  const [now] = useState(() => Date.now());
  const expired = expires > 0 && now > expires;
  const update = (patch: Record<string, unknown>) => void putItem('vault', { ...it, ...patch });
  const show = async () => {
    if (code) return setCode(null);
    setCode(await reveal('vault', it.id, 'releaseCode'));
  };
  return (
    <div
      className={`sub share${revoked ? ' revoked' : ''}${code ? ' show' : ''}`}
      data-share={String(it.shareId)}
    >
      <div className="row wrap">
        <span className="sid">{String(it.shareId)}</span>
        <b className="grow">{String(it.label ?? '')}</b>
        <span className={`pill ${expired ? 'bad' : cls}`}>{expired ? 'expired' : txt}</span>
      </div>
      <div className="tiny dim" style={{ marginTop: 6 }}>
        {fmtBytes(Number(it.size ?? 0))} · {String(it.delivery) === 'link' ? 'link' : '.pacshare'} · created{' '}
        {fmtExpiry(Number(it.created ?? 0))} ·{' '}
        {revoked ? 'release code deleted' : `expires ${fmtExpiry(expires)}`}
        {it.totp ? ' · + authenticator' : ''}
      </div>
      {!revoked && otp && (
        <div className="sotp">
          <Pix id="clock" /> Authenticator code{' '}
          <span className={`code${otp.remaining <= 5 ? ' warn' : ''}`} data-share-otp>
            {spaced(otp.code)}
          </span>
          <span>{otp.remaining}s</span>
        </div>
      )}
      {!revoked && code && (
        <div className="relcode" style={{ display: 'block' }}>
          <span className="tiny dim">Release code for {String(it.shareId)}</span>
          <div className="relpx">
            <PixelText text={code} px={4} color="#ffd400" label={false} />
            <span className="sr" data-release-code>
              {code}
            </span>
          </div>
          <button
            className="btn sm"
            onClick={() => void copyText(code, { label: 'Release code copied', clearAfterMs: 60_000 })}
          >
            Copy
          </button>
        </div>
      )}
      {!revoked && (
        <div className="acts2">
          {it.release ? (
            <button className="btn sm y" onClick={() => void show()}>
              {code ? 'Hide release code' : 'Show release code'}
            </button>
          ) : null}
          {status === 'waiting' && (
            <button className="btn sm" onClick={() => update({ status: 'released' })}>
              Mark released
            </button>
          )}
          {it.release && status === 'waiting' ? (
            <HoldButton
              className="btn sm danger"
              onHeld={() => {
                setCode(null);
                update({ status: 'revoked', releaseCode: null, otpSecret: null });
                logActivity('share', `Revoked share ${String(it.shareId)}`);
              }}
            >
              Revoke
            </HoldButton>
          ) : null}
        </div>
      )}
    </div>
  );
}

export function MyShares() {
  const vault = useProfile((s) => s.items.vault);
  const cloud = useProfile((s) => s.backend === 'cloud');
  const shares = vault
    .filter((i) => i.type === 'share')
    .sort((a, b) => Number(b.created ?? 0) - Number(a.created ?? 0));
  return (
    <>
      <div className="hdr" style={{ margin: '20px 0 10px' }}>
        <h3 style={{ color: 'var(--yellow)' }}>My shares</h3>
        <span className="pill vio">
          <Pix id="lock" /> {cloud ? 'synced' : 'this device only'}
        </span>
      </div>
      <div id="shares">
        {shares.length === 0 && (
          <p className="small dim">Shares you create show here, with their release codes.</p>
        )}
        {shares.map((s) => (
          <ShareRow key={s.id} it={s} />
        ))}
      </div>
      <div className="tiny dim" style={{ marginTop: 8 }}>
        Release or revoke from any of your devices. Revoke only works before you hand the code out. An expiry
        date can't be changed once a share is sent, so make a new share to give someone more time. If you lose
        both your passphrase and your recovery code, shares that are still waiting can never be opened.
      </div>
    </>
  );
}
