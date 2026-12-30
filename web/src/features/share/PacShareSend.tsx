import { HoldButton } from '../../components/HoldButton';
import { useRef, useState, type ReactNode } from 'react';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { ShareCreateOptions } from '../../crypto/types';
import { logActivity, mutate, putItem, reveal, useProfile, type Item } from '../../account/profile';
import { copyText } from '../../app/clipboard';
import { fmtBytes, saveBlob } from '../../app/download';
import { unlock as unlockAchievement } from '../../app/rewards';
import { useMe } from '../../account/who';
import { useAccount } from '../../account/native';
import { canHost, upload, type Hosted } from './hosted';
import { toast } from '../../state/toasts';
import { useSettings } from '../../state/settings';
import { GeneratorOptions } from '../passwords/GeneratorOptions';
import { PasswordField, usePasswordField } from '../passwords/PasswordField';
import { PixelText } from '../../theme/PixelText';
import { spaced, useCodes } from '../vault/codes';
import { revokeShare } from './ended';
import { isExpired, statusOf, useShares } from './active';
import { attach, codeOnly, minutesText, useAttached, useCodeRelease, type Attached } from './attached';
import { fmtExpiry, shareBase } from './fragment';
import { DOWNLOADS, EXPIRIES, setShareOptions, useShareOptions } from './options';
import { ShareReady, untilText, type MadeShare } from './ShareReady';
import { FileDrop } from '../../components/FileDrop';
import { FileRow } from '../../components/FileRow';
import { Pix } from '../../components/Pix';
import { addFiles, countText, totalOf } from './files';
import { ValueRow } from '../../components/SecretRow';
import { SettingsButton } from '../../components/SettingsButton';

const DAY = 86_400_000;

const expiryText = (days: number) =>
  days ? `Expires in ${days} day${days === 1 ? '' : 's'}` : 'Never expires';

/** Everything about how a share is made, in one place. */
function PacShareSettings({ entry, onGenerator }: { entry: Attached | null; onGenerator: () => void }) {
  const o = useShareOptions();
  const [codeRelease, setCodeRelease] = useCodeRelease();
  const timed = codeOnly(entry);
  const release = timed ? codeRelease : o.release;
  const account = useMe().kind === 'account';
  const maxHours = useAccount((s) => s.config?.share.maxHours);
  return (
    <div className="sub settings" id="psSettings">
      {!entry && (
        <div className="set">
          <span className="e">
            <Pix id="box" size={24} />
          </span>
          <div className="grow">
            <b>What to share</b>
            <span>Files of up to 256 MB in all, or a message you write here</span>
          </div>
          <div className="seg" role="radiogroup" aria-label="What to share">
            {(['file', 'text'] as const).map((k) => (
              <button
                key={k}
                role="radio"
                aria-checked={o.kind === k}
                className={o.kind === k ? 'on' : ''}
                onClick={() => setShareOptions({ kind: k })}
              >
                {k === 'file' ? 'File' : 'Text'}
              </button>
            ))}
          </div>
        </div>
      )}
      {account && (
        <div className="set">
          <span className="e">
            <Pix id="link" size={24} />
          </span>
          <div className="grow">
            <b>Keep it on PacCrypt&apos;s server</b>
            <span>
              Encrypted on this device first. Gives a short link for any size
              {maxHours ? `, for up to ${Math.round(maxHours / 24)} days` : ''}
            </span>
          </div>
          <label className="sw">
            <input
              type="checkbox"
              id="psHost"
              checked={o.host}
              onChange={(e) => setShareOptions({ host: e.target.checked })}
              aria-label="Keep the share on PacCrypt's server"
            />
            <span />
          </label>
        </div>
      )}
      {account && o.host && (
        <div className="set">
          <span className="e">
            <Pix id="down" size={24} />
          </span>
          <div className="grow">
            <b>Downloads</b>
            <span>The link stops working after this many</span>
          </div>
          <div className="seg" role="radiogroup" aria-label="Downloads">
            {DOWNLOADS.map((n) => (
              <button
                key={n}
                role="radio"
                aria-checked={o.downloads === n}
                className={o.downloads === n ? 'on' : ''}
                onClick={() => setShareOptions({ downloads: n })}
              >
                {n || 'any'}
              </button>
            ))}
          </div>
        </div>
      )}
      <div className="set">
        <span className="e">
          <Pix id="key" size={24} />
        </span>
        <div className="grow">
          <b>Release code</b>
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
            onChange={(e) =>
              timed ? setCodeRelease(e.target.checked) : setShareOptions({ release: e.target.checked })
            }
            aria-label="Require release code"
          />
          <span />
        </label>
      </div>
      <div className="set">
        <span className="e">
          <Pix id="clock" size={24} />
        </span>
        <div className="grow">
          <b>Authenticator code</b>
          <span>
            Changes every 30 s. Only their browser checks it, so someone with a modified browser could skip it
          </span>
        </div>
        <label className="sw">
          <input
            type="checkbox"
            id="psTotp"
            checked={o.totp}
            onChange={(e) => setShareOptions({ totp: e.target.checked })}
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
          <span>
            {timed
              ? 'A 2FA code stops at the time you chose'
              : "PacCrypt won't open the share after this. It can't be changed later"}
          </span>
        </div>
        {!timed && (
          <div className="seg" role="radiogroup" aria-label="Expiry">
            {EXPIRIES.map((d) => (
              <button
                key={d}
                role="radio"
                aria-checked={o.expiry === d}
                className={o.expiry === d ? 'on' : ''}
                onClick={() => setShareOptions({ expiry: d })}
              >
                {d ? `${d}d` : 'never'}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="set below">
        <span className="e">
          <Pix id="vault" size={24} />
        </span>
        <div className="grow">
          <b>Save passwords to your vault</b>
          <span>
            Both, in one entry under Logins, deleted when the share expires or you revoke it. &quot;If
            generated&quot; means when Generate made one of them
          </span>
        </div>
        <div className="seg" role="radiogroup" aria-label="Save passwords to your vault">
          {(
            [
              ['generated', 'If generated'],
              ['always', 'Always'],
              ['never', 'Never'],
            ] as const
          ).map(([k, text]) => (
            <button
              key={k}
              role="radio"
              aria-checked={o.keep === k}
              className={o.keep === k ? 'on' : ''}
              onClick={() => setShareOptions({ keep: k })}
            >
              {text}
            </button>
          ))}
        </div>
      </div>
      <div className="set" id="psGenPanel">
        <span className="e">
          <Pix id="digits" size={24} />
        </span>
        <div className="grow">
          <b>Password generator</b>
          <span>For both passwords. The same settings as in Tools and the vault</span>
        </div>
        <GeneratorOptions onChange={onGenerator} />
      </div>
    </div>
  );
}

/** `header` draws the card's header with the Settings button in it. */
export function PacShareSend({ header }: { header: (settings?: ReactNode) => ReactNode }) {
  const me = useMe();
  const nick = useProfile((s) => s.fields.nickname);
  const mib = useSettings((s) => s.settings.argon2MemoryMiB);
  const o = useShareOptions();
  const entry = useAttached((s) => s.entry);
  const [codeRelease] = useCodeRelease();
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState<string | false>(false);
  const [err, setErr] = useState<string | null>(null);
  const [made, setMade] = useState<MadeShare | null>(null);
  const text = useRef<HTMLTextAreaElement | null>(null);
  const p1 = usePasswordField();
  const p2 = usePasswordField();
  const [settings, setSettings] = useState(false);
  const note = useRef<HTMLInputElement | null>(null);
  const label = useRef<HTMLInputElement | null>(null);
  const kind = o.kind;
  const release = codeOnly(entry) ? codeRelease : o.release;

  // Sharing another entry from the vault while an old result is still on screen.
  const [last, setLast] = useState(entry);
  if (entry !== last) {
    setLast(entry);
    if (entry) setMade(null);
  }

  const pick = (f: File[]) => {
    setFiles(f);
    setErr(null);
  };

  const build = async () => {
    setErr(null);
    const body = !entry && kind === 'text' ? (text.current?.value ?? '') : null;
    if (!entry && kind === 'file' && !files.length) return setErr('Choose a file to share.');
    if (!entry && kind === 'text' && !body) return setErr('Write the message to share.');
    const pickup = p1.input.current?.value ?? '';
    const enc = p2.input.current?.value ?? '';
    if (pickup.length < 6 || enc.length < 8)
      return setErr('Use a pickup password of 6+ characters and an encryption password of 8+.');
    if (pickup === enc)
      return setErr('Use two different passwords: the pickup password only opens the label.');
    const kept = [
      { label: 'Pickup password', pw: pickup, made: p1.generated },
      { label: 'Encryption password', pw: enc, made: p2.generated },
    ].filter((k) => k.made);
    setBusy('Encrypting…');
    try {
      const now = Date.now();
      const minutes = entry?.minutes ?? 0;
      const expires = codeOnly(entry) ? now + minutes * 60_000 : o.expiry ? now + o.expiry * DAY : 0;
      const one = files.length === 1 ? files[0]! : null;
      const name = entry
        ? entry.title
        : kind === 'text'
          ? 'message.txt'
          : (one?.name ?? countText(files.length));
      const opts: ShareCreateOptions = {
        // The core sets the kind, name and type of a vault entry itself.
        // One file is sent as it always was, so older versions open it too.
        kind: entry ? 'item' : kind === 'file' && !one ? 'files' : kind,
        name: entry ? '' : name,
        mime: entry ? '' : kind === 'text' ? 'text/plain' : (one?.type ?? ''),
        note: note.current?.value ?? '',
        sender: (typeof nick === 'string' && nick) || (me.kind === 'guest' ? 'A PacCrypt user' : me.name),
        label: label.current?.value || (!entry && kind === 'text' ? 'Message' : name),
        pickupPassword: pickup,
        encryptionPassword: enc,
        release,
        totp: o.totp,
        expires,
        alg: 'xchacha',
        savePasswords: o.keep === 'always' || (o.keep === 'generated' && kept.length > 0),
      };
      // mutate() refreshes the vault view and schedules the save of the new share record.
      const r = await mutate('vault', () =>
        entry
          ? crypto.pacshareCreateItem(entry.id, entry.codeId, minutes, opts, mib, now)
          : crypto.pacshareCreate(
              body !== null ? new Blob([body], { type: 'text/plain' }) : (one ?? files),
              opts,
              mib,
              now,
            ),
      );
      let hosted: Hosted | null = null;
      if (o.host && canHost()) {
        setBusy('Uploading…');
        try {
          hosted = await upload(r.blob, expires, o.downloads);
          const it = useProfile.getState().items.vault.find((i) => i.id === r.itemId);
          if (it)
            await putItem('vault', { ...it, delivery: 'link', hosted: hosted.id }).catch(() => undefined);
        } catch (e) {
          // The share itself is fine: it goes out the way it does without a server.
          toast(`It isn't on the server: ${describeError(e)} Send it as shown here instead.`, {
            kind: 'warn',
          });
        }
      }
      const link = hosted?.url ?? (r.fragment ? `${shareBase()}#${r.fragment}` : '');
      const qr = link && link.length < 1500 ? await crypto.qrMatrix(link) : null;
      if (!link) saveBlob(r.blob, `${r.shareId}.pacshare`);
      p1.take();
      p2.take();
      setFiles([]);
      setSettings(false);
      attach(null);
      setMade({
        ...r,
        link,
        qr,
        release,
        hosted,
        until: untilText(expires, codeOnly(entry)),
        codeUntil: entry?.codeId ? untilText(now + minutes * 60_000, true) : null,
        kept,
      });
      void unlockAchievement('pacshare-sent');
      logActivity('share', `Created share ${r.shareId}`);
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  if (made)
    return (
      <>
        {header()}
        <ShareReady made={made} onDone={() => setMade(null)} />
      </>
    );

  const summary = [
    entry
      ? entry.codeId
        ? 'Login'
        : entry.what
      : kind === 'file'
        ? files.length > 1
          ? countText(files.length)
          : 'File'
        : 'Text',
    `Release code ${release ? 'on' : 'off'}`,
    o.totp && 'Authenticator code on',
    entry?.codeId && `2FA code for ${minutesText(entry.minutes)}`,
    codeOnly(entry) ? `Ends after ${minutesText(entry!.minutes)}` : expiryText(o.expiry),
  ].filter(Boolean);

  return (
    <>
      {header(
        <SettingsButton
          id="psSettingsBtn"
          text="Settings"
          label="PacShare settings"
          open={settings}
          onClick={() => setSettings(!settings)}
        />,
      )}
      <div id="ps-send" className="stackrows">
        {settings && (
          <PacShareSettings
            entry={entry}
            onGenerator={() => {
              p1.refresh();
              p2.refresh();
            }}
          />
        )}
        {entry ? (
          <ValueRow
            id="psEntry"
            label={`Sharing · ${entry.what}`}
            value={entry.title}
            action={
              <button className="btn sm ghost" onClick={() => attach(null)}>
                Remove
              </button>
            }
          />
        ) : kind === 'file' ? (
          <div id="psFiles">
            {files.length > 0 && (
              <>
                <div className="row between">
                  <b className="small okline" role="status">
                    <Pix id="check" /> {countText(files.length)} ready
                    <span className="dim nowrap"> · {fmtBytes(totalOf(files))} of 256 MB</span>
                  </b>
                  {files.length > 1 && (
                    <button className="linkish tiny" onClick={() => pick([])}>
                      Remove all
                    </button>
                  )}
                </div>
                <ul className="list files scrolls" tabIndex={0} aria-label="Files to share">
                  {files.map((f) => (
                    <FileRow
                      key={`${f.name}/${f.size}/${f.lastModified}`}
                      name={f.name}
                      size={f.size}
                      ready
                      onRemove={busy ? undefined : () => pick(files.filter((x) => x !== f))}
                    />
                  ))}
                </ul>
              </>
            )}
            <FileDrop
              id="psPick"
              icon="box"
              title={files.length ? 'Add more files' : 'Drop files or choose them'}
              hint="Up to 256 MB in all"
              slim={files.length > 0}
              disabled={!!busy}
              onFiles={(more) => {
                const r = addFiles(files, more);
                setFiles(r.files);
                setErr(r.problem);
              }}
            />
          </div>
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
        <button className="linkish tiny" id="psSummary" onClick={() => setSettings(!settings)}>
          {summary.join(' · ')}
        </button>
        <div className="twocol">
          <div>
            <span className="label">Pickup password</span>
            <PasswordField field={p1} id="psPickup" label="Pickup password" />
          </div>
          <div>
            <span className="label">Encryption password</span>
            <PasswordField field={p2} id="psEnc" label="Encryption password" />
          </div>
        </div>
        <p className="tiny dim">
          The pickup password shows the details; the encryption password opens the contents. Send them through
          different channels.
        </p>
        <div className="twocol">
          <input ref={label} className="field" placeholder="Label (optional)" aria-label="Label" />
          <input
            ref={note}
            className="field"
            placeholder="Note (optional)"
            aria-label="Note for the recipient"
            maxLength={500}
          />
        </div>
        {me.kind === 'guest' && release && (
          <p className="tiny warntext">
            Guest mode: release codes are kept in this browser only. Create an account to keep them safe.
          </p>
        )}
        <div className="row wrap">
          <button
            className="btn rainbow shiny"
            id="psBuild"
            data-rui="RainbowShineButton"
            disabled={!!busy}
            onClick={() => void build()}
          >
            {!busy && <Pix id="share" />} {busy || 'Create share'}
          </button>
        </div>
        {err && (
          <p className="status error small" role="alert" id="psErr">
            {err}
          </p>
        )}
      </div>
    </>
  );
}

const STATUS: Record<string, [string, string]> = {
  waiting: ['warn', 'waiting for release'],
  released: ['ok', 'released'],
  open: ['', 'two-password'],
  revoked: ['bad', 'revoked'],
};

function ShareRow({ it, now }: { it: Item; now: number }) {
  const [code, setCode] = useState<string | null>(null);
  const otp = useCodes((s) => s.codes[it.id]);
  const status = statusOf(it);
  const revoked = status === 'revoked';
  const [cls, txt] = STATUS[status] ?? ['', status];
  const expires = Number(it.expires ?? 0);
  const expired = !revoked && isExpired(it, now);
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
        {it.kind === 'files' && `${String(it.name)} · `}
        {fmtBytes(Number(it.size ?? 0))} · {String(it.delivery) === 'link' ? 'link' : '.pacshare'} · created{' '}
        {fmtExpiry(Number(it.created ?? 0))} ·{' '}
        {revoked ? 'release code deleted' : `${expired ? 'expired' : 'expires'} ${fmtExpiry(expires)}`}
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
          {(it.release && status === 'waiting') || it.hosted ? (
            <HoldButton
              className="btn sm danger"
              onHeld={() => {
                setCode(null);
                void revokeShare(it).catch((e: unknown) => toast(describeError(e), { kind: 'error' }));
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
  const cloud = useProfile((s) => s.backend === 'cloud');
  const { active, past, now } = useShares();
  const [showPast, setShowPast] = useState(false);
  return (
    <>
      <div className="hdr" style={{ margin: '20px 0 10px' }}>
        <h3 style={{ color: 'var(--yellow)' }}>My shares</h3>
        <span className="pill vio">
          <Pix id="lock" /> {cloud ? 'synced' : 'this device only'}
        </span>
      </div>
      <div id="shares">
        {active.length === 0 && (
          <p className="small dim">
            {past.length ? 'No active shares.' : 'Shares you create show here, with their release codes.'}
          </p>
        )}
        {active.map((s) => (
          <ShareRow key={s.id} it={s} now={now} />
        ))}
      </div>
      {past.length > 0 && (
        <>
          <button
            className="btn sm ghost pastbtn"
            id="pastBtn"
            aria-expanded={showPast}
            onClick={() => setShowPast(!showPast)}
          >
            Past shares · {past.length} <Pix id={showPast ? 'up' : 'down'} />
          </button>
          {showPast && (
            <div id="pastShares">
              {past.map((s) => (
                <ShareRow key={s.id} it={s} now={now} />
              ))}
            </div>
          )}
        </>
      )}
      <div className="tiny dim" style={{ marginTop: 8 }}>
        Release or revoke from any of your devices. Revoking a share on PacCrypt&apos;s server deletes it
        there. Any other share can only be revoked before you hand the code out. Passwords saved in your vault
        are deleted when their share expires or is revoked. An expiry date can't be changed once a share is
        sent, so make a new share to give someone more time. If you lose both your password and your recovery
        code, shares that are still waiting can never be opened.
      </div>
    </>
  );
}
