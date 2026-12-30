import type { QrMatrix, ShareCreated } from '../../crypto/types';
import { reveal, useProfile } from '../../account/profile';
import { fmtBytes, saveBlob } from '../../app/download';
import { Pix } from '../../components/Pix';
import { SecretRow, ValueRow } from '../../components/SecretRow';
import { ReadyHead } from '../../components/ReadyHead';
import { useNav } from '../../state/nav';
import { Qr } from '../vault/Qr';
import { fmtExpiry } from './fragment';
import { emailLink, type Hosted } from './hosted';
import { useAccount } from '../../account/native';
import { useAct } from '../profile/useAct';
import { useState } from 'react';
import { toast } from '../../state/toasts';

export interface MadeShare extends ShareCreated {
  link: string;
  qr: QrMatrix | null;
  release: boolean;
  /** Where it is on PacCrypt's server, if it is there. */
  hosted: Hosted | null;
  /** When it stops working, in plain words. */
  until: string;
  /** When a 2FA code that goes along with a login stops. */
  codeUntil: string | null;
  /** Generated passwords. They are in this screen's memory and nowhere else. */
  kept: { label: string; pw: string }[];
}

export const untilText = (expires: number, soon: boolean) =>
  soon
    ? `Until ${new Date(expires).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`
    : expires
      ? `Expires ${fmtExpiry(expires)}`
      : 'Never expires';

/** Has the server email the link. Never the passwords: one email would then open the share. */
function EmailIt({ id }: { id: string }) {
  const on = useAccount((s) => !!s.config?.share.email);
  const [to, setTo] = useState('');
  const { busy, act } = useAct();
  if (!on) return null;
  const send = () =>
    act(async () => {
      const list = to.split(/[\s,;]+/).filter(Boolean);
      if (!list.length) throw new Error('Enter an email address.');
      const r = await emailLink(id, list);
      setTo(r.failed.join(', '));
      if (r.sent) toast(`Sent to ${r.sent} ${r.sent === 1 ? 'person' : 'people'}.`, { kind: 'ok' });
      if (r.failed.length)
        throw new Error(`Not sent to ${r.failed.join(', ')}. They may not want emails from PacCrypt.`);
    });
  return (
    <section id="psEmail">
      <label className="label" htmlFor="psEmailTo">
        Or email the link
      </label>
      <div className="withbtns">
        <input
          className="field"
          id="psEmailTo"
          type="email"
          multiple
          value={to}
          autoComplete="off"
          aria-describedby="psEmailHint"
          onChange={(e) => setTo(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && void send()}
        />
        <span className="in">
          <button className="btn sm y" id="psEmailGo" disabled={busy} onClick={() => void send()}>
            {busy ? 'Sending…' : 'Send'}
          </button>
        </span>
      </div>
      <p className="tiny dim" id="psEmailHint">
        Up to 10 addresses, with commas between them. The email has the link and your username, and{' '}
        <b>never the passwords or the release code</b>: give those another way. Addresses aren&apos;t kept.
      </p>
    </section>
  );
}

/** The finished share: what to send, and what to hand over some other way. */
export function ShareReady({ made, onDone }: { made: MadeShare; onDone: () => void }) {
  const go = useNav((s) => s.go);
  const file = `${made.shareId}.pacshare`;
  // The entry goes when the share expires or is revoked, or the player deletes it.
  const entry = useProfile((s) => s.items.vault.find((i) => i.id === made.savedId));
  const ends = Number(entry?.expires ?? 0);
  return (
    <div id="psMade" className="ready">
      <ReadyHead title="Your share is ready">
        <span className="pill sid">{made.shareId}</span>
        <span className="pill">{made.until}</span>
        {made.codeUntil && <span className="pill">2FA code: {made.codeUntil.toLowerCase()}</span>}
        {made.release && <span className="pill warn">needs a release code</span>}
      </ReadyHead>

      <section>
        <span className="label">1 · Send this</span>
        <div className={made.qr ? 'sendthis' : undefined}>
          <div className="stackrows">
            {made.link ? (
              <ValueRow
                id="psLink"
                label="Link"
                value={made.link}
                copied="Link copied (no passwords or release code in it)"
              />
            ) : (
              <ValueRow
                label={`File · ${fmtBytes(made.size)}`}
                value={file}
                action={
                  <button className="btn sm" onClick={() => saveBlob(made.blob, file)}>
                    Save again
                  </button>
                }
              />
            )}
            {made.link && (
              <button className="btn sm ghost" onClick={() => saveBlob(made.blob, file)}>
                Save .pacshare
              </button>
            )}
            <p className="tiny dim">
              {made.hosted
                ? `The encrypted file is on PacCrypt's server until ${fmtExpiry(Date.parse(made.hosted.expiresAt))}${made.hosted.maxDownloads ? `, for ${made.hosted.maxDownloads} ${made.hosted.maxDownloads === 1 ? 'download' : 'downloads'}` : ''}. The server can't open it: the passwords and release code are not in the link.`
                : made.link
                  ? 'Everything is inside the link, encrypted. It never reaches a server, and the passwords and release code are not in it.'
                  : 'Send the file any way you like. If no download appeared, press Save again.'}
            </p>
          </div>
          {made.qr && <Qr m={made.qr} label={`QR code for share ${made.shareId}`} caption="Scan to open" />}
        </div>
      </section>

      {made.hosted && <EmailIt id={made.hosted.id} />}

      <section>
        <span className="label">2 · Send the passwords another way</span>
        {made.kept.length > 0 && (
          <div className="pair" id="psKept">
            {made.kept.map((k) => (
              <SecretRow
                key={k.label}
                label={k.label}
                load={() => Promise.resolve(k.pw)}
                copied={`Copied the ${k.label.toLowerCase()}`}
              />
            ))}
          </div>
        )}
        {entry ? (
          <div className="row between wrap savednote" id="psSaved">
            <span className="small">
              <Pix id="check" /> Saved in your vault, under Logins
              {ends > 0 && ` until ${fmtExpiry(ends)}`}
            </span>
            <button className="btn sm ghost" onClick={() => go('vault', made.savedId, 'logins')}>
              View in vault
            </button>
          </div>
        ) : (
          <p className="tiny dim">
            {made.savedId
              ? 'The passwords saved for this share were deleted from your vault.'
              : made.kept.length > 0
                ? "Copy the generated passwords now. They aren't saved, and the share can't be opened without them."
                : "The share can't be opened without the two passwords you typed, and they aren't saved."}
          </p>
        )}
      </section>

      {made.release && (
        <section>
          <span className="label">3 · Hand this out last</span>
          <SecretRow
            label="Release code"
            load={() => reveal('vault', made.itemId, 'releaseCode')}
            copied="Copied the release code"
          />
          <p className="tiny dim">
            Give it to them when they ask for it. It stays in your vault, under My shares.
          </p>
        </section>
      )}

      <button className="btn sm y" id="psAgain" onClick={onDone}>
        Make another share
      </button>
    </div>
  );
}
