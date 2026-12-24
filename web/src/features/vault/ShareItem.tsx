import { useEffect, useState } from 'react';
import { useProfile, type Item } from '../../account/profile';
import { Pix } from '../../components/Pix';
import { describeError } from '../../crypto/rpc';
import { isMember, usePlatform } from '../../patchwork/store';
import { useNav } from '../../state/nav';
import { toast } from '../../state/toasts';
import { attach, minutesText } from '../share/attached';
import { totpItems } from './codes';
import { codeFor } from './matchCode';
import { FriendPick } from '../share/chat/FriendPick';
import { isOnline, pubOf, sendItem, startChat, useChat } from '../share/chat/service';

const TIMES = [5, 15, 60, 240];
/** The most codes that fit in a chat message and in a link. */
const MAX_CHAT = 240;
const MAX_LINK = 480;
const WHAT: Record<string, string> = { login: 'Login', wifi: 'Wi-Fi network', totp: '2FA code' };

/** Asks how to share a vault entry, in place: encrypted chat, or PacShare. */
export function ShareItem({ it, title, onDone }: { it: Item; title: string; onDone: () => void }) {
  const go = useNav((s) => s.go);
  const vault = useProfile((s) => s.items.vault);
  const codes = it.type === 'login' ? totpItems(vault) : [];
  const [withCode, setWithCode] = useState(false);
  const [picked, setPicked] = useState(() => codeFor(it, codes)?.id ?? '');
  const code = withCode ? codes.find((c) => c.id === picked) : undefined;
  const timed = it.type === 'totp' || withCode;
  const [how, setHow] = useState<'chat' | 'link'>('chat');
  const [time, setTime] = useState<number | 'custom'>(15);
  const [custom, setCustom] = useState('30');
  const minutes = !timed ? 0 : time === 'custom' ? Number(custom) : time;
  const max = how === 'chat' ? MAX_CHAT : MAX_LINK;
  const badTime = timed && !(Number.isInteger(minutes) && minutes >= 1 && minutes <= max);

  const ready = !badTime && (!withCode || !!code);

  return (
    <div className="sub shareitem stackrows" data-share-item={it.id}>
      <div>
        <span className="label">Share {title}</span>
        <div className="seg" role="radiogroup" aria-label="How to share">
          <button
            role="radio"
            aria-checked={how === 'chat'}
            className={how === 'chat' ? 'on' : ''}
            onClick={() => setHow('chat')}
          >
            Encrypted chat
          </button>
          <button
            role="radio"
            aria-checked={how === 'link'}
            className={how === 'link' ? 'on' : ''}
            onClick={() => setHow('link')}
          >
            {it.type === 'totp' ? 'PacShare link' : 'PacShare link or file'}
          </button>
        </div>
      </div>
      {codes.length > 0 && (
        <div>
          <div className="set">
            <span className="e">
              <Pix id="clock" size={24} />
            </span>
            <div className="grow">
              <b>Add a 2FA code</b>
              <span>Goes in the same message or link, for as long as you choose</span>
            </div>
            <label className="sw">
              <input
                type="checkbox"
                id="shareCode"
                checked={withCode}
                onChange={(e) => setWithCode(e.target.checked)}
                aria-label="Add a 2FA code"
              />
              <span />
            </label>
          </div>
          {withCode && (
            <select
              className="field wide"
              id="shareCodeId"
              aria-label="Which 2FA code"
              value={code?.id ?? ''}
              onChange={(e) => setPicked(e.target.value)}
            >
              <option value="" disabled>
                Choose a 2FA code
              </option>
              {codes.map((c) => (
                <option key={c.id} value={c.id}>
                  {[c.issuer, c.label].filter(Boolean).join(' · ') || 'Account'}
                </option>
              ))}
            </select>
          )}
        </div>
      )}
      {timed && (
        <div>
          <span className="label">For how long</span>
          <div className="seg" role="radiogroup" aria-label="For how long">
            {[...TIMES, 'custom' as const].map((t) => (
              <button
                key={t}
                role="radio"
                aria-checked={time === t}
                className={time === t ? 'on' : ''}
                onClick={() => setTime(t)}
              >
                {t === 'custom' ? 'Custom' : minutesText(t)}
              </button>
            ))}
          </div>
          {time === 'custom' && (
            <input
              className="field"
              id="shareMinutes"
              inputMode="numeric"
              aria-label="Minutes"
              aria-invalid={badTime}
              value={custom}
              maxLength={3}
              onChange={(e) => setCustom(e.target.value.replace(/\D/g, ''))}
            />
          )}
          <p className={`tiny ${badTime ? 'warntext' : 'dim'}`}>
            {badTime
              ? `Choose 1 to ${max} minutes (${minutesText(max)}).`
              : withCode
                ? "They see the live code until then, never the secret behind it. The login stays after that, and it can't be taken back."
                : "They see the live code until then, never the secret behind it. It can't be taken back once sent."}
          </p>
        </div>
      )}
      {how === 'chat' ? (
        <ToFriend
          it={it}
          title={title}
          codeId={code?.id ?? null}
          minutes={minutes}
          ready={ready}
          onDone={onDone}
        />
      ) : (
        <>
          <p className="tiny dim">
            For anyone, with or without a Patchwork account. You set two passwords next, and they need both.
          </p>
          <div className="row formacts">
            <button
              className="btn sm pri"
              data-share-link
              disabled={!ready}
              onClick={() => {
                attach({
                  id: it.id,
                  title,
                  what: code ? 'Login with 2FA code' : (WHAT[String(it.type)] ?? 'Entry'),
                  codeId: code?.id ?? null,
                  minutes,
                });
                go('share', 'pacshare', 'send');
              }}
            >
              Continue
            </button>
            <button className="btn sm ghost" onClick={onDone}>
              Cancel
            </button>
          </div>
        </>
      )}
    </div>
  );
}

function ToFriend({
  it,
  title,
  codeId,
  minutes,
  ready,
  onDone,
}: {
  it: Item;
  title: string;
  codeId: string | null;
  minutes: number;
  ready: boolean;
  onDone: () => void;
}) {
  const member = usePlatform((s) => isMember(s));
  const contacts = useProfile((s) => s.items.contacts);
  const { status, error, friends } = useChat();
  const [to, setTo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (member) void startChat();
  }, [member]);

  const send = async () => {
    if (!to) return;
    setBusy(true);
    setErr(null);
    try {
      await sendItem(to, it.id, codeId, minutes, title);
      toast(`Sent ${title} to @${to}, encrypted.`, { kind: 'ok' });
      onDone();
    } catch (e) {
      setErr(describeError(e));
      setBusy(false);
    }
  };

  const keyOf = (u: string) => {
    const c = contacts.find((x) => x.username === u);
    return { ok: !!pubOf(c) && !c?.pending, c };
  };
  const list = [...friends].sort(
    (a, b) =>
      Number(keyOf(b.username).ok) - Number(keyOf(a.username).ok) ||
      Number(isOnline(b)) - Number(isOnline(a)) ||
      a.username.localeCompare(b.username),
  );

  return (
    <>
      {!member ? (
        <p className="small dim">Encrypted chat needs a Patchwork account. PacShare works without one.</p>
      ) : status === 'refused' || status === 'unavailable' ? (
        <p className="small warntext" role="status">
          {error}
        </p>
      ) : status !== 'ready' ? (
        <p className="small dim" role="status">
          Loading friends…
        </p>
      ) : list.length === 0 ? (
        <p className="small dim">No Patchwork friends yet. PacShare works for anyone.</p>
      ) : (
        <div className="friendlist" role="group" aria-label="Send to">
          {list.map((f) => {
            const { ok, c } = keyOf(f.username);
            return (
              <div key={f.username} className={`friend${to === f.username ? ' on' : ''}`}>
                <FriendPick
                  friend={f}
                  disabled={!ok}
                  pressed={to === f.username}
                  onPick={() => setTo(f.username)}
                  cls={!ok ? 'x' : c?.verified ? 'v' : ''}
                  sub={
                    ok
                      ? c?.verified
                        ? 'verified'
                        : 'key pinned'
                      : c?.pending
                        ? 'key changed: check it in Share first'
                        : 'no PacCrypt key yet'
                  }
                />
              </div>
            );
          })}
        </div>
      )}
      <div className="row formacts">
        <button
          className="btn sm pri"
          data-share-send
          disabled={!to || !ready || busy}
          onClick={() => void send()}
        >
          {!busy && <Pix id="lock" />} {busy ? 'Sending…' : 'Send encrypted'}
        </button>
        <button className="btn sm ghost" onClick={onDone}>
          Cancel
        </button>
      </div>
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
    </>
  );
}
