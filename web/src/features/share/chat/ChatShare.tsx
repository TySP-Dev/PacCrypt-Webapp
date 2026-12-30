import { useEffect, useMemo, useState } from 'react';
import { crypto } from '../../../crypto/client';
import { describeError } from '../../../crypto/rpc';
import type { ChatOpened, PublicIdentity, SharedItem } from '../../../crypto/types';
import type { PwFriend } from '../../../patchwork/types';
import { SignInButton } from '../../../account/SignInButton';
import { Tabs } from '../../../components/Tabs';
import { putItem, useProfile } from '../../../account/profile';
import { fmtBytes, pickFile, saveBlob } from '../../../app/download';
import { ShinyButton } from '../../../components/rui/effects';
import { HoldButton } from '../../../components/HoldButton';
import { useSettings } from '../../../state/settings';
import { toast } from '../../../state/toasts';
import {
  acceptKeyChange,
  chunksFor,
  isOnline,
  presenceText,
  offerLive,
  openConversation,
  pubOf,
  rejectKeyChange,
  retryChat,
  rotateIdentity,
  sendContent,
  sendOfferEnd,
  setVerified,
  shareMyKey,
  startChat,
  useChat,
  type ChatMsg,
} from './service';
import { acceptOffer, cancelTransfer, declineOffer, offerInfo, useTransfers } from './transfer';
import { Pix } from '../../../components/Pix';
import { nameOf, netOf, network, NETWORKS, useNets, type NetId } from './networks';
import { AddFriend, EndFriendship } from './PacFriends';
import { Radar } from './Radar';
import { FriendPick, hue } from './FriendPick';
import { Messages } from './Messages';
import { ItemCard } from '../ItemCard';
import { Icon } from '../../../app/Sprite';

const toB64url = (u: Uint8Array) => {
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const fromB64url = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

const time = (at: number) => new Date(at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });

export function ChatShare() {
  const nets = useNets();
  const unlocked = useProfile((s) => s.phase === 'unlocked');
  const active = useChat((s) => s.active);
  const [picked, setPicked] = useState<NetId | null>(null);
  const net = picked && nets.includes(picked) ? picked : nets[0];

  useEffect(() => {
    if (nets.length && unlocked) void startChat();
  }, [nets, unlocked]);

  if (!net)
    return (
      <div className="glass card m" id="chatShare">
        <div className="gate" style={{ position: 'static' }}>
          <div>
            <div className="e">
              <Pix id="chat" size={24} />
            </div>
            <h3 style={{ margin: '6px 0' }}>Chat Share needs an account</h3>
            <div className="small muted" style={{ marginBottom: 14 }}>
              Your identity keys live in your account&apos;s encrypted vault, so there is no chat in guest
              mode. &quot;Share with anyone&quot; below still works.
            </div>
            <SignInButton />
          </div>
        </div>
      </div>
    );

  return (
    <div className="glass card m" id="chatShare">
      <div className="hdr">
        <h3 style={{ color: 'var(--magenta)' }}>Secure Chat Share</h3>
        <RotateKey net={net} />
      </div>
      {nets.length > 1 ? (
        <Tabs
          id="chatNet"
          label="Chat network"
          tabs={nets.map((id) => ({ id, text: NETWORKS[id].label }))}
          value={net}
          onChange={(id) => {
            setPicked(id);
            if (active && netOf(active) !== id) useChat.setState({ active: null });
          }}
        >
          <Network net={net} />
        </Tabs>
      ) : (
        <Network net={net} />
      )}
    </div>
  );
}

function RotateKey({ net }: { net: NetId }) {
  const ready = useChat((s) => s.nets[net].status === 'ready');
  if (!ready) return null;
  return (
    <HoldButton
      className="pill"
      id="rotateKey"
      onHeld={() =>
        void rotateIdentity(net).then(
          () => toast('New chat key made and sent. Friends will be asked to check it.'),
          (e) => toast(describeError(e), { kind: 'warn' }),
        )
      }
    >
      Hold for a new chat key
    </HoldButton>
  );
}

/** Chat on one network: its friends, and the conversation that is open. */
function Network({ net }: { net: NetId }) {
  const { status, error } = useChat((s) => s.nets[net]);
  const all = useChat((s) => s.friends);
  const active = useChat((s) => s.active);
  const contacts = useProfile((s) => s.items.contacts);
  const friends = all.filter((f) => netOf(f.username) === net);
  if (status === 'refused' || status === 'unavailable')
    return (
      <div className="explain" id="chatGate" role="status">
        <span>
          <Pix id="chat" size={24} />
        </span>
        <div>
          {error}
          {(status === 'refused' || net === 'paccrypt') && (
            <div style={{ marginTop: 10 }}>
              <button className="btn sm" id="chatAskAgain" onClick={() => void retryChat(net)}>
                {status === 'refused' ? 'Ask again' : 'Try again'}
              </button>
            </div>
          )}
        </div>
      </div>
    );
  return (
    <>
      <div className="chattop">
        <Radar
          friends={friends.map((f) => {
            const c = contacts.find((x) => x.username === f.username);
            return {
              u: f.username,
              on: isOnline(f),
              color: hue(nameOf(f.username)),
              icon: !c ? 'lock' : c.pending ? 'warn' : c.verified ? 'shield' : 'key',
              active: active === f.username,
            };
          })}
        />
        <Friends net={net} friends={friends} />
      </div>
      {active && netOf(active) === net && <Conversation key={active} peer={active} />}
    </>
  );
}

/** Past this many friends the list gets a search box. */
const SEARCH_FROM = 6;

function Friends({ net, friends }: { net: NetId; friends: PwFriend[] }) {
  const { active, cardSent } = useChat();
  const status = useChat((s) => s.nets[net].status);
  const contacts = useProfile((s) => s.items.contacts);
  const [q, setQ] = useState('');
  const find = q.trim().replace(/^@/, '').toLowerCase();
  const list = friends
    .filter(
      (f) => nameOf(f.username).toLowerCase().includes(find) || f.displayName.toLowerCase().includes(find),
    )
    .sort((a, b) => Number(isOnline(b)) - Number(isOnline(a)) || a.username.localeCompare(b.username));

  const share = (u: string) =>
    void shareMyKey(u).then(
      () => toast(`Key card sent to @${nameOf(u)}.`),
      (e) => toast(describeError(e), { kind: 'warn', title: 'Key card not sent' }),
    );

  return (
    <div className="friends" id="friends">
      {net === 'paccrypt' && status === 'ready' && <AddFriend />}
      <div className="tiny dim" style={{ letterSpacing: '.14em', textTransform: 'uppercase' }}>
        {status === 'loading'
          ? 'Loading friends…'
          : `Friends online · ${friends.filter(isOnline).length} of ${friends.length}`}
      </div>
      {friends.length >= SEARCH_FROM && (
        <div className="search">
          <Icon id="search" small />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search friends"
            aria-label="Search friends"
            id="friendSearch"
            autoComplete="off"
            spellCheck={false}
          />
        </div>
      )}
      {status === 'ready' && friends.length === 0 && (
        <div className="small dim">
          {net === 'patchwork'
            ? 'No Patchwork friends yet. Add some on Patchwork, then come back.'
            : 'No friends here yet. Add someone by their PacCrypt username.'}
        </div>
      )}
      {friends.length > 0 && list.length === 0 && (
        <div className="small dim">No friends match your search.</div>
      )}
      <div className="friendlist">
        {list.map((f) => {
          const c = contacts.find((x) => x.username === f.username);
          const sub = c?.pending
            ? { cls: 'x', i: 'warn' as const, t: 'key changed' }
            : !c
              ? { cls: 'x', i: null, t: 'no key' }
              : c.verified
                ? { cls: 'v', i: 'check' as const, t: 'verified' }
                : { cls: '', i: 'pin' as const, t: 'key pinned' };
          return (
            <div key={f.username} className={`friend ${active === f.username ? 'on' : ''}`}>
              <FriendPick
                friend={f}
                cls={sub.cls}
                sub={
                  <>
                    {sub.i && <Pix id={sub.i} />} {sub.t} · {presenceText(f)}
                  </>
                }
                onPick={() => void openConversation(f.username)}
              />
              {status === 'ready' && !c?.cardSent && !cardSent[f.username] && (
                <button
                  className="pill"
                  data-share={f.username}
                  aria-label={`Share key with @${nameOf(f.username)}`}
                  onClick={() => share(f.username)}
                >
                  <Pix id="key" /> Share key
                </button>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Conversation({ peer }: { peer: string }) {
  const queued = useChat((s) => s.queued);
  const contact = useProfile((s) => s.items.contacts.find((c) => c.username === peer));
  const max = useSettings((s) => s.settings.chatMaxChunks);
  const net = netOf(peer);
  const me = network(peer).me();
  const name = nameOf(peer);
  const [text, setText] = useState('');
  const [chunks, setChunks] = useState<number | string>(0);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [safety, setSafety] = useState<string | null>(null);
  const pub = pubOf(contact);
  const pending = contact?.pending as PublicIdentity | undefined | null;

  useEffect(() => {
    setSafety(null);
    setErr(null);
  }, [peer, contact?.xPub]);

  useEffect(() => {
    const t = setTimeout(() => void chunksFor(peer, text).then(setChunks), 200);
    return () => clearTimeout(t);
  }, [peer, text, contact?.xPub]);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setErr(null);
    try {
      await f();
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  /** Takes out what was sent, and keeps anything typed while it was sending. */
  const clearSent = () => setText((now) => (now.startsWith(text) ? now.slice(text.length) : now));

  const send = () =>
    run(async () => {
      if (!text.trim()) return;
      await sendContent(peer, { kind: 'text', text, name: '', mime: '', data: '' });
      clearSent();
    });

  const sendFile = () =>
    run(async () => {
      const f = await pickFile('*/*');
      if (!f) return;
      if (!pub) throw new Error(`@${name} hasn't shared a PacCrypt key yet.`);
      const data = toB64url(new Uint8Array(await f.arrayBuffer()));
      try {
        await sendContent(peer, { kind: 'file', text: '', name: f.name, mime: f.type, data });
      } catch (e) {
        if (!/chat messages|too long|too large/i.test(describeError(e))) throw e;
        // Too big for chat: hand it to a live transfer instead.
        await offerLive(peer, f);
        toast(`${f.name} is too big for chat, so it was offered as a live transfer.`);
      }
    });

  const live = () =>
    run(async () => {
      const f = await pickFile('*/*');
      if (!f) return;
      await offerLive(peer, f);
    });

  const pkg = () =>
    run(async () => {
      if (!pub) throw new Error(`@${name} hasn't shared a PacCrypt key yet.`);
      if (!text.trim()) throw new Error('Write the message to package first.');
      const blob = await crypto.chatSealPackage(me, peer, pub, {
        kind: 'text',
        text,
        name: '',
        mime: '',
        data: '',
        sent: Date.now(),
      });
      saveBlob(blob, `for-${name}.pacmsg`);
      clearSent();
      toast(`Saved for-${name}.pacmsg. Only @${name} can open it, in PacCrypt.`);
    });

  const showSafety = () =>
    run(async () => {
      if (!pub) throw new Error(`@${name} hasn't shared a PacCrypt key yet.`);
      setSafety(await crypto.chatSafetyNumber(me, peer, pub));
    });

  const tooMany = typeof chunks === 'number' && chunks > max;
  return (
    <div className="sub convo" id="conversation" data-peer={peer}>
      <div className="row between wrap">
        <b>
          @{name} <span className="tiny dim">on {NETWORKS[net].label}</span>
        </b>
        {contact?.verified ? (
          <span className="tiny" style={{ color: 'var(--green)' }} id="verifiedTag">
            safety number matched <Pix id="check" />
          </span>
        ) : pub ? (
          <button className="pill" id="safetyBtn" onClick={() => void showSafety()}>
            Check safety number
          </button>
        ) : (
          <span className="tiny" style={{ color: 'var(--orange)' }}>
            waiting for their key card
          </span>
        )}
      </div>

      {pending && (
        <div className="explain warn" id="keyChanged" role="alert">
          <span>
            <Pix id="warn" size={24} />
          </span>
          <div>
            <b>@{name}&apos;s PacCrypt key changed.</b> This happens when they reset their profile, and also
            when someone is pretending to be them. Sending is paused until you decide. Check with them some
            other way.
            <div className="row wrap" style={{ marginTop: 10 }}>
              <button className="btn sm" id="keyAccept" onClick={() => void acceptKeyChange(peer)}>
                Trust the new key
              </button>
              <button className="btn sm ghost" id="keyReject" onClick={() => void rejectKeyChange(peer)}>
                Keep the old key
              </button>
            </div>
          </div>
        </div>
      )}

      {safety && (
        <div className="explain" id="safety">
          <span>
            <Pix id="digits" size={24} />
          </span>
          <div>
            <div className="small" style={{ marginBottom: 6 }}>
              Compare these numbers with @{name} in person or on a call. If they match, nobody is in the
              middle.
            </div>
            <code
              className="mono"
              id="safetyNumber"
              style={{ display: 'block', letterSpacing: '.08em', lineHeight: 1.7 }}
            >
              {safety}
            </code>
            <div className="row wrap" style={{ marginTop: 10 }}>
              <button
                className="btn sm"
                id="safetyMatch"
                onClick={() => void setVerified(peer, true).then(() => setSafety(null))}
              >
                They match
              </button>
              <button className="btn sm ghost" onClick={() => setSafety(null)}>
                Not now
              </button>
            </div>
          </div>
        </div>
      )}

      <Messages
        key={peer}
        peer={peer}
        render={(m) => (m.plain ? <PlainBubble m={m} plain={m.plain} /> : <Bubble m={m} />)}
      />

      <textarea
        className="field"
        id="compose"
        aria-label={`Message to @${name}`}
        placeholder={pub ? `Encrypted message to @${name}` : `Waiting for @${name}'s key card`}
        value={text}
        maxLength={4000}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) void send();
        }}
      />
      <div className="meter" id="chunkMeter">
        {Array.from({ length: max }, (_, k) => (
          <i key={k} className={typeof chunks === 'number' && k < chunks ? 'f' : ''} />
        ))}
        <span id="chunkTxt">
          {typeof chunks === 'string'
            ? chunks
            : tooMany
              ? `Too long: ${chunks} chat messages, max ${max}`
              : `Sends as ${chunks || 0} chat message${chunks === 1 ? '' : 's'} · max ${max}`}
          {queued > 0 && ` · ${queued} waiting (6 per 12 s)`}
        </span>
      </div>
      {err && (
        <div className="small" style={{ color: 'var(--orange)', marginBottom: 8 }} id="chatErr" role="alert">
          {err}
        </div>
      )}
      <div className="row wrap">
        <ShinyButton
          id="chatSend"
          className="m"
          disabled={busy || !pub || !!pending || !text.trim() || tooMany}
          onClick={() => void send()}
        >
          <Pix id="lock" /> Send encrypted
        </ShinyButton>
        <button
          className="btn ghost"
          id="chatFile"
          disabled={busy || !pub || !!pending}
          onClick={() => void sendFile()}
        >
          <Pix id="clip" /> Small file
        </button>
        <button
          className="btn ghost"
          id="chatLive"
          disabled={busy || !pub || !!pending}
          onClick={() => void live()}
        >
          <Pix id="signal" /> Live transfer
        </button>
        <button
          className="btn ghost"
          id="chatPackage"
          disabled={busy || !pub || !!pending}
          onClick={() => void pkg()}
        >
          Save as .pacmsg
        </button>
        {net === 'paccrypt' && <EndFriendship peer={peer} />}
      </div>
    </div>
  );
}

const PLAIN_STATE = {
  removed: 'Removed by a moderator',
  held: 'Waiting for a moderator',
  card: 'Sent a card. Open Patchwork chat to see it.',
};

/** A normal Patchwork message. It must never look like an encrypted one. */
function PlainBubble({ m, plain }: { m: ChatMsg; plain: NonNullable<ChatMsg['plain']> }) {
  const note = plain.state && PLAIN_STATE[plain.state];
  return (
    <div className={`bub plain ${m.mine ? 'out' : 'in'}`} data-msg={m.id} data-plain>
      {plain.text && plain.state !== 'removed' && (
        <span style={{ whiteSpace: 'pre-wrap' }}>{plain.text}</span>
      )}
      {note && (
        <em className="small dim" style={{ display: 'block' }}>
          {note}
        </em>
      )}
      <div className="meta">
        <Pix id="unlock" /> Not encrypted · {time(m.at)}
      </div>
    </div>
  );
}

function Bubble({ m }: { m: ChatMsg }) {
  const c = m.content;
  const keep = async () => {
    if (!c) return;
    await putItem('inbox', {
      type: c.kind,
      from: m.from,
      at: new Date(m.at).toISOString(),
      name: c.name || `Message from @${nameOf(m.from)}`,
      text: c.text,
      mime: c.mime,
      data: c.data,
    });
    toast('Kept in your encrypted inbox.');
  };
  const shared = c?.item && c.keyHandle != null ? { handle: c.keyHandle, view: c.item } : null;
  return (
    <div className={`bub ${m.mine ? 'out' : 'in'}${shared ? ' wide' : ''}`} data-msg={m.id}>
      {m.error ? (
        <span style={{ color: 'var(--orange)' }}>
          <Pix id="warn" /> {m.error}
        </span>
      ) : c?.kind === 'text' ? (
        <span style={{ whiteSpace: 'pre-wrap' }}>{c.text}</span>
      ) : c?.kind === 'file' ? (
        <span>
          <Pix id="clip" /> <b>{c.name}</b> · {fmtBytes(Math.floor((c.data.length * 3) / 4))}{' '}
          <button
            className="pill"
            onClick={() =>
              saveBlob(
                new Blob([fromB64url(c.data) as BlobPart], { type: c.mime || 'application/octet-stream' }),
                c.name,
              )
            }
          >
            Save
          </button>
        </span>
      ) : c?.kind === 'offer' ? (
        <LiveTransfer c={c} mine={m.mine} />
      ) : shared ? (
        <ItemCard item={shared} canSave={!m.mine} />
      ) : (
        <span className="dim">This message needs a newer PacCrypt.</span>
      )}
      <div className="meta">
        <Pix id="lock" />{' '}
        {m.mine
          ? `sent as ${m.chunks} chat message${m.chunks === 1 ? '' : 's'}`
          : m.error
            ? 'not opened'
            : 'signature ok · decrypted here'}{' '}
        · {time(m.at)}
        {!m.mine && (c?.kind === 'text' || c?.kind === 'file') && (
          <button className="pill" style={{ marginLeft: 'auto' }} onClick={() => void keep()}>
            Keep
          </button>
        )}
      </div>
    </div>
  );
}

/** A live transfer inside its message: accept or deny it, watch it, cancel it, save it. */
function LiveTransfer({ c, mine }: { c: ChatOpened; mine: boolean }) {
  const info = useMemo(() => offerInfo(c.text), [c.text]);
  const t = useTransfers((s) => s.list.find((x) => x.xfer === info?.xfer));
  const past = useTransfers((s) => (info ? s.ended[info.xfer] : undefined));
  const [busy, setBusy] = useState(false);
  const state = t?.state ?? past ?? 'over';
  const pct = t ? Math.floor((t.done / t.segs) * 100) : 0;
  const moving = state === 'sending' || state === 'receiving';
  const status = {
    offered: 'Wants to send you this file',
    waiting: 'Waiting for them to accept',
    sending: 'Sending',
    receiving: t?.done ? 'Receiving' : 'Connecting',
    complete: mine ? 'Delivered' : t?.blob ? 'Received' : 'Received earlier',
    declined: mine ? 'They denied it' : 'You denied it',
    cancelled: mine ? 'You cancelled it' : 'They cancelled it',
    failed: t?.error ?? 'It was not delivered',
    over: 'This transfer is over',
  }[state];
  const act = (f: () => Promise<void>) => () => {
    setBusy(true);
    void f()
      .catch((e) => toast(describeError(e), { kind: 'warn', title: 'Live transfer' }))
      .finally(() => setBusy(false));
  };
  const id = info?.xfer ?? '';
  return (
    <div className="livexfer" data-xfer={id} data-state={state}>
      <div className="row between">
        <span className="fname">
          <Pix id="signal" /> <b>{c.name}</b>
        </span>
        {info && <span className="size tiny dim">{fmtBytes(info.size)}</span>}
      </div>
      {(moving || (t && state === 'complete')) && (
        <div className="row" aria-live="off">
          <div
            className="prog"
            role="progressbar"
            aria-label={`${c.name}: transfer progress`}
            aria-valuenow={pct}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <i style={{ width: `${pct}%` }} />
          </div>
          <span className="small pct">{pct}%</span>
        </div>
      )}
      <div className={`small st ${state}`}>{status}</div>
      {state === 'offered' && (
        <div className="row wrap">
          <button className="btn sm" data-accept disabled={busy} onClick={act(() => acceptOffer(id))}>
            Accept
          </button>
          <button
            className="btn sm ghost"
            data-deny
            disabled={busy}
            onClick={act(() => declineOffer(id, sendOfferEnd))}
          >
            Deny
          </button>
        </div>
      )}
      {mine && (state === 'waiting' || state === 'sending') && (
        <button
          className="btn sm ghost"
          data-cancel
          disabled={busy}
          onClick={act(() => cancelTransfer(id, sendOfferEnd))}
        >
          Cancel transfer
        </button>
      )}
      {state === 'complete' && t?.blob && (
        <button className="btn sm" data-save onClick={() => saveBlob(t.blob!, t.name)}>
          Save file
        </button>
      )}
    </div>
  );
}

/** Opens a `.pacmsg` package addressed to this account, trying each pinned contact as the sender. */
export function OpenPackage() {
  const contacts = useProfile((s) => s.items.contacts);
  const [out, setOut] = useState<{ from: string; text: string; item: SharedItem | null } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const candidates = useMemo(() => contacts.filter((c) => pubOf(c)), [contacts]);
  const open = async () => {
    setErr(null);
    setOut(null);
    const f = await pickFile('.pacmsg');
    if (!f) return;
    for (const c of candidates) {
      const from = String(c.username);
      try {
        const r = await crypto.chatOpenPackage(from, network(from).me(), pubOf(c)!, f);
        setOut({
          from,
          text: r.text,
          item: r.item && r.keyHandle != null ? { handle: r.keyHandle, view: r.item } : null,
        });
        return;
      } catch {
        /* try the next contact */
      }
    }
    setErr("This package isn't for you, or it's from someone whose key you haven't pinned.");
  };
  return (
    <div style={{ marginTop: 14 }}>
      <button className="btn sm ghost" id="openPacmsg" onClick={() => void open()}>
        Open a .pacmsg package
      </button>
      {err && (
        <div className="small" style={{ color: 'var(--orange)', marginTop: 8 }} role="alert">
          {err}
        </div>
      )}
      {out && (
        <div className="bub in" style={{ marginTop: 10, maxWidth: '100%' }} id="pacmsgOut">
          {out.item ? (
            <ItemCard item={out.item} canSave />
          ) : (
            <span style={{ whiteSpace: 'pre-wrap' }}>{out.text}</span>
          )}
          <div className="meta">
            <Pix id="lock" /> from @{nameOf(out.from)} · signature ok
          </div>
        </div>
      )}
    </div>
  );
}
