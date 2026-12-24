/**
 * Live file transfer (PLAN §6): the offer, carrying a fresh transfer key, travels as an
 * encrypted chat message; the bytes go through a private pw.mp relay room as ~11 KB
 * encrypted segments, each acknowledged. Only ciphertext touches the relay.
 * Resume is not supported: a dropped transfer starts again.
 */
import { create } from 'zustand';
import { crypto } from '../../../crypto/client';
import { describeError } from '../../../crypto/rpc';
import type { ChatOpened } from '../../../crypto/types';
import { describePwError, pw, sdk, toPwError } from '../../../patchwork/pw';
import { usePlatform } from '../../../patchwork/store';
import { useSettings } from '../../../state/settings';
import { toast } from '../../../state/toasts';
import { onLock } from '../../../state/session';

/** Plaintext per segment: 8 KiB → ~11 KB of base64 ciphertext, under the 16 KB relay cap. */
const SEG = 8 * 1024;
const WINDOW = 4;
/** The relay drops anything past 30 messages a second without an error, so stay well under it. */
const GAP_MS = 50;
const OFFER_TTL = 10 * 60_000;

export type EndState = 'complete' | 'failed' | 'declined' | 'cancelled';

export interface Transfer {
  xfer: string;
  peer: string;
  dir: 'out' | 'in';
  name: string;
  size: number;
  mime: string;
  segs: number;
  done: number;
  state: 'offered' | 'waiting' | 'sending' | 'receiving' | EndState;
  error?: string;
  room?: string;
  keyHandle: number;
  blob?: Blob;
}

/** How past transfers ended, by their random id. Kept for this tab's session, so an offer read
 *  again from the chat history after a reload or a lock doesn't ask to be accepted again. */
const ENDED_KEY = 'paccrypt.transfers';
function loadEnded(): Record<string, EndState> {
  try {
    return JSON.parse(sessionStorage.getItem(ENDED_KEY) ?? '{}') as Record<string, EndState>;
  } catch {
    return {};
  }
}

export const useTransfers = create<{ list: Transfer[]; ended: Record<string, EndState> }>(() => ({
  list: [],
  ended: loadEnded(),
}));

function markEnded(xfer: string, state: EndState) {
  const ended = { ...useTransfers.getState().ended, [xfer]: state };
  useTransfers.setState({ ended });
  try {
    sessionStorage.setItem(ENDED_KEY, JSON.stringify(ended));
  } catch {
    /* storage is off: an old offer may ask again after a reload */
  }
}

const isActive = (t: Transfer | undefined) =>
  !!t && ['offered', 'waiting', 'sending', 'receiving'].includes(t.state);
/** Patchwork gives a player one relay room at a time, so one transfer at a time. */
const inRoom = (t: Transfer | undefined) => !!t && isActive(t) && t.state !== 'offered';
function needFreeRoom() {
  const t = useTransfers.getState().list.find(inRoom);
  if (t) throw new Error(`One live transfer at a time: ${t.name} with @${t.peer} isn't finished yet.`);
}

/** Tells `peer` in the encrypted chat that a transfer is over. Set by the chat service. */
type SendEnd = (peer: string, xfer: string, why: 'cancelled' | 'declined') => Promise<void>;
/** Puts the offer in the conversation and sends it. */
type Post = (offer: { msgId: string; lines: string[] }, name: string, meta: string) => Promise<void>;

function patch(xfer: string, p: Partial<Transfer>) {
  useTransfers.setState((s) => ({ list: s.list.map((t) => (t.xfer === xfer ? { ...t, ...p } : t)) }));
}
const get = (xfer: string) => useTransfers.getState().list.find((t) => t.xfer === xfer);

const b64 = (u: Uint8Array) => {
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

type Wire =
  | { t: 'ready'; xfer: string }
  | { t: 'seg'; xfer: string; i: number; last: boolean; d: string }
  | { t: 'ack'; xfer: string; i: number }
  | { t: 'abort'; xfer: string; why: string };

let wired = false;
const handlers = new Map<string, (w: Wire) => void>();
function wire() {
  if (wired) return;
  const s = sdk();
  if (!s) return;
  wired = true;
  s.mp.onMessage((e) => {
    const w = e.data as Wire;
    if (w && typeof w === 'object' && typeof w.xfer === 'string') handlers.get(w.xfer)?.(w);
  });
  s.mp.onClose(() => {
    for (const t of useTransfers.getState().list)
      // The sender closes the room on the last ack, which can get here before our own send returns.
      if (inRoom(t) && t.blob) finish(t.xfer, 'complete');
      else if (inRoom(t))
        fail(
          t.xfer,
          t.state === 'waiting'
            ? "They didn't accept it in time."
            : 'The connection closed before the transfer finished.',
        );
  });
}

const randomId = () =>
  Array.from(globalThis.crypto.getRandomValues(new Uint8Array(8)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');

/** Offers `file` to `peer` and sends it once they accept. */
export async function sendLive(
  peer: string,
  file: File,
  rcpt: { xPub: string; edPub: string; created: number },
  post: Post,
) {
  const maxMb = useSettings.getState().settings.liveTransferMaxMB;
  if (file.size > maxMb * 1024 * 1024)
    throw new Error(`Live transfers are limited to ${maxMb} MB in this game.`);
  needFreeRoom();
  wire();
  let room: string;
  try {
    room = (await pw((s) => s.mp.create({ max: 2, private: true, model: 'relay' }))).code;
  } catch (e) {
    throw new Error(describePwError(toPwError(e).code), { cause: e });
  }
  const xfer = randomId();
  const segs = Math.max(1, Math.ceil(file.size / SEG));
  const meta = JSON.stringify({ room, xfer, size: file.size, mime: file.type, segs });
  const me = usePlatform.getState().player.username ?? '';
  const max = useSettings.getState().settings.chatMaxChunks;
  const offer = await crypto.chatOffer(me, peer, rcpt, meta, file.name, max, Date.now());
  useTransfers.setState((s) => ({
    list: [
      ...s.list,
      {
        xfer,
        peer,
        dir: 'out',
        name: file.name,
        size: file.size,
        mime: file.type,
        segs,
        done: 0,
        state: 'waiting',
        room,
        keyHandle: offer.keyHandle,
      },
    ],
  }));
  let next = 0;
  let acked = -1;
  let pumping = false;
  const pump = async () => {
    if (pumping) return;
    pumping = true;
    try {
      await sendWindow();
    } finally {
      pumping = false;
    }
  };
  const sendWindow = async () => {
    while (next < segs && next - acked <= WINDOW && get(xfer)?.state === 'sending') {
      const i = next++;
      const plain = new Uint8Array(await file.slice(i * SEG, (i + 1) * SEG).arrayBuffer());
      const ct = await crypto.xferSeal(offer.keyHandle, xfer, i, i === segs - 1, plain);
      await pw((s) => s.mp.send({ t: 'seg', xfer, i, last: i === segs - 1, d: b64(ct) } satisfies Wire));
      await new Promise((r) => setTimeout(r, GAP_MS));
    }
  };
  handlers.set(xfer, (w) => {
    if (w.t === 'ready') {
      if (get(xfer)?.state !== 'waiting') return;
      patch(xfer, { state: 'sending' });
      alive(xfer);
      void pump().catch((e) => fail(xfer, describeError(e)));
    } else if (w.t === 'ack') {
      acked = Math.max(acked, w.i);
      patch(xfer, { done: acked + 1 });
      alive(xfer);
      if (acked === segs - 1) finish(xfer, 'complete');
      else void pump().catch((e) => fail(xfer, describeError(e)));
    } else if (w.t === 'abort') {
      fail(xfer, w.why);
    }
  });
  try {
    await post(offer, file.name, meta);
  } catch (e) {
    // The offer never arrived, so there is nothing to wait for.
    finish(xfer, 'failed');
    throw e;
  }
  // A nudge outside chat; ignored if invites are refused. Patchwork can read it, so no file name.
  if (isActive(get(xfer)))
    void pw((s) => s.invites.send(peer, { app: 'paccrypt', t: 'pcf1' })).catch(() => {});
}

/** A little longer than Patchwork keeps a dropped player's place in the room. */
const QUIET_MS = 70_000;
const timers = new Map<string, ReturnType<typeof setTimeout>>();
/** Restarts the countdown that ends a transfer when the other side goes silent. */
function alive(xfer: string) {
  clearTimeout(timers.get(xfer));
  timers.set(
    xfer,
    setTimeout(() => fail(xfer, 'The other side stopped answering.'), QUIET_MS),
  );
}

function fail(xfer: string, error: string) {
  // Work still running when a transfer was cancelled fails too; that isn't news.
  if (!isActive(get(xfer))) return;
  patch(xfer, { error });
  finish(xfer, 'failed');
}

function finish(xfer: string, state: EndState) {
  const t = get(xfer);
  if (!t || !isActive(t)) return;
  const wasIn = inRoom(t);
  handlers.delete(xfer);
  clearTimeout(timers.get(xfer));
  timers.delete(xfer);
  patch(xfer, { state });
  markEnded(xfer, state);
  // An offer that was never accepted has no room to leave, and another transfer may be in one.
  if (wasIn) void pw((s) => (t.dir === 'out' ? s.mp.close() : s.mp.leave())).catch(() => {});
  void crypto.keyDrop(t.keyHandle).catch(() => {});
}

const SEG_MAX = 8 * 1024;

/** Called by the inbox when an offer arrives from `peer`. Returns false if it was ignored
 * (the caller then drops its key handle). */
export function handleOffer(peer: string, c: ChatOpened): boolean {
  let meta: { room: string; xfer: string; size: number; mime: string; segs: number };
  try {
    meta = JSON.parse(c.text);
  } catch {
    return false;
  }
  const maxBytes = useSettings.getState().settings.liveTransferMaxMB * 1024 * 1024;
  const sane =
    typeof meta.room === 'string' &&
    meta.room.length <= 64 &&
    typeof meta.xfer === 'string' &&
    /^[0-9a-f]{16}$/.test(meta.xfer) &&
    Number.isInteger(meta.size) &&
    meta.size >= 0 &&
    meta.size <= maxBytes &&
    Number.isInteger(meta.segs) &&
    meta.segs === Math.max(1, Math.ceil(meta.size / SEG_MAX)) &&
    typeof meta.mime === 'string';
  if (!c.keyHandle || !sane || get(meta.xfer) || useTransfers.getState().ended[meta.xfer]) return false;
  const stale = Date.now() - c.sent > OFFER_TTL;
  useTransfers.setState((s) => ({
    list: [
      ...s.list,
      {
        xfer: meta.xfer,
        peer,
        dir: 'in',
        name: c.name,
        size: meta.size,
        mime: meta.mime,
        segs: meta.segs,
        done: 0,
        state: stale ? 'failed' : 'offered',
        error: stale ? 'This offer expired. Ask them to send it again.' : undefined,
        room: meta.room,
        keyHandle: c.keyHandle!,
      },
    ],
  }));
  if (!stale) toast(`@${peer} wants to send you ${c.name}`, { title: 'Live transfer' });
  return true;
}

export async function acceptOffer(xfer: string) {
  const t = get(xfer);
  if (!t || t.state !== 'offered' || !t.room) return;
  needFreeRoom();
  wire();
  patch(xfer, { state: 'receiving' });
  const parts: Uint8Array[] = new Array(t.segs);
  // Claimed before the (async) decrypt, so a segment delivered twice is only counted once.
  const claimed = new Set<number>();
  let got = 0;
  handlers.set(xfer, (w) => {
    if (w.t === 'seg') {
      alive(xfer);
      if (!Number.isInteger(w.i) || w.i < 0 || w.i >= t.segs || claimed.has(w.i)) return;
      claimed.add(w.i);
      // Our own idea of "last", never the relay's: it is bound into the nonce.
      void crypto
        .xferOpen(t.keyHandle, xfer, w.i, w.i === t.segs - 1, unb64(w.d))
        .then(async (plain) => {
          if (parts[w.i]) return;
          parts[w.i] = plain;
          got++;
          const all = got === t.segs;
          patch(
            xfer,
            all
              ? {
                  done: got,
                  blob: new Blob(parts as BlobPart[], { type: t.mime || 'application/octet-stream' }),
                }
              : { done: got },
          );
          const ack = pw((s) => s.mp.send({ t: 'ack', xfer, i: contiguous(parts) } satisfies Wire));
          if (!all) return void (await ack);
          // The whole file is here, whatever happens to the last ack.
          await ack.catch(() => {});
          finish(xfer, 'complete');
        })
        .catch((e) => {
          if (!isActive(get(xfer))) return;
          void pw((s) =>
            s.mp.send({ t: 'abort', xfer, why: 'A segment failed its check.' } satisfies Wire),
          ).catch(() => {});
          fail(xfer, describeError(e));
        });
    } else if (w.t === 'abort') fail(xfer, w.why);
  });
  try {
    await pw((s) => s.mp.join(t.room!));
    alive(xfer);
    await pw((s) => s.mp.send({ t: 'ready', xfer } satisfies Wire));
  } catch (e) {
    const code = toPwError(e).code;
    fail(
      xfer,
      code === 'not_found'
        ? "This transfer isn't open any more. Ask them to send it again."
        : describePwError(code),
    );
  }
}

function contiguous(parts: Uint8Array[]): number {
  let i = 0;
  while (i < parts.length && parts[i]) i++;
  return i - 1;
}

/** The friend's Deny button. */
export async function declineOffer(xfer: string, tell: SendEnd) {
  const t = get(xfer);
  if (t?.state !== 'offered') return;
  finish(xfer, 'declined');
  await tell(t.peer, xfer, 'declined');
}

/** The sender's Cancel button. */
export async function cancelTransfer(xfer: string, tell: SendEnd) {
  const t = get(xfer);
  if (t?.dir !== 'out' || !isActive(t)) return;
  finish(xfer, 'cancelled');
  // In chat, not in the room: a friend who hasn't accepted yet isn't in the room.
  await tell(t.peer, xfer, 'cancelled');
}

/** What an offer in the conversation is about. */
export function offerInfo(text: string): { xfer: string; size: number } | null {
  try {
    const m = JSON.parse(text) as { xfer: unknown; size: unknown };
    return typeof m.xfer === 'string' && typeof m.size === 'number' ? { xfer: m.xfer, size: m.size } : null;
  } catch {
    return null;
  }
}

/** Called by the inbox for a cancel or a deny, sent by `peer` or (`mine`) by this account. */
export function handleOfferEnd(peer: string, mine: boolean, text: string) {
  let m: { xfer: unknown; why: unknown };
  try {
    m = JSON.parse(text);
  } catch {
    return;
  }
  if (typeof m?.xfer !== 'string' || !/^[0-9a-f]{16}$/.test(m.xfer)) return;
  if (m.why !== 'cancelled' && m.why !== 'declined') return;
  const t = get(m.xfer);
  if (!t) {
    if (!useTransfers.getState().ended[m.xfer]) markEnded(m.xfer, m.why);
    return;
  }
  // Only the sender can cancel and only the receiver can deny, each in their own chat.
  const writer = m.why === 'cancelled' ? 'out' : 'in';
  if (t.peer !== peer || (t.dir === writer) !== mine) return;
  if (isActive(t)) return finish(m.xfer, m.why);
  // The room closing can get here before the note that says why.
  if (t.state === 'failed') {
    patch(m.xfer, { state: m.why, error: undefined });
    markEnded(m.xfer, m.why);
  }
}

onLock(() => {
  for (const t of useTransfers.getState().list) void crypto.keyDrop(t.keyHandle).catch(() => {});
  handlers.clear();
  for (const t of timers.values()) clearTimeout(t);
  timers.clear();
  const open = useTransfers.getState().list.find(inRoom);
  if (open) void pw((s) => (open.dir === 'out' ? s.mp.close() : s.mp.leave())).catch(() => {});
  useTransfers.setState({ list: [] });
});
