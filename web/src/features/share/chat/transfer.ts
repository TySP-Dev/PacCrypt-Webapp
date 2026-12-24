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

export interface Transfer {
  xfer: string;
  peer: string;
  dir: 'out' | 'in';
  name: string;
  size: number;
  mime: string;
  segs: number;
  done: number;
  state: 'offered' | 'waiting' | 'sending' | 'receiving' | 'complete' | 'failed' | 'declined';
  error?: string;
  room?: string;
  keyHandle: number;
  blob?: Blob;
}

export const useTransfers = create<{ list: Transfer[] }>(() => ({ list: [] }));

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
      if (t.state === 'sending' || t.state === 'receiving' || t.state === 'waiting')
        patch(t.xfer, { state: 'failed', error: 'The relay room closed before the transfer finished.' });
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
  sendLines: (l: string[]) => Promise<void>,
) {
  const maxMb = useSettings.getState().settings.liveTransferMaxMB;
  if (file.size > maxMb * 1024 * 1024)
    throw new Error(`Live transfers are limited to ${maxMb} MB in this game.`);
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
  await sendLines(offer.lines);
  // A nudge outside chat; ignored if invites are refused. Patchwork can read it, so no file name.
  void pw((s) => s.invites.send(peer, { app: 'paccrypt', t: 'pcf1' })).catch(() => {});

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
      patch(xfer, { state: 'sending' });
      void pump().catch((e) => fail(xfer, describeError(e)));
    } else if (w.t === 'ack') {
      acked = Math.max(acked, w.i);
      patch(xfer, { done: acked + 1 });
      if (acked === segs - 1) finish(xfer, 'complete');
      else void pump().catch((e) => fail(xfer, describeError(e)));
    } else if (w.t === 'abort') {
      fail(
        xfer,
        w.why === 'declined' ? 'They declined the file.' : w.why,
        w.why === 'declined' ? 'declined' : 'failed',
      );
    }
  });
}

function fail(xfer: string, error: string, state: Transfer['state'] = 'failed') {
  patch(xfer, { state, error });
  finish(xfer, state);
}

function finish(xfer: string, state: Transfer['state']) {
  handlers.delete(xfer);
  patch(xfer, { state });
  const t = get(xfer);
  if (t?.dir === 'out') void pw((s) => s.mp.close()).catch(() => {});
  else void pw((s) => s.mp.leave()).catch(() => {});
  if (t) void crypto.keyDrop(t.keyHandle).catch(() => {});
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
  if (!c.keyHandle || !sane || get(meta.xfer)) return false;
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
  wire();
  const parts: Uint8Array[] = new Array(t.segs);
  // Claimed before the (async) decrypt, so a segment delivered twice is only counted once.
  const claimed = new Set<number>();
  let got = 0;
  handlers.set(xfer, (w) => {
    if (w.t === 'seg') {
      if (!Number.isInteger(w.i) || w.i < 0 || w.i >= t.segs || claimed.has(w.i)) return;
      claimed.add(w.i);
      // Our own idea of "last", never the relay's: it is bound into the nonce.
      void crypto
        .xferOpen(t.keyHandle, xfer, w.i, w.i === t.segs - 1, unb64(w.d))
        .then(async (plain) => {
          if (parts[w.i]) return;
          parts[w.i] = plain;
          got++;
          patch(xfer, { done: got });
          await pw((s) => s.mp.send({ t: 'ack', xfer, i: contiguous(parts) } satisfies Wire));
          if (got === t.segs) {
            if (parts.some((x) => !x) || parts.length !== t.segs) throw new Error('a segment is missing');
            patch(xfer, {
              blob: new Blob(parts as BlobPart[], { type: t.mime || 'application/octet-stream' }),
            });
            finish(xfer, 'complete');
          }
        })
        .catch((e) => {
          void pw((s) =>
            s.mp.send({ t: 'abort', xfer, why: 'A segment failed its check.' } satisfies Wire),
          ).catch(() => {});
          fail(xfer, describeError(e));
        });
    } else if (w.t === 'abort') fail(xfer, w.why);
  });
  try {
    await pw((s) => s.mp.join(t.room!));
    patch(xfer, { state: 'receiving' });
    await pw((s) => s.mp.send({ t: 'ready', xfer } satisfies Wire));
  } catch (e) {
    fail(xfer, describePwError(toPwError(e).code));
  }
}

function contiguous(parts: Uint8Array[]): number {
  let i = 0;
  while (i < parts.length && parts[i]) i++;
  return i - 1;
}

export async function declineOffer(xfer: string) {
  const t = get(xfer);
  if (!t?.room) return;
  try {
    await pw((s) => s.mp.join(t.room!));
    await pw((s) => s.mp.send({ t: 'abort', xfer, why: 'declined' } satisfies Wire));
  } catch {
    /* the sender will time out */
  }
  finish(xfer, 'declined');
}

export function clearTransfer(xfer: string) {
  useTransfers.setState((s) => ({ list: s.list.filter((t) => t.xfer !== xfer) }));
}

onLock(() => {
  for (const t of useTransfers.getState().list) void crypto.keyDrop(t.keyHandle).catch(() => {});
  handlers.clear();
  useTransfers.setState({ list: [] });
});
