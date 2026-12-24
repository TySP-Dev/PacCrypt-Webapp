/**
 * Secure Chat Share (PLAN §6): key cards, trust on first use, the paced send queue and the
 * inbox. Plaintext only lives in memory while unlocked; Patchwork chat carries ciphertext.
 */
import { create } from 'zustand';
import { crypto } from '../../../crypto/client';
import { describeError } from '../../../crypto/rpc';
import type { ChatContent, ChatOpened, PublicIdentity } from '../../../crypto/types';
import { describePwError, pw, sdk, toPwError } from '../../../patchwork/pw';
import type { PwChatMessage, PwFriend } from '../../../patchwork/types';
import { usePlatform } from '../../../patchwork/store';
import { deleteItem, logActivity, mutate, putItem, useProfile, type Item } from '../../../account/profile';
import { unlock as unlockAchievement } from '../../../app/rewards';
import { onLock } from '../../../state/session';
import { useSettings } from '../../../state/settings';
import { toast } from '../../../state/toasts';
import { handleOffer } from './transfer';

/** How PacCrypt spots its own lines in Patchwork chat. Must match `chat.rs`. */
const KEYCARD_PREFIX = 'PCKEY1.';
const CHUNK_PREFIX = 'PCMSG1.';

export interface ChatMsg {
  /** msg_id from the envelope (de-duplicates chunks seen twice) */
  id: string;
  from: string;
  mine: boolean;
  at: string;
  content?: ChatOpened;
  error?: string;
  /** how many chat messages it took */
  chunks: number;
}

interface ChatState {
  status: 'idle' | 'loading' | 'ready' | 'refused' | 'unavailable';
  error: string | null;
  friends: PwFriend[];
  /** username → conversation id */
  convs: Record<string, string>;
  /** username → decrypted messages, oldest first */
  msgs: Record<string, ChatMsg[]>;
  /** messages waiting in the send queue */
  queued: number;
  active: string | null;
}

export const useChat = create<ChatState>(() => ({
  status: 'idle',
  error: null,
  friends: [],
  convs: {},
  msgs: {},
  queued: 0,
  active: null,
}));

const me = () => usePlatform.getState().player.username ?? '';

/** This account's chat identity. Creating it goes through `mutate` so the vault syncs. */
export function myIdentity() {
  const has = useProfile.getState().items.vault.some((i) => i.type === 'identity');
  const make = () => crypto.chatIdentity(me(), Date.now());
  return has ? make() : mutate('vault', make);
}

export function contactOf(username: string): Item | undefined {
  return useProfile.getState().items.contacts.find((c) => c.username === username);
}

export function pubOf(c: Item | undefined): PublicIdentity | null {
  return c && typeof c.xPub === 'string'
    ? { xPub: c.xPub, edPub: String(c.edPub), created: Number(c.created ?? 0) }
    : null;
}

// ---------------------------------------------------------------- send queue (6 per 12 s)

const sent: number[] = [];
const queue: { conv: string; text: string; resolve: () => void; reject: (e: unknown) => void }[] = [];
let pumping = false;

async function pump() {
  if (pumping) return;
  pumping = true;
  try {
    while (queue.length) {
      const now = Date.now();
      while (sent.length && now - sent[0]! > 12_000) sent.shift();
      if (sent.length >= 6) {
        await new Promise((r) => setTimeout(r, 12_000 - (now - sent[0]!) + 50));
        continue;
      }
      const job = queue.shift()!;
      useChat.setState({ queued: queue.length });
      sent.push(Date.now());
      try {
        await pw((s) => s.chat.send(job.conv, job.text));
        job.resolve();
      } catch (e) {
        job.reject(e);
      }
    }
  } finally {
    pumping = false;
    useChat.setState({ queued: 0 });
  }
}

function enqueue(conv: string, lines: string[]): Promise<void> {
  const all = lines.map(
    (text) => new Promise<void>((resolve, reject) => queue.push({ conv, text, resolve, reject })),
  );
  useChat.setState({ queued: queue.length });
  void pump();
  return Promise.all(all).then(() => undefined);
}

// ---------------------------------------------------------------- inbox

const partial = new Map<
  string,
  { total: number; parts: Map<number, string>; from: string; at: string; mine: boolean; conv: string }
>();
const seenMsg = new Set<string>();
const seenLine = new Set<string>();

function addMsg(peer: string, m: ChatMsg) {
  useChat.setState((s) => {
    const list = (s.msgs[peer] ?? []).filter((x) => x.id !== m.id);
    return { msgs: { ...s.msgs, [peer]: [...list, m].sort((a, b) => a.at.localeCompare(b.at)) } };
  });
}

async function pinCard(from: string, text: string) {
  let card: PublicIdentity;
  try {
    card = await crypto.chatParseKeycard(text, from);
  } catch {
    return; // forged or damaged: ignore
  }
  const c = contactOf(from);
  if (!c) {
    await putItem('contacts', {
      id: `u-${from}`,
      username: from,
      ...card,
      verified: false,
      firstSeen: Date.now(),
    });
    return;
  }
  if (c.xPub === card.xPub && c.edPub === card.edPub) return;
  // An older card replayed from history is not a key change.
  if (card.created < Number(c.created ?? 0)) return;
  const pend = c.pending as PublicIdentity | null | undefined;
  if (pend && card.created < pend.created) return;
  if (c.pending && (c.pending as PublicIdentity).xPub === card.xPub) return;
  // A different key for someone we already pinned: hold it until the player accepts it.
  await putItem('contacts', { ...c, pending: card });
  toast(`@${from}'s PacCrypt key changed. Check it before you trust it.`, {
    kind: 'warn',
    title: 'Key changed',
  });
}

async function decryptMsg(peer: string, key: string, id: string) {
  const p = partial.get(key);
  if (!p) return;
  partial.delete(key);
  const joined = Array.from({ length: p.total }, (_, i) => p.parts.get(i + 1) ?? '').join('');
  const myName = me();
  const to = p.mine ? peer : myName;
  let sender: PublicIdentity | null;
  if (p.mine) {
    const mine = await myIdentity();
    sender = mine;
  } else sender = pubOf(contactOf(p.from));
  const base: ChatMsg = { id, from: p.from, mine: p.mine, at: p.at, chunks: p.total };
  if (!sender) {
    addMsg(peer, { ...base, error: `No key card from @${p.from} yet, so this can't be checked.` });
    return;
  }
  try {
    const content = await crypto.chatOpen(p.from, to, sender, joined);
    seenMsg.add(`${p.from}:${id}`);
    addMsg(peer, { ...base, content });
    // Only an incoming, valid, new offer keeps its transfer key; drop every other handle.
    const kept = !p.mine && content.kind === 'offer' && handleOffer(peer, content);
    if (content.keyHandle != null && !kept) void crypto.keyDrop(content.keyHandle).catch(() => undefined);
  } catch (e) {
    addMsg(peer, { ...base, error: describeError(e) });
  }
}

/** Handles one chat line from `peer`'s conversation. */
async function processLine(peer: string, m: PwChatMessage) {
  if (seenLine.has(m.id)) return;
  seenLine.add(m.id);
  const text = m.text.trim();
  if (text.startsWith(KEYCARD_PREFIX)) {
    if (!m.mine) await pinCard(m.from.username, text);
    return;
  }
  if (!text.startsWith(CHUNK_PREFIX)) return;
  const head = text.slice(CHUNK_PREFIX.length);
  const [id, pos] = head.split('.', 2) as [string, string];
  const [i, n] = (pos ?? '').split('/').map(Number) as [number, number];
  if (!id || !Number.isInteger(i) || !Number.isInteger(n) || i < 1 || n < 1 || i > n || n > 64) return;
  // Keyed by sender too, so someone else's chunks can't collide with a message.
  const key = `${m.from.username}:${id}`;
  if (seenMsg.has(key)) return;
  const part = head.slice(id.length + pos.length + 2);
  const p = partial.get(key) ?? {
    total: n,
    parts: new Map(),
    from: m.from.username,
    at: m.at,
    mine: m.mine,
    conv: peer,
  };
  if (p.total !== n) return;
  p.parts.set(i, part);
  partial.set(key, p);
  if (p.parts.size === p.total) await decryptMsg(peer, key, id);
}

// ---------------------------------------------------------------- lifecycle

let unsub: (() => void) | null = null;

/** Starts chat: consent, friends, conversations, live messages. Safe to call again. */
export async function startChat() {
  const s = useChat.getState();
  if (s.status === 'loading' || s.status === 'ready') return;
  if (!useSettings.getState().settings.chatShareEnabled)
    return useChat.setState({ status: 'unavailable', error: 'Chat Share is turned off for this game.' });
  useChat.setState({ status: 'loading', error: null });
  try {
    const [friends, convs] = await Promise.all([
      pw((x) => x.friends.list()),
      pw((x) => x.chat.conversations()),
    ]);
    const map: Record<string, string> = {};
    for (const c of convs) if (c.kind === 'dm' && c.with) map[c.with] = c.id;
    useChat.setState({ status: 'ready', friends, convs: map });
    unsub?.();
    unsub =
      sdk()?.chat.onMessage((e) => {
        const peer = Object.entries(useChat.getState().convs).find(([, id]) => id === e.conversation)?.[0];
        if (peer) void processLine(peer, e.message).then(() => notify(peer, e.message));
      }) ?? null;
  } catch (e) {
    const err = toPwError(e);
    useChat.setState({
      status: err.code === 'refused' ? 'refused' : 'unavailable',
      error:
        err.code === 'refused'
          ? 'You said no to sharing friends and messages with PacCrypt. Chat Share needs it to send and read encrypted messages.'
          : describePwError(err.code),
    });
  }
}

function notify(peer: string, m: PwChatMessage) {
  if (m.mine || useChat.getState().active === peer) return;
  if (m.text.startsWith(CHUNK_PREFIX)) toast(`New encrypted message from @${peer}`, { title: 'Chat Share' });
}

/** Opens a conversation: loads and decrypts its history, and sends our key card once. */
export async function openConversation(peer: string) {
  useChat.setState({ active: peer });
  const conv = useChat.getState().convs[peer];
  if (!conv) return;
  try {
    const hist = await pw((s) => s.chat.history(conv));
    for (const m of hist) await processLine(peer, m);
  } catch (e) {
    useChat.setState({ error: describePwError(toPwError(e).code) });
  }
  await ensureCardSent(peer);
}

async function ensureCardSent(peer: string) {
  const c = contactOf(peer);
  if (c?.cardSent || cardSentBeforePin.has(peer)) return;
  await shareMyKey(peer);
}

export async function shareMyKey(peer: string) {
  const conv = useChat.getState().convs[peer];
  if (!conv) return;
  const mine = await myIdentity();
  await enqueue(conv, [mine.card]);
  const c = contactOf(peer);
  if (c) await putItem('contacts', { ...c, cardSent: true });
  else cardSentBeforePin.add(peer);
}

/** Cards we sent before having a contact record for that friend. */
const cardSentBeforePin = new Set<string>();
useProfile.subscribe((s, prev) => {
  if (s.items.contacts === prev.items.contacts) return;
  for (const peer of cardSentBeforePin) {
    const c = s.items.contacts.find((x) => x.username === peer);
    if (c && !c.cardSent) {
      cardSentBeforePin.delete(peer);
      void putItem('contacts', { ...c, cardSent: true });
    }
  }
});

export async function sendContent(peer: string, content: Omit<ChatContent, 'sent'>) {
  const c = contactOf(peer);
  const pub = pubOf(c);
  if (!pub)
    throw new Error(
      `@${peer} hasn't shared a PacCrypt key yet. Your key card was sent; ask them to open PacCrypt.`,
    );
  if (c?.pending) throw new Error(`@${peer}'s key changed. Accept or reject the new key first.`);
  const conv = useChat.getState().convs[peer]!;
  const max = useSettings.getState().settings.chatMaxChunks;
  const sealed = await crypto.chatSeal(me(), peer, pub, { ...content, sent: Date.now() }, max);
  // Show it straight away; the queue paces the actual sends.
  seenMsg.add(`${me()}:${sealed.msgId}`);
  addMsg(peer, {
    id: sealed.msgId,
    from: me(),
    mine: true,
    at: new Date().toISOString(),
    chunks: sealed.lines.length,
    content: { ...content, sent: Date.now(), keyHandle: null },
  });
  await enqueue(conv, sealed.lines);
  void unlockAchievement('secure-message');
  logActivity('share', `Sent an encrypted ${content.kind === 'file' ? 'file' : 'message'} to @${peer}`);
}

export async function sendLines(peer: string, lines: string[]) {
  const conv = useChat.getState().convs[peer];
  if (conv) await enqueue(conv, lines);
}

/** Replaces this account's chat identity and sends the new key card to every pinned contact. */
export async function rotateIdentity() {
  const old = useProfile.getState().items.vault.find((i) => i.type === 'identity');
  if (old) await deleteItem('vault', String(old.id));
  // Friends who got the old card but whose own card hasn't arrived yet aren't contacts, so they
  // need the new key as well.
  const early = [...cardSentBeforePin];
  cardSentBeforePin.clear();
  const contacts = useProfile.getState().items.contacts;
  for (const c of contacts) if (c.cardSent) await putItem('contacts', { ...c, cardSent: false });
  await myIdentity();
  for (const peer of new Set([...contacts.map((c) => String(c.username)), ...early]))
    if (useChat.getState().convs[peer]) await shareMyKey(peer);
  logActivity('key', 'Made a new chat identity key');
}

export async function acceptKeyChange(peer: string) {
  const c = contactOf(peer);
  if (!c?.pending) return;
  const p = c.pending as PublicIdentity;
  await putItem('contacts', {
    ...c,
    xPub: p.xPub,
    edPub: p.edPub,
    created: p.created,
    pending: null,
    verified: false,
  });
}

export async function rejectKeyChange(peer: string) {
  const c = contactOf(peer);
  if (c) await putItem('contacts', { ...c, pending: null });
}

export async function setVerified(peer: string, verified: boolean) {
  const c = contactOf(peer);
  if (!c) return;
  await putItem('contacts', { ...c, verified });
  if (verified) void unlockAchievement('verified-contact');
}

export async function chunksFor(peer: string, text: string): Promise<number | string> {
  const pub = pubOf(contactOf(peer));
  if (!pub || !text) return 0;
  try {
    const s = await crypto.chatSeal(
      me(),
      peer,
      pub,
      { kind: 'text', text, name: '', mime: '', data: '', sent: 0 },
      64,
    );
    return s.lines.length;
  } catch (e) {
    return describeError(e);
  }
}

onLock(() => {
  unsub?.();
  unsub = null;
  partial.clear();
  seenMsg.clear();
  seenLine.clear();
  queue.length = 0;
  cardSentBeforePin.clear();
  useChat.setState({ status: 'idle', msgs: {}, active: null, error: null });
});
