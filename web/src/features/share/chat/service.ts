/**
 * Secure Chat Share (PLAN §6): key cards, trust on first use, the paced send queue and the
 * inbox. Plaintext only lives in memory while unlocked; the network (networks.ts) carries ciphertext.
 */
import { create } from 'zustand';
import { crypto } from '../../../crypto/client';
import { describeError } from '../../../crypto/rpc';
import type { ChatContent, ChatOpened, PublicIdentity, SharedItem } from '../../../crypto/types';
import { describePwError, pw, PwError, toPwError } from '../../../patchwork/pw';
import type { PwChatMessage, PwFriend } from '../../../patchwork/types';
import {
  deleteItem,
  flush,
  logActivity,
  mutate,
  putItem,
  useProfile,
  type Item,
} from '../../../account/profile';
import { unlock as unlockAchievement } from '../../../app/rewards';
import { onLock } from '../../../state/session';
import { useSettings } from '../../../state/settings';
import { toast } from '../../../state/toasts';
import {
  activeNets,
  nameOf,
  netOf,
  network,
  NETWORKS,
  roomEvents,
  say,
  type Ask,
  type NetId,
} from './networks';
import { handleOffer, handleOfferEnd, sendLive } from './transfer';

/** How PacCrypt spots its own lines in Patchwork chat. Must match `chat.rs`. */
const KEYCARD_PREFIX = 'PCKEY1.';
const CHUNK_PREFIX = 'PCMSG1.';

export interface ChatMsg {
  /** msg_id from the envelope (de-duplicates chunks seen twice) */
  id: string;
  from: string;
  mine: boolean;
  /** milliseconds since 1970 */
  at: number;
  content?: ChatOpened;
  error?: string;
  /** A normal Patchwork message, not encrypted. */
  plain?: { text: string; state?: 'removed' | 'held' | 'card' };
  /** how many chat messages it took */
  chunks: number;
}

interface NetState {
  status: 'idle' | 'loading' | 'ready' | 'refused' | 'unavailable';
  error: string | null;
}
const IDLE: NetState = { status: 'idle', error: null };

/** Everywhere below, a friend's `username` says which network they are on (see networks.ts). */
interface ChatState {
  nets: Record<NetId, NetState>;
  friends: PwFriend[];
  /** PacCrypt friend requests, and people this account blocked. */
  asks: Ask[];
  /** username → conversation id */
  convs: Record<string, string>;
  /** username → decrypted messages, oldest first */
  msgs: Record<string, ChatMsg[]>;
  /** Friends who have our current key card but whose own hasn't arrived, so they aren't contacts yet. */
  cardSent: Record<string, true>;
  /** username → id of the oldest message read, when there may be older ones */
  older: Record<string, number>;
  /** messages waiting in the send queue */
  queued: number;
  active: string | null;
}

export const useChat = create<ChatState>(() => ({
  nets: { paccrypt: IDLE, patchwork: IDLE },
  friends: [],
  asks: [],
  convs: {},
  msgs: {},
  cardSent: {},
  older: {},
  queued: 0,
  active: null,
}));

/** Short, so it fits a friend card beside the Share key button. */
export const presenceText = ({ presence: p }: PwFriend) =>
  p.state === 'playing' && p.game === 'paccrypt' ? 'here now' : p.state;
/** Patchwork says `playing` for a friend who is in a game, PacCrypt included. */
export const isOnline = (f: PwFriend) => f.presence.state !== 'offline';

const setNet = (net: NetId, s: NetState) => useChat.setState((c) => ({ nets: { ...c.nets, [net]: s } }));
const setFriends = (net: NetId, list: PwFriend[], asks: Ask[]) =>
  useChat.setState((s) => ({
    friends: [...s.friends.filter((f) => netOf(f.username) !== net), ...list],
    ...(net === 'paccrypt' ? { asks } : {}),
  }));

const me = (peer: string) => network(peer).me();

/** One identity key per network. One without a network is from before PacCrypt had its own chat. */
const identityOf = (net: NetId) =>
  useProfile.getState().items.vault.find((i) => i.type === 'identity' && (i.network ?? 'patchwork') === net);
const hasIdentity = (net: NetId) => !!identityOf(net);

/** This account's chat identity. Creating it goes through `mutate` so the vault syncs. */
export function myIdentity(net: NetId) {
  const has = hasIdentity(net);
  const make = () => crypto.chatIdentity(NETWORKS[net].me(), Date.now());
  return has ? make() : mutate('vault', make);
}

export function contactOf(username: string): Item | undefined {
  return useProfile.getState().items.contacts.find((c) => c.username === username);
}

let contactQueue: Promise<unknown> = Promise.resolve();
let session = 0;

/**
 * Changes one contact. Changes run one at a time and each starts from the saved copy, so a slow one
 * (our card was sent) can't undo another (their new key was accepted). `change` returns what to
 * save, or null for nothing. Resolves true if it saved.
 */
function changeContact(
  peer: string,
  change: (c: Item | undefined) => Record<string, unknown> | null,
): Promise<boolean> {
  const mine = session;
  const job = contactQueue.then(async () => {
    if (mine !== session) return false; // locked since: this may be another account
    const next = change(contactOf(peer));
    if (next) await putItem('contacts', next);
    return !!next;
  });
  contactQueue = job.catch(() => undefined);
  return job;
}

export function pubOf(c: Item | undefined): PublicIdentity | null {
  return c && typeof c.xPub === 'string'
    ? { xPub: c.xPub, edPub: String(c.edPub), created: Number(c.created ?? 0) }
    : null;
}

// ---------------------------------------------------------------- Patchwork's send queue (6 per 12 s)

const FILTERED =
  "Patchwork's word filter changed it on the way, by chance, so your friend can't read it. Send it again.";

function describeSendError(e: PwError) {
  return e.code === 'refused'
    ? "Patchwork wouldn't deliver it. Your friend may not accept direct messages, or messages may be off for you or for PacCrypt."
    : describePwError(e.code);
}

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
        const m = await pw((s) => s.chat.send(job.conv, job.text));
        // The word filter can star out part of our random-looking text, or hold it for review.
        // Either way the friend never gets a line they can open.
        if (m.held || m.text !== job.text) throw new Error(FILTERED);
        job.resolve();
      } catch (e) {
        job.reject(e instanceof PwError ? new Error(describeSendError(e)) : e);
      }
    }
  } finally {
    pumping = false;
    useChat.setState({ queued: 0 });
  }
}

async function enqueue(peer: string, conv: string, lines: string[]): Promise<void> {
  const net = network(peer);
  if (net.send) return net.send(conv, lines);
  const all = lines.map(
    (text) => new Promise<void>((resolve, reject) => queue.push({ conv, text, resolve, reject })),
  );
  useChat.setState({ queued: queue.length });
  void pump();
  await Promise.all(all);
}

// ---------------------------------------------------------------- inbox

const partial = new Map<
  string,
  { total: number; parts: Map<number, string>; from: string; at: number; mine: boolean; conv: string }
>();
const seenMsg = new Set<string>();
/** Line ids, which are only unique within a network. */
const seenLine = new Set<string>();
const lineKey = (peer: string, id: number) => `${netOf(peer)}:${id}`;

function addMsg(peer: string, m: ChatMsg) {
  useChat.setState((s) => {
    const list = (s.msgs[peer] ?? []).filter((x) => x.id !== m.id);
    return { msgs: { ...s.msgs, [peer]: [...list, m].sort((a, b) => a.at - b.at) } };
  });
}

async function pinCard(from: string, text: string) {
  let card: PublicIdentity;
  try {
    card = await crypto.chatParseKeycard(text, from);
  } catch {
    return; // forged or damaged: ignore
  }
  let changed = false;
  await changeContact(from, (c) => {
    if (!c) return { id: `u-${from}`, username: from, ...card, verified: false, firstSeen: Date.now() };
    if (c.xPub === card.xPub && c.edPub === card.edPub) return null;
    // An older card replayed from history is not a key change.
    if (card.created < Number(c.created ?? 0)) return null;
    const pend = c.pending as PublicIdentity | null | undefined;
    if (pend && (card.created < pend.created || pend.xPub === card.xPub)) return null;
    // A different key for someone we already pinned: hold it until the player accepts it.
    changed = true;
    return { ...c, pending: card };
  });
  if (!changed) return;
  toast(`@${nameOf(from)}'s PacCrypt key changed. Check it before you trust it.`, {
    kind: 'warn',
    title: 'Key changed',
  });
}

/** Resolves true for a new message worth a notification. */
async function decryptMsg(peer: string, key: string, id: string): Promise<boolean> {
  const p = partial.get(key);
  if (!p) return false;
  partial.delete(key);
  const joined = Array.from({ length: p.total }, (_, i) => p.parts.get(i + 1) ?? '').join('');
  const myName = me(peer);
  const to = p.mine ? peer : myName;
  let sender: PublicIdentity | null;
  if (p.mine) {
    sender = await myIdentity(netOf(peer));
  } else sender = pubOf(contactOf(p.from));
  const base: ChatMsg = { id, from: p.from, mine: p.mine, at: p.at, chunks: p.total };
  if (!sender) {
    addMsg(peer, { ...base, error: `No key card from @${nameOf(p.from)} yet, so this can't be checked.` });
    return true;
  }
  try {
    const content = await crypto.chatOpen(p.from, to, sender, joined);
    seenMsg.add(`${p.from}:${id}`);
    if (content.kind === 'offer-end') {
      handleOfferEnd(peer, p.mine, content.text);
      return false;
    }
    addMsg(peer, { ...base, content });
    // A shared entry stays while it is on screen, and an incoming, valid, new offer keeps its transfer
    // key. Drop every other handle.
    const shared = !!content.item && content.keyHandle != null;
    if (shared) dropAtEnd({ handle: content.keyHandle!, view: content.item! });
    const kept = shared || (!p.mine && content.kind === 'offer' && handleOffer(peer, content));
    if (content.keyHandle != null && !kept) void crypto.keyDrop(content.keyHandle).catch(() => undefined);
    return content.kind !== 'offer'; // a new offer has its own notification
  } catch (e) {
    addMsg(peer, { ...base, error: describeError(e) });
    return true;
  }
}

/** One line at a time per friend: two key cards read at once would both look like the first. */
const inbox = new Map<string, Promise<unknown>>();
function processLine(peer: string, m: PwChatMessage): Promise<boolean> {
  const next = (inbox.get(peer) ?? Promise.resolve()).then(() => readLine(peer, m));
  inbox.set(
    peer,
    next.catch(() => undefined),
  );
  return next;
}

/** Handles one chat line from `peer`'s conversation. */
async function readLine(peer: string, m: PwChatMessage): Promise<boolean> {
  if (seenLine.has(lineKey(peer, m.id))) return false;
  seenLine.add(lineKey(peer, m.id));
  const text = m.text.trim();
  if (m.removed || (!text.startsWith(KEYCARD_PREFIX) && !text.startsWith(CHUNK_PREFIX))) {
    const state = m.removed ? 'removed' : m.held ? 'held' : text ? undefined : 'card';
    addMsg(peer, {
      id: `plain:${m.id}`,
      from: m.from?.username ?? peer,
      mine: m.mine,
      at: m.at,
      chunks: 1,
      plain: { text: m.text, state },
    });
    return false; // Patchwork tells the player about these itself
  }
  // No sender (their account is gone) means nothing to check a signature against.
  if (!m.from || netOf(m.from.username) !== netOf(peer)) return false;
  if (text.startsWith(KEYCARD_PREFIX)) {
    if (!m.mine) await pinCard(m.from.username, text);
    // Our current card is already in this chat (not one from before a key change).
    else if (!hasMyKey(peer) && hasIdentity(netOf(peer)) && (await myIdentity(netOf(peer))).card === text)
      await markShared(peer);
    return false;
  }
  const head = text.slice(CHUNK_PREFIX.length);
  const [id, pos] = head.split('.', 2) as [string, string];
  const [i, n] = (pos ?? '').split('/').map(Number) as [number, number];
  if (!id || !Number.isInteger(i) || !Number.isInteger(n) || i < 1 || n < 1 || i > n || n > 64) return false;
  // Keyed by sender too, so someone else's chunks can't collide with a message.
  const key = `${m.from.username}:${id}`;
  if (seenMsg.has(key)) return false;
  const part = head.slice(id.length + pos.length + 2);
  const p = partial.get(key) ?? {
    total: n,
    parts: new Map(),
    from: m.from.username,
    at: m.at,
    mine: m.mine,
    conv: peer,
  };
  if (p.total !== n) return false;
  p.parts.set(i, part);
  p.at = Math.min(p.at, m.at); // the rest may come from an older page
  partial.set(key, p);
  return p.parts.size === p.total && (await decryptMsg(peer, key, id));
}

// ---------------------------------------------------------------- lifecycle

const unsub: Record<NetId, (() => void)[]> = { paccrypt: [], patchwork: [] };
function stopNet(net: NetId) {
  for (const off of unsub[net]) off();
  unsub[net] = [];
}

/** Conversations that aren't a direct message with someone, so they aren't looked up again. */
const otherConvs = new Set<string>();

async function loadConvs(net: NetId) {
  const r = await NETWORKS[net].conversations();
  for (const id of r.other) otherConvs.add(id);
  useChat.setState((s) => ({
    convs: { ...Object.fromEntries(Object.entries(s.convs).filter(([p]) => netOf(p) !== net)), ...r.with },
  }));
}

/** The chat with `peer` if there is one, asking the network again if we don't know it. */
async function findConv(peer: string): Promise<string | undefined> {
  if (!useChat.getState().convs[peer]) await loadConvs(netOf(peer));
  return useChat.getState().convs[peer];
}

/**
 * The chat with `peer`, started if there isn't one. Patchwork then asks the player to confirm, so
 * only call this for something they pressed. It waits for their answer, up to a few minutes.
 */
async function needConv(peer: string): Promise<string> {
  const known = await findConv(peer).catch(() => undefined);
  if (known) return known;
  try {
    const id = await network(peer).open(peer);
    useChat.setState((s) => ({ convs: { ...s.convs, [peer]: id } }));
    return id;
  } catch (e) {
    if (netOf(peer) === 'paccrypt') throw e;
    throw new Error(describeStartError(peer, toPwError(e)), { cause: e });
  }
}

function describeStartError(peer: string, e: PwError) {
  switch (e.code) {
    case 'refused':
      return `The chat with @${peer} wasn't started. Either you said no, or their privacy settings don't allow it.`;
    case 'busy':
      return 'Patchwork is still waiting for your answer about another chat.';
    case 'timeout':
      return "Patchwork didn't get an answer in time. Try again.";
    case 'rate_limited':
      return 'You started a lot of chats just now. Wait a moment and try again.';
    default:
      return describePwError(e.code);
  }
}

async function onLine(net: NetId, conversation: string, m: PwChatMessage) {
  const peerOf = () => Object.entries(useChat.getState().convs).find(([, id]) => id === conversation)?.[0];
  if (!peerOf() && !otherConvs.has(conversation)) await loadConvs(net);
  const peer = peerOf();
  if (!peer) return void otherConvs.add(conversation);
  if ((await processLine(peer, m)) && !m.mine && useChat.getState().active !== peer)
    toast(`New encrypted message from @${nameOf(peer)}`, { title: 'Chat Share' });
}

/** Reads the chat with `peer`. Goes back a few pages while their key card hasn't turned up. */
async function readHistory(peer: string, conv: string) {
  const net = network(peer);
  let lines = await net.history(conv);
  let first = lines[0];
  const hasCard = () =>
    contactOf(peer) || lines.some((m) => !m.mine && m.text.trim().startsWith(KEYCARD_PREFIX));
  // Read before, and away since: also go back to where we were.
  const gap = () =>
    opened.has(peer) && lines.length % HISTORY_PAGE === 0 && !seenLine.has(lineKey(peer, first!.id));
  for (let page = 0; first && ((page < 4 && !hasCard()) || (page < 20 && gap())); page++) {
    const older = await net.history(conv, first.id);
    if (!older.length) break;
    lines = [...older, ...lines];
    first = older[0];
  }
  for (const m of lines) await processLine(peer, m);
  // Opened before: it may have been read further back than this.
  if (!opened.has(peer)) noteOlder(peer, lines);
  opened.add(peer);
}

const opened = new Set<string>();

/** Both networks send history in pages of this many. */
const HISTORY_PAGE = 50;

function noteOlder(peer: string, lines: PwChatMessage[]) {
  useChat.setState((s) => {
    const { [peer]: _, ...older } = s.older;
    if (lines.length >= HISTORY_PAGE) older[peer] = lines[0]!.id;
    return { older };
  });
}

/** Reads the page before the oldest message we have. */
export async function loadOlder(peer: string) {
  const { convs, older } = useChat.getState();
  const conv = convs[peer];
  if (!conv || !older[peer]) return;
  const lines = await network(peer).history(conv, older[peer]);
  for (const m of lines) await processLine(peer, m);
  noteOlder(peer, lines);
}

/** Picks up key cards friends sent while we were away, so nobody has to open each chat for it. */
async function collectCards(net: NetId) {
  const { friends, convs } = useChat.getState();
  for (const f of friends) {
    const conv = convs[f.username];
    if (netOf(f.username) !== net || !conv || contactOf(f.username)) continue;
    if (useChat.getState().nets[net].status !== 'ready') return;
    await readHistory(f.username, conv).catch(() => undefined);
  }
}

/** Starts chat on every network this user has. Safe to call again. */
export async function startChat() {
  await Promise.all(activeNets().map(startNet));
}

async function startNet(net: NetId) {
  const { status } = useChat.getState().nets[net];
  if (status === 'loading' || status === 'ready') return;
  if (!useSettings.getState().settings.chatShareEnabled)
    return setNet(net, { status: 'unavailable', error: 'Chat Share is turned off here.' });
  setNet(net, { status: 'loading', error: null });
  const mine = session;
  try {
    const [r] = await Promise.all([NETWORKS[net].friends(), loadConvs(net)]);
    // Locked while the network was answering: stay stopped.
    if (mine !== session) return;
    setFriends(net, r.friends, r.asks);
    setNet(net, { status: 'ready', error: null });
    stopNet(net);
    unsub[net] = [
      NETWORKS[net].listen({
        line: (conv, m) => void onLine(net, conv, m).catch(() => undefined),
        friends: (list, asks) => void friendsChanged(net, list, asks),
        again: () => void catchUp(net),
      }),
    ];
    if (net === 'paccrypt') unsub[net].push(roomEvents());
    void collectCards(net);
  } catch (e) {
    if (mine !== session) return;
    const refused = toPwError(e).code === 'refused';
    setNet(net, {
      status: refused ? 'refused' : 'unavailable',
      error:
        refused && net === 'patchwork'
          ? 'You said no to sharing friends and messages with PacCrypt. Chat Share needs it to send and read encrypted messages.'
          : say(net, e),
    });
  }
}

/** Asks again after a no, or after the network couldn't be reached. */
export function retryChat(net: NetId) {
  setNet(net, IDLE);
  return startNet(net);
}

async function friendsChanged(net: NetId, list: PwFriend[], asks: Ask[]) {
  setFriends(net, list, asks);
  if (net !== 'paccrypt') return;
  // A PacCrypt conversation exists exactly as long as the friendship.
  const { active, convs } = useChat.getState();
  const names = new Set(list.map((f) => f.username));
  if (active && netOf(active) === net && !names.has(active)) useChat.setState({ active: null });
  if ([...names].some((n) => !convs[n]) || Object.keys(convs).some((p) => netOf(p) === net && !names.has(p)))
    await loadConvs(net).catch(() => undefined);
}

/** After a lost connection: reads what was missed in every chat that was open before. */
async function catchUp(net: NetId) {
  for (const peer of [...opened]) {
    const conv = useChat.getState().convs[peer];
    if (netOf(peer) === net && conv) await readHistory(peer, conv).catch(() => undefined);
  }
}

/** Opens a conversation: loads and decrypts its history, and sends our key card once. */
export async function openConversation(peer: string) {
  useChat.setState({ active: peer });
  try {
    const conv = await findConv(peer);
    if (conv) await readHistory(peer, conv);
  } catch (e) {
    toast(say(netOf(peer), e), { kind: 'warn', title: 'Chat Share' });
    return;
  }
  await ensureCardSent(peer).catch((e) =>
    toast(describeError(e), { kind: 'warn', title: 'Your key card was not sent' }),
  );
}

async function ensureCardSent(peer: string) {
  if (!hasMyKey(peer)) await shareMyKey(peer);
}

/** Whether `peer` was sent our current key card. */
export const hasMyKey = (peer: string) => !!contactOf(peer)?.cardSent || !!useChat.getState().cardSent[peer];

async function markShared(peer: string) {
  if (!(await changeContact(peer, (c) => (c ? { ...c, cardSent: true } : null))))
    useChat.setState((s) => ({ cardSent: { ...s.cardSent, [peer]: true } }));
}

const sharing = new Map<string, Promise<void>>();

/** Sends our key card to `peer`. Throws, with a message for the player, if it can't. */
export function shareMyKey(peer: string): Promise<void> {
  // Pressing the button while opening the chat already sends it must not send it twice.
  const running = sharing.get(peer);
  if (running) return running;
  const job = (async () => {
    const conv = await needConv(peer);
    const isNew = !hasIdentity(netOf(peer));
    const mine = await myIdentity(netOf(peer));
    // Save a new key before anyone gets its card: closing the tab now would lose it for good.
    if (isNew) await flush();
    await enqueue(peer, conv, [mine.card]);
    await markShared(peer);
  })().finally(() => sharing.delete(peer));
  sharing.set(peer, job);
  return job;
}

// Once a friend becomes a contact, the vault remembers that they have our card.
useProfile.subscribe((s, prev) => {
  if (s.items.contacts === prev.items.contacts) return;
  const early = useChat.getState().cardSent;
  for (const c of s.items.contacts) {
    const peer = String(c.username);
    if (!early[peer]) continue;
    const { [peer]: _, ...rest } = useChat.getState().cardSent;
    useChat.setState({ cardSent: rest });
    if (!c.cardSent) void markShared(peer);
  }
});

/** The friend's key, once everything a message needs is in place. Throws with the reason if not. */
async function readyToSend(peer: string): Promise<{ conv: string; pub: PublicIdentity }> {
  const c = contactOf(peer);
  const pub = pubOf(c);
  if (!pub)
    throw new Error(
      `@${nameOf(peer)} hasn't shared a PacCrypt key yet. Your key card was sent; ask them to open PacCrypt.`,
    );
  if (c?.pending) throw new Error(`@${nameOf(peer)}'s key changed. Accept or reject the new key first.`);
  const conv = await needConv(peer);
  // They can't check our signature without our card, so it has to arrive first.
  await ensureCardSent(peer);
  return { conv, pub };
}

export async function sendContent(peer: string, content: Omit<ChatContent, 'sent'>) {
  const { conv, pub } = await readyToSend(peer);
  const max = useSettings.getState().settings.chatMaxChunks;
  const sealed = await crypto.chatSeal(me(peer), peer, pub, { ...content, sent: Date.now() }, max);
  await post(peer, conv, sealed, content);
  void unlockAchievement('secure-message');
  logActivity(
    'share',
    `Sent an encrypted ${content.kind === 'file' ? 'file' : 'message'} to @${nameOf(peer)}`,
  );
}

/**
 * Sends a vault entry. WASM reads and encrypts it; for a 2FA code, only its codes for `minutes`.
 * `codeId` is a 2FA code to send along with a login.
 */
export async function sendItem(
  peer: string,
  id: string,
  codeId: string | null,
  minutes: number,
  title: string,
) {
  const { conv, pub } = await readyToSend(peer);
  const max = useSettings.getState().settings.chatMaxChunks;
  const sealed = await crypto.chatSealItem(me(peer), peer, pub, id, codeId, minutes, max, Date.now());
  const { handle, view } = sealed.copy;
  dropAtEnd(sealed.copy);
  await post(peer, conv, sealed, {
    kind: sealed.kind,
    text: '',
    name: '',
    mime: '',
    data: '',
    keyHandle: handle,
    item: view,
  });
  void unlockAchievement('secure-message');
  logActivity('share', `Shared ${title} with @${nameOf(peer)} in encrypted chat`);
}

/** Timed codes leave memory when their time is up, also while no one is looking at them. */
const ending = new Set<ReturnType<typeof setTimeout>>();
function dropAtEnd({ handle, view }: SharedItem) {
  const end = view.type === 'code' ? view.end : view.type === 'login' ? view.code?.end : undefined;
  if (!end) return;
  const t = setTimeout(
    () => {
      ending.delete(t);
      void crypto.itemCodeDrop(handle).catch(() => undefined);
    },
    Math.min(Math.max(0, end - Date.now()), 2 ** 31 - 1),
  );
  ending.add(t);
}

/** Shows a sealed message in the conversation and sends it. */
async function post(
  peer: string,
  conv: string,
  sealed: { msgId: string; lines: string[] },
  content: Omit<ChatContent, 'sent'> & Partial<ChatOpened>,
) {
  // Show it straight away; the queue paces the actual sends.
  seenMsg.add(`${me(peer)}:${sealed.msgId}`);
  addMsg(peer, {
    id: sealed.msgId,
    from: me(peer),
    mine: true,
    at: Date.now(),
    chunks: sealed.lines.length,
    content: { keyHandle: null, ...content, sent: Date.now() },
  });
  try {
    await enqueue(peer, conv, sealed.lines);
  } catch (e) {
    // It didn't arrive, so don't leave it looking sent.
    useChat.setState((s) => ({
      msgs: { ...s.msgs, [peer]: (s.msgs[peer] ?? []).filter((x) => x.id !== sealed.msgId) },
    }));
    if (content.keyHandle != null) void crypto.keyDrop(content.keyHandle).catch(() => undefined);
    throw e;
  }
}

/** Offers a file as a live transfer. The offer is a message in the conversation. */
export async function offerLive(peer: string, file: File) {
  const { conv, pub } = await readyToSend(peer);
  await sendLive(peer, file, pub, (offer, name, meta) =>
    post(peer, conv, offer, { kind: 'offer', text: meta, name, mime: '', data: '' }),
  );
}

/** Tells `peer` that a transfer was cancelled or denied: encrypted and signed like any message. */
export async function sendOfferEnd(peer: string, xfer: string, why: 'cancelled' | 'declined') {
  const { conv, pub } = await readyToSend(peer);
  const text = JSON.stringify({ xfer, why });
  const sealed = await crypto.chatSeal(
    me(peer),
    peer,
    pub,
    { kind: 'offer-end', text, name: '', mime: '', data: '', sent: Date.now() },
    useSettings.getState().settings.chatMaxChunks,
  );
  seenMsg.add(`${me(peer)}:${sealed.msgId}`);
  await enqueue(peer, conv, sealed.lines);
}

/** Replaces this account's chat identity and sends the new key card to every pinned contact. */
export async function rotateIdentity(net: NetId) {
  const old = identityOf(net);
  if (old) await deleteItem('vault', String(old.id));
  // Friends who got the old card but whose own card hasn't arrived yet aren't contacts, so they
  // need the new key as well.
  await Promise.allSettled(sharing.values());
  const here = (p: string) => netOf(p) === net;
  const sent = Object.entries(useChat.getState().cardSent);
  const early = sent.map(([p]) => p).filter(here);
  useChat.setState({ cardSent: Object.fromEntries(sent.filter(([p]) => !here(p))) });
  const contacts = useProfile.getState().items.contacts.filter((c) => here(String(c.username)));
  for (const { username } of contacts)
    await changeContact(String(username), (c) => (c?.cardSent ? { ...c, cardSent: false } : null));
  await myIdentity(net);
  await flush();
  for (const peer of new Set([...contacts.map((c) => String(c.username)), ...early]))
    // One that fails keeps its Share key button in the friends list.
    if (useChat.getState().convs[peer]) await shareMyKey(peer).catch(() => undefined);
  logActivity('key', 'Made a new chat identity key');
}

export async function acceptKeyChange(peer: string) {
  // Only the key the player was asked about, not one that came in since.
  const p = contactOf(peer)?.pending as PublicIdentity | null | undefined;
  if (!p) return;
  await changeContact(peer, (c) =>
    (c?.pending as PublicIdentity | null | undefined)?.xPub === p.xPub
      ? { ...c, xPub: p.xPub, edPub: p.edPub, created: p.created, pending: null, verified: false }
      : null,
  );
}

export async function rejectKeyChange(peer: string) {
  await changeContact(peer, (c) => (c ? { ...c, pending: null } : null));
}

export async function setVerified(peer: string, verified: boolean) {
  // The safety number shown belongs to this key.
  const key = contactOf(peer)?.xPub;
  const saved = await changeContact(peer, (c) => (c && c.xPub === key ? { ...c, verified } : null));
  if (saved && verified) void unlockAchievement('verified-contact');
}

export async function chunksFor(peer: string, text: string): Promise<number | string> {
  const pub = pubOf(contactOf(peer));
  if (!pub || !text) return 0;
  try {
    const s = await crypto.chatSeal(
      me(peer),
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
  session++;
  stopNet('paccrypt');
  stopNet('patchwork');
  inbox.clear();
  otherConvs.clear();
  partial.clear();
  seenMsg.clear();
  seenLine.clear();
  opened.clear();
  queue.length = 0;
  sharing.clear();
  for (const t of ending) clearTimeout(t); // the handles are gone, and numbers can start over
  ending.clear();
  useChat.setState({
    nets: { paccrypt: IDLE, patchwork: IDLE },
    friends: [],
    asks: [],
    convs: {},
    msgs: {},
    cardSent: {},
    older: {},
    active: null,
  });
});
