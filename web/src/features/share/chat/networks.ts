/**
 * The two places encrypted chat travels through (PLAN §6): Patchwork's chat, and PacCrypt's own
 * server. They never mix. A PacCrypt friend is `pc:<name>` in contacts, keys and signatures, so
 * @fox here and @fox on Patchwork are two people, and no message can be replayed on the other side.
 */
import { useMemo } from 'react';
import { useAccount, type Account } from '../../../account/native';
import { useProfile } from '../../../account/profile';
import { describeError } from '../../../crypto/rpc';
import { api } from '../../../net/api';
import { liveOp, listenLive } from '../../../net/live';
import { describePwError, pw, sdk, toPwError } from '../../../patchwork/pw';
import { isMember, usePlatform } from '../../../patchwork/store';
import type { PwChatMessage, PwFriend } from '../../../patchwork/types';

export type NetId = 'paccrypt' | 'patchwork';

const PC = 'pc:';
export const netOf = (peer: string): NetId => (peer.startsWith(PC) ? 'paccrypt' : 'patchwork');
/** The name to show. The network is always shown next to it where both can appear. */
export const nameOf = (peer: string) => (peer.startsWith(PC) ? peer.slice(PC.length) : peer);

/** Someone who isn't a PacCrypt friend yet, or whom this account blocked. */
export interface Ask {
  username: string;
  state: 'incoming' | 'asked' | 'blocked';
}

export interface ChatNetwork {
  id: NetId;
  label: string;
  /** This user's name on the network, as it is signed. */
  me(): string;
  friends(): Promise<{ friends: PwFriend[]; asks: Ask[] }>;
  /** friend → conversation id, and the ids that aren't with one friend. */
  conversations(): Promise<{ with: Record<string, string>; other: string[] }>;
  history(conv: string, before?: number): Promise<PwChatMessage[]>;
  /** Starts a conversation. Patchwork asks the player first. */
  open(peer: string): Promise<string>;
  /** Sends all lines at once. Missing on Patchwork, where they go one by one, paced. */
  send?(conv: string, lines: string[]): Promise<void>;
  listen(on: {
    line: (conv: string, m: PwChatMessage) => void;
    friends: (list: PwFriend[], asks: Ask[]) => void;
    /** The connection is back: something may have been missed. */
    again: () => void;
  }): () => void;
  /** A private two-person relay for live transfers. It only sees ciphertext. */
  room: {
    create(): Promise<string>;
    join(code: string): Promise<unknown>;
    leave(host: boolean): Promise<unknown>;
    send(data: unknown): Promise<unknown>;
    listen(onData: (d: unknown) => void, onClose: () => void): void;
  };
  /** A nudge outside chat, if the network has one. */
  invite?(peer: string): void;
}

const patchwork: ChatNetwork = {
  id: 'patchwork',
  label: 'Patchwork',
  me: () => usePlatform.getState().player.username ?? '',
  // A name with our prefix can't be a Patchwork name. Never let one pass for a PacCrypt friend.
  friends: async () => ({ friends: (await pw((s) => s.friends.list())).filter(real), asks: [] }),
  conversations: async () => {
    const out = { with: {} as Record<string, string>, other: [] as string[] };
    for (const c of await pw((s) => s.chat.conversations())) {
      if (c.kind === 'dm' && c.with && real(c.with)) out.with[c.with.username] = c.id;
      else out.other.push(c.id);
    }
    return out;
  },
  history: (conv, before) => pw((s) => (before ? s.chat.history(conv, before) : s.chat.history(conv))),
  // No retries: `busy` means another prompt is still open, and that takes as long as it takes.
  open: async (peer) => (await pw((s) => s.chat.openDm(peer), 0)).id,
  listen(on) {
    const s = sdk();
    if (!s) return () => undefined;
    const off = [
      s.chat.onMessage((e) => on.line(e.conversation, e.message)),
      s.friends.onChange((list) => on.friends(list.filter(real), [])),
    ];
    return () => off.forEach((f) => f());
  },
  room: {
    create: async () => (await pw((s) => s.mp.create({ max: 2, private: true, model: 'relay' }))).code,
    join: (code) => pw((s) => s.mp.join(code)),
    leave: (host) => pw((s) => (host ? s.mp.close() : s.mp.leave())),
    send: (data) => pw((s) => s.mp.send(data)),
    listen(onData, onClose) {
      const s = sdk();
      s?.mp.onMessage((e) => onData(e.data));
      s?.mp.onClose(() => onClose());
    },
  },
  // Ignored if invites are refused. Patchwork can read it, so no file name.
  invite: (peer) =>
    void pw((s) => s.invites.send(peer, { app: 'paccrypt', t: 'pcf1' })).catch(() => undefined),
};
function real(f: { username: string }) {
  return !f.username.includes(':');
}

interface ServerFriend {
  username: string;
  displayName: string;
  state: 'friends' | Ask['state'];
  online: boolean;
}
interface ServerLine {
  id: number;
  mine: boolean;
  text: string;
  at: number;
}
const mePc = () => PC + (useAccount.getState().account?.username ?? '');
const fromServer = (peer: string, l: ServerLine): PwChatMessage => ({
  ...l,
  from: { username: l.mine ? mePc() : peer, displayName: nameOf(peer) },
});
const at = (peer: string) => `/chat/with/${encodeURIComponent(nameOf(peer))}`;

const paccrypt: ChatNetwork = {
  id: 'paccrypt',
  label: 'PacCrypt',
  me: mePc,
  async friends() {
    const { friends: all } = await api<{ friends: ServerFriend[] }>('GET', '/chat/friends');
    return {
      friends: all
        .filter((f) => f.state === 'friends')
        .map((f) => ({
          username: PC + f.username,
          displayName: f.displayName,
          presence: { state: f.online ? 'online' : 'offline' },
        })),
      asks: all.flatMap((f) => (f.state === 'friends' ? [] : [{ username: f.username, state: f.state }])),
    };
  },
  // Every friend has one, and its id is the friend.
  async conversations() {
    const { friends } = await this.friends();
    return { with: Object.fromEntries(friends.map((f) => [f.username, f.username])), other: [] };
  },
  async history(conv, before) {
    const q = before ? `?before=${before}` : '';
    const { messages } = await api<{ messages: ServerLine[] }>('GET', at(conv) + q);
    return messages.map((l) => fromServer(conv, l));
  },
  open: (peer) =>
    Promise.reject(new Error(`@${nameOf(peer)} isn't your friend on PacCrypt, so you can't write to them.`)),
  send: async (conv, lines) => void (await api('POST', at(conv), { lines })),
  listen(on) {
    let first = true;
    const load = () =>
      this.friends().then(
        (r) => on.friends(r.friends, r.asks),
        () => undefined,
      );
    return listenLive((e) => {
      if (e.t === 'message') {
        const peer = PC + String(e.with);
        on.line(peer, fromServer(peer, e.message as ServerLine));
      } else if (e.t === 'friends') void load();
      else if (e.t === 'open') {
        if (!first) void load();
        first = false;
        on.again();
      }
    });
  },
  room: {
    create: async () => (await liveOp<{ code: string }>('room_create')).code,
    join: (code) => liveOp('room_join', { code }),
    leave: () => liveOp('room_leave'),
    send: (data) => liveOp('room_send', { data }),
    listen(onData, onClose) {
      // Only while chat is running, which holds the connection open.
      listenRoom = { onData, onClose };
    },
  },
};

let listenRoom: { onData: (d: unknown) => void; onClose: () => void } | null = null;
/** Room events arrive on the same connection as chat, so chat passes them on. */
export function roomEvents(): () => void {
  return listenLive((e) => {
    if (e.t === 'room_message') listenRoom?.onData(e.data);
    else if (e.t === 'room_closed' || e.t === 'closed') listenRoom?.onClose();
  });
}

export const NETWORKS: Record<NetId, ChatNetwork> = { paccrypt, patchwork };
export const network = (peer: string) => NETWORKS[netOf(peer)];

/** What to tell the user when a network said no. */
export const say = (net: NetId, e: unknown) =>
  net === 'paccrypt' ? describeError(e) : describePwError(toPwError(e).code);

function which(use: string | null, account: Account | null, here: string | undefined): NetId[] {
  const out: NetId[] = [];
  if (use === 'account' && account) out.push('paccrypt');
  // An account's vault holds one Patchwork chat identity, for the player it is linked to.
  const mine = use === 'patchwork' || account?.patchwork?.username.toLowerCase() === here?.toLowerCase();
  if (here && mine) out.push('patchwork');
  return out;
}
const here = (s: ReturnType<typeof usePlatform.getState>) => (isMember(s) ? s.player.username : undefined);

/** The networks this user can chat on right now. */
export const activeNets = () =>
  which(useProfile.getState().use, useAccount.getState().account, here(usePlatform.getState()));

export function useNets(): NetId[] {
  const use = useProfile((s) => s.use);
  const account = useAccount((s) => s.account);
  const player = usePlatform(here);
  return useMemo(() => which(use, account, player), [use, account, player]);
}
