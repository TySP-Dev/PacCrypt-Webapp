/**
 * Types for window.Patchwork (SDK 2.8), from PatchworkDOCS/api/sdk.md. The docs leave
 * the social and mp shapes vague; those below match what the launcher really sends.
 */
export type PwErrorCode =
  | 'unavailable'
  | 'not_signed_in'
  | 'not_verified'
  | 'refused'
  | 'invalid'
  | 'not_found'
  | 'too_large'
  | 'too_many_slots'
  | 'rate_limited'
  | 'busy'
  | 'error'
  | 'timeout'
  /** Only from PacCrypt's own server: the save was made from an older revision. */
  | 'conflict';

export interface PwPlayer {
  signedIn: boolean;
  username?: string;
  displayName?: string;
  avatar?: string;
  profileUrl?: string;
  memberSince?: string;
  studio?: boolean;
  can?: { saves: boolean; leaderboards: boolean; achievements: boolean };
}

export interface PwReady {
  framed: boolean;
  direct?: boolean;
  /** Answered on our own website (SDK 2.8). */
  external?: boolean;
  signedIn: boolean;
  player: PwPlayer;
  settings: Record<string, unknown>;
}

export interface PwSaveInfo {
  slot: string;
  bytes: number;
  updatedAt: string;
}

export interface PwChatMessage {
  id: number;
  /** null when the account is gone */
  from: { username: string; displayName: string } | null;
  text: string;
  /** milliseconds since 1970 */
  at: number;
  mine: boolean;
  /** Only on the sender's own message: a moderator has to let it through first. */
  held?: true;
  /** Taken down by a moderator; the text is empty. */
  removed?: true;
}

export interface PwConversation {
  id: string;
  kind: 'dm' | 'group';
  title: string;
  /** DMs: the other player */
  with?: { username: string; displayName: string };
  unread: number;
}

export interface PwFriend {
  username: string;
  displayName: string;
  /** `game` is the game's slug */
  presence: { state: 'offline' | 'online' | 'playing'; game?: string; status?: string; joinable?: boolean };
}

export interface PwMember {
  /** Room-local id (`m1`, `m2`…) */
  id: string;
  username: string;
  displayName: string;
  host: boolean;
  connected: boolean;
}

export interface PwScoreRow {
  rank: number;
  username: string;
  displayName: string;
  score: number;
  at: string;
  unverified?: boolean;
}

type Unsub = () => void;

export interface PatchworkSDK {
  version: string;
  ready(): Promise<PwReady>;
  player: {
    get(): Promise<PwPlayer>;
    onChange(cb: (p: PwPlayer) => void): Unsub;
    signIn(): Promise<null>;
    openProfile(username?: string): Promise<null>;
  };
  saves: {
    save(slot: string, data: unknown): Promise<PwSaveInfo>;
    load<T = unknown>(slot: string): Promise<T | null>;
    list(): Promise<{ slots: number; slotBytes: number; saves: PwSaveInfo[] }>;
    delete(slot: string): Promise<{ deleted: boolean }>;
  };
  leaderboards: {
    submitScore(board: string, score: number): Promise<{ best: number; improved: boolean; rank: number }>;
    top(board: string, opts?: { limit?: number }): Promise<{ scores: PwScoreRow[] }>;
    around(
      board: string,
      opts?: { range?: number },
    ): Promise<{ me: PwScoreRow | null; scores: PwScoreRow[] }>;
  };
  achievements: {
    list(): Promise<
      { id: string; name: string; unlocked: boolean; progress: { current: number; target: number } | null }[]
    >;
    unlock(id: string): Promise<{ unlocked: boolean; new: boolean }>;
    onUnlock(cb: (e: { id: string }) => void): Unsub;
  };
  stats: { add(key: string, n?: number): Promise<{ value: number }>; get(): Promise<Record<string, number>> };
  settings: {
    get(): Promise<Record<string, unknown>>;
    onChange(cb: (s: Record<string, unknown>) => void): Unsub;
  };
  support: { open(opts: { category?: 'bug' | 'account' | 'other'; context?: unknown }): Promise<null> };
  friends: { list(): Promise<PwFriend[]>; onChange(cb: (f: PwFriend[]) => void): Unsub };
  chat: {
    conversations(): Promise<PwConversation[]>;
    history(id: string, before?: number): Promise<PwChatMessage[]>;
    send(id: string, text: string): Promise<PwChatMessage>;
    onMessage(cb: (e: { conversation: string; message: PwChatMessage }) => void): Unsub;
    /** The player's DM with `username`. A new one is confirmed by the player first. */
    openDm(username: string): Promise<{ id: string }>;
    /** A new group with 1–9 others, confirmed by the player first. Title up to 40 characters. */
    createGroup(title: string, usernames: string[]): Promise<{ id: string }>;
    open(): Promise<null>;
  };
  invites: {
    send(username: string, payload?: unknown): Promise<null>;
    onInvite(
      cb: (e: {
        from: { username: string; displayName: string };
        payload: unknown;
        room: string | null;
      }) => void,
    ): Unsub;
  };
  mp: {
    create(opts?: {
      max?: number;
      private?: boolean;
      model?: 'relay';
    }): Promise<{ code: string; me: string; members: PwMember[] }>;
    join(code: string): Promise<{ code: string; me: string; members: PwMember[] }>;
    leave(): Promise<null>;
    close(): Promise<null>;
    send(data: unknown, opts?: { to?: string }): Promise<null>;
    onMessage(cb: (e: { from: string | null; data: unknown }) => void): Unsub;
    onMembers(cb: (e: { me: string; host: string | null; members: PwMember[] }) => void): Unsub;
    onClose(cb: (e: { reason: string; kicked: boolean }) => void): Unsub;
  };
}

declare global {
  interface Window {
    Patchwork?: PatchworkSDK;
  }
}
