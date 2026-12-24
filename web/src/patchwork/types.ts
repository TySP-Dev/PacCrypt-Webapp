/** Types for window.Patchwork (SDK 2.6), from PatchworkDOCS/patchwork-sdk-docs.md. */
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
  | 'timeout';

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
  id: string;
  from: { username: string; displayName: string };
  text: string;
  at: string;
  mine: boolean;
}

export interface PwConversation {
  id: string;
  kind: 'dm' | 'group';
  title: string;
  with?: string;
  unread: number;
}

export interface PwFriend {
  username: string;
  displayName: string;
  presence: { state: string; game?: string; status?: string; joinable?: boolean };
}

export interface PwMember {
  id?: string;
  username: string;
  displayName: string;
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
    top(board: string, opts?: { limit?: number }): Promise<{ board: string; scores: PwScoreRow[] }>;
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
    history(id: string, before?: string): Promise<PwChatMessage[]>;
    send(id: string, text: string): Promise<PwChatMessage>;
    onMessage(cb: (e: { conversation: string; message: PwChatMessage }) => void): Unsub;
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
    }): Promise<{ code: string; me: PwMember; members: PwMember[] }>;
    join(code: string): Promise<{ code: string; me: PwMember; members: PwMember[] }>;
    leave(): Promise<null>;
    close(): Promise<null>;
    send(data: unknown, opts?: { to?: string }): Promise<null>;
    onMessage(cb: (e: { from: PwMember; data: unknown }) => void): Unsub;
    onMembers(cb: (e: { me: PwMember; host: string | null; members: PwMember[] }) => void): Unsub;
    onClose(cb: (e: { reason: string; kicked: boolean }) => void): Unsub;
  };
}

declare global {
  interface Window {
    Patchwork?: PatchworkSDK;
  }
}
