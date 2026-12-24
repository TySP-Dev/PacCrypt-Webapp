/**
 * Lock state. Locking wipes every key in WASM (keys_clear) and stops the crypto worker,
 * so nothing secret survives in memory. Phase 4 hooks the profile unlock into this.
 */
import { create } from 'zustand';
import { terminateCrypto } from '../crypto/client';

interface SessionState {
  locked: boolean;
  lockReason: string | null;
  /** Called on lock so feature stores can drop decrypted data. */
  onLock: Set<() => void>;
  lock(reason?: string): void;
  unlock(): void;
}

export const useSession = create<SessionState>((set, get) => ({
  locked: true,
  lockReason: null,
  onLock: new Set(),
  lock: (reason) => {
    for (const cb of get().onLock) {
      try {
        cb();
      } catch {
        /* keep locking */
      }
    }
    terminateCrypto();
    set({ locked: true, lockReason: reason ?? null });
  },
  unlock: () => set({ locked: false, lockReason: null }),
}));

/** Registers cleanup to run on lock. Returns an unsubscribe. */
export function onLock(cb: () => void): () => void {
  const s = useSession.getState().onLock;
  s.add(cb);
  return () => s.delete(cb);
}
