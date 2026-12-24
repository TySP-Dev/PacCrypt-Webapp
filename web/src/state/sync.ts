/** Sync status shown in the CloudSyncing chip. Phase 4's sync engine updates it. */
import { create } from 'zustand';

interface SyncState {
  state: 'synced' | 'syncing' | 'local' | 'error';
  label: string;
  lastSync: number | null;
  set(p: Partial<Omit<SyncState, 'set'>>): void;
}

export const useSync = create<SyncState>((set) => ({
  state: 'local',
  label: 'This device only',
  lastSync: null,
  set: (p) => set(p),
}));
