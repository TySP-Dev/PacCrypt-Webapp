/**
 * PacCrypt's own accounts. The master password goes to WASM, which returns two derived proofs; the
 * server only ever gets those. This module holds who is signed in; profile.ts opens the vault.
 */
import { create } from 'zustand';
import { api, ApiError } from '../net/api';

export interface Account {
  id: string;
  username: string;
  displayName: string;
  /** Part of the key binding, like `memberSince` for Patchwork. */
  createdOn: string;
  email: string | null;
  twoFactor: boolean;
  backupCodesLeft: number;
  admin: boolean;
  patchwork: { username: string; memberSince: string } | null;
}

export interface ServerConfig {
  version: string;
  signups: boolean;
  apiRequests: boolean;
  support: string;
  email: boolean;
  patchworkApp: string;
  share: { maxMb: number; defaultHours: number; maxHours: number; maxDownloads: number; email: boolean };
  settings: Record<string, unknown>;
}

/** How this browser uses PacCrypt. Remembered, so the start screen shows once. */
export type Use = 'account' | 'patchwork' | 'guest';

interface AccountState {
  account: Account | null;
  /** null: the server didn't answer, so only Patchwork and guest use work. */
  config: ServerConfig | null;
  set(p: Partial<Omit<AccountState, 'set'>>): void;
}

export const useAccount = create<AccountState>((set) => ({
  account: null,
  config: null,
  set: (p) => set(p),
}));

const USE = 'paccrypt:use';
const NAME = 'paccrypt:username';
const COPY = 'paccrypt:account';

export function getUse(): Use | null {
  const v = localStorage.getItem(USE);
  return v === 'account' || v === 'patchwork' || v === 'guest' ? v : null;
}
export function setUse(u: Use | null) {
  if (u) localStorage.setItem(USE, u);
  else localStorage.removeItem(USE);
}
export const lastUsername = () => localStorage.getItem(NAME) ?? '';

/** `pc:` keeps PacCrypt names apart from Patchwork names in every key and signature. */
export const bindingName = (id: string) => `pc:${id}`;

export function setAccount(a: Account | null) {
  useAccount.setState({ account: a });
  if (a) {
    localStorage.setItem(NAME, a.username);
    // Public details only, so the offline copy of the vault can still be unlocked.
    localStorage.setItem(COPY, JSON.stringify(a));
  } else localStorage.removeItem(COPY);
}

export async function loadConfig(): Promise<ServerConfig | null> {
  const config = await api<ServerConfig>('GET', '/config', undefined, 5000).catch(() => null);
  useAccount.setState({ config });
  return config;
}

/** The signed-in account, from the server, or from this device when the server can't be reached. */
export async function loadAccount(): Promise<Account | null> {
  try {
    const { account } = await api<{ account: Account }>('GET', '/account');
    setAccount(account);
    return account;
  } catch (e) {
    if (e instanceof ApiError && e.code === 'unavailable') {
      const raw = localStorage.getItem(COPY);
      const a = raw ? (JSON.parse(raw) as Account) : null;
      if (a) useAccount.setState({ account: a });
      else throw e;
      return a;
    }
    setAccount(null);
    return null;
  }
}

export const refreshAccount = () => loadAccount().catch(() => null);

/** What the vault's keys are bound to for this account. */
export const accountBinding = (a: Pick<Account, 'id' | 'createdOn'>) => ({
  username: bindingName(a.id),
  memberSince: a.createdOn,
});
