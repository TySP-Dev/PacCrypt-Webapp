/**
 * Creating, signing in to and recovering a PacCrypt account. The master password goes straight to
 * WASM. What the server gets are proofs derived from it, which can't open the vault.
 */
import { crypto } from '../crypto/client';
import type { Rekeyed } from '../crypto/handlers';
import { api, ApiError } from '../net/api';
import { deviceId, deviceName } from './device';
import { bindingName, setAccount, setUse, useAccount, type Account } from './native';
import { enterAccount, leave } from './profile';
import { showStart } from './start';

/** Never lower: the core refuses anything weaker, whatever a server asks for. */
const MEM_MIB = 64;

/** `patchworkUsername` finds the linked account. It is only a name: the password is still needed. */
export type Name = { username: string } | { patchworkUsername: string };

// ---------------------------------------------------------------- create

/** Keys made for an account that isn't registered yet, so a taken name needs no retyping. */
export interface NewAccount {
  id: string;
  createdOn: string;
  keys: Rekeyed;
}

export async function makeKeys(password: string): Promise<NewAccount> {
  const id = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
  const createdOn = new Date().toISOString().slice(0, 10);
  const keys = await crypto.profileCreate(
    bindingName(id),
    createdOn,
    password,
    MEM_MIB,
    deviceId(),
    Date.now(),
  );
  return { id, createdOn, keys };
}

export async function register(username: string, n: NewAccount): Promise<void> {
  const { keyring, authKey, recoveryAuth, recoveryCode } = n.keys;
  const { account } = await api<{ account: Account }>('POST', '/auth/signup', {
    id: n.id,
    username,
    createdOn: n.createdOn,
    keyring,
    authKey,
    recoveryAuth,
    device: deviceName(),
  });
  await enterAccount(account, { created: true, recoveryCode });
  showStart('choose');
}

// ---------------------------------------------------------------- sign in

/** The proof for a sign-in that is waiting for its 2FA code. */
let waiting: { name: Name; authKey: string } | null = null;

const kdfFor = async (name: Name) =>
  JSON.stringify((await api<{ kdf: unknown }>('POST', '/auth/prelogin', name)).kdf);

/** Throws `needs_code` when the account has 2FA; then call `signInWithCode`. */
export async function signIn(name: Name, password: string): Promise<void> {
  waiting = { name, authKey: await crypto.accountSignIn(password, await kdfFor(name)) };
  await finish();
}
export const signInWithCode = (code: string) => finish(code);
export const forgetSignIn = () => {
  waiting = null;
};

/** Signs this browser in without opening the vault, for the admin and approval pages. */
export async function signInOnly(username: string, password: string | null, code?: string) {
  if (password !== null) {
    const name = { username };
    waiting = { name, authKey: await crypto.accountProve(password, await kdfFor(name)) };
  }
  const { account } = await login(code);
  waiting = null;
  setAccount(account);
  setUse('account');
}

const login = (code?: string) =>
  api<{ account: Account; keyring: string }>('POST', '/auth/login', {
    ...waiting!.name,
    authKey: waiting!.authKey,
    code,
    device: deviceName(),
  });

async function finish(code?: string) {
  if (!waiting) throw new ApiError('expired', 'Enter your password again.');
  const r = await login(code);
  waiting = null;
  await crypto.accountUnlock(r.keyring, bindingName(r.account.id), r.account.createdOn, deviceId());
  await enterAccount(r.account);
  showStart('choose');
}

// ---------------------------------------------------------------- recovery

export async function recoverAccount(username: string, code: string, password: string, totp?: string) {
  const r = await api<{ id: string; createdOn: string; keyring: string; ticket: string }>(
    'POST',
    '/auth/recover',
    { username, recoveryAuth: await crypto.accountRecoveryAuth(code), code: totp },
  );
  const k = await crypto.profileUnlockRecovery(
    r.keyring,
    bindingName(r.id),
    r.createdOn,
    code,
    password,
    MEM_MIB,
    deviceId(),
    Date.now(),
  );
  const { account } = await api<{ account: Account }>('POST', '/auth/recover/finish', {
    ticket: r.ticket,
    keyring: k.keyring,
    authKey: k.authKey,
    recoveryAuth: k.recoveryAuth,
    device: deviceName(),
  }).catch((e: unknown) => {
    if (e instanceof ApiError && e.code === 'unavailable')
      throw new ApiError(
        'unavailable',
        'The server stopped answering, so the new password may or may not be saved. Try signing in with it before using the recovery code again.',
      );
    throw e;
  });
  await enterAccount(account, { recoveryCode: k.recoveryCode });
  showStart('choose');
}

// ---------------------------------------------------------------- signed in

/** Proves the master password again, for five minutes of risky changes. */
export async function confirmPassword(password: string, code?: string): Promise<void> {
  const username = useAccount.getState().account?.username ?? '';
  const authKey = await crypto.accountProve(password, await kdfFor({ username }));
  await api('POST', '/auth/confirm', { authKey, code });
}

export const signOut = () =>
  leave(() =>
    // Without an answer the cookie stays, so say so instead of pretending.
    api('POST', '/auth/logout').catch((e: unknown) => {
      if (!(e instanceof ApiError) || e.code !== 'not_signed_in') throw e;
    }),
  );
