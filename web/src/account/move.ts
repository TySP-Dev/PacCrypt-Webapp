/**
 * Moves a guest or Patchwork vault into a PacCrypt account (PLAN §5.7). The old copy stays where
 * it is until the new one has been written and read back, so a failure at any step leaves at
 * least one complete copy.
 */
import { crypto } from '../crypto/client';
import { CryptoError } from '../crypto/rpc';
import { isMember, usePlatform } from '../patchwork/store';
import { toPwError } from '../patchwork/pw';
import { DATA_SLOTS, takeCarried, verifySaved } from './profile';
import { CloudBackend, guestId, hasGuestProfile, LocalBackend, type Backend } from './storage';

export interface Source {
  kind: 'guest' | 'patchwork';
  backend: Backend;
  binding: { username: string; memberSince: string };
  keyring: string;
}

/** Left in the unused `staging` save once the vault lives in a PacCrypt account. */
const MARKER = JSON.stringify({ v: 1, kind: 'staging', rev: 0 });

function patchwork() {
  const p = usePlatform.getState();
  if (!isMember(p) || !p.player.username || !p.player.memberSince) return null;
  return {
    backend: new CloudBackend(p.player.username),
    binding: { username: p.player.username, memberSince: p.player.memberSince },
  };
}

/** True when this Patchwork player's vault was moved to a PacCrypt account. */
export async function wasMoved(): Promise<boolean> {
  const p = patchwork();
  if (!p) return false;
  return (await p.backend.list()).saves.some((s) => s.slot === 'staging');
}

/** A vault that could be brought along: Patchwork's first, then this browser's. */
export async function findSource(): Promise<Source | null> {
  const p = patchwork();
  if (p && !(await wasMoved())) {
    const keyring = await p.backend.load('keyring');
    if (keyring) return { kind: 'patchwork', ...p, keyring };
  }
  if (!hasGuestProfile()) return null;
  const backend = new LocalBackend();
  const keyring = await backend.load('keyring');
  return (keyring && {
    kind: 'guest',
    backend,
    binding: { username: 'guest', memberSince: guestId() },
    keyring,
  }) as Source | null;
}

/** Step 1: opens the old vault and keeps its documents inside WASM. */
export async function openSource(src: Source, passphrase: string): Promise<void> {
  const { saves } = await src.backend.list();
  const slots: Record<string, string> = {};
  for (const slot of DATA_SLOTS) {
    if (!saves.some((s) => s.slot === slot)) continue;
    const env = await src.backend.load(slot);
    if (!env) throw new CryptoError('error', `The ${slot} section didn't load, so nothing was moved.`);
    slots[slot] = env;
  }
  const { username, memberSince } = src.binding;
  await crypto.profileCarryFrom(src.keyring, username, memberSince, passphrase, slots);
}

/** Step 2, for an account that is already open: takes the documents in. */
export const bringIn = () => takeCarried();

/** Step 3: reads the new copy back, and only then marks the old one as moved. */
export async function finishMove(src: Source): Promise<void> {
  if (!(await verifySaved()))
    throw new CryptoError(
      'unavailable',
      "Your data is on this device but isn't saved to your account yet. Keep this page open. The old copy was not touched.",
    );
  if (src.kind === 'patchwork') await src.backend.save('staging', MARKER);
}

/** Deletes the old Patchwork copy. Only offered once the move is marked as finished. */
export async function deleteOldCopy(): Promise<void> {
  const p = patchwork();
  if (!p) throw new CryptoError('unavailable', 'Connect to Patchwork first.');
  if (!(await wasMoved())) throw new CryptoError('refused', "The vault there hasn't been moved yet.");
  for (const slot of ['keyring', ...DATA_SLOTS])
    await p.backend.remove(slot).catch((e: unknown) => {
      if (toPwError(e).code !== 'not_found') throw e;
    });
  // With few save slots the marker may have travelled inside one that was just deleted.
  await p.backend.save('staging', MARKER);
}

export async function oldCopyExists(): Promise<boolean> {
  const p = patchwork();
  if (!p) return false;
  const { saves } = await p.backend.list();
  return saves.some((s) => s.slot === 'staging') && saves.some((s) => s.slot === 'keyring');
}

/** After unlinking, Patchwork is a separate place again. */
export async function clearMoved(): Promise<void> {
  const p = patchwork();
  if (p && (await wasMoved())) await p.backend.remove('staging');
}
