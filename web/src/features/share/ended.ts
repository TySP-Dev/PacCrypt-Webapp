/**
 * A share's saved passwords last as long as the share: once it expires or is revoked they open
 * nothing, so their entry is deleted. The rule itself runs in Rust (`drop_ended_passwords`); this
 * only decides when to call it.
 */
import { crypto } from '../../crypto/client';
import { mutate, useProfile, type Item } from '../../account/profile';
import { ApiError } from '../../net/api';
import { statusOf } from './active';
import { endHosted } from './hosted';

/** An entry PacShare made: the pickup and encryption passwords of one share. */
export const isSharePair = (i: Item | null) => !!i?.pickupPassword;

/** When a pair's share ends (0 = never). Entries from before 1.0 have no date of their own. */
export function pairEnds(pair: Item, vault: Item[]): number {
  const share = vault.find((i) => i.type === 'share' && i.shareId === pair.shareId);
  if (share && statusOf(share) === 'revoked') return 1;
  return Number(pair.expires ?? share?.expires ?? 0);
}

/** Longest one timer runs; a sleeping device pauses timers, so it looks again after waking too. */
const MAX_WAIT = 60 * 60_000;

/** Deletes ended entries at once, and again whenever one is due. Returns a stop function. */
export function startTidy(): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let busy = false;
  const look = () => {
    clearTimeout(timer);
    const { phase, items } = useProfile.getState();
    if (phase !== 'unlocked' || busy) return;
    const now = Date.now();
    const ends = items.vault
      .filter(isSharePair)
      .map((p) => pairEnds(p, items.vault))
      .filter((t) => t > 0);
    if (!ends.length) return;
    const next = Math.min(...ends);
    if (next > now) {
      timer = setTimeout(look, Math.min(MAX_WAIT, next - now));
      return;
    }
    busy = true;
    mutate('vault', () => crypto.profileDropEnded(Date.now()))
      .catch(() => undefined) // locked meanwhile, or the vault is read-only here
      .finally(() => {
        busy = false;
        timer = setTimeout(look, 60_000);
      });
  };
  const stop = useProfile.subscribe((s, prev) => {
    if (s.items.vault !== prev.items.vault) look();
  });
  document.addEventListener('visibilitychange', look);
  look();
  return () => {
    stop();
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', look);
  };
}

/** Revokes a share: its hosted copy, its release code and its saved passwords. */
export async function revokeShare(it: Item) {
  // The server's copy first: if that fails, the share stays listed so it can be tried again.
  if (it.hosted)
    await endHosted(String(it.hosted)).catch((e: unknown) => {
      if (!(e instanceof ApiError) || e.code !== 'not_found') throw e;
    });
  await mutate('vault', async () => {
    const now = Date.now();
    await crypto.profilePut('vault', { ...it, status: 'revoked', releaseCode: null, otpSecret: null }, now);
    await crypto.profileDropEnded(now);
  });
}
