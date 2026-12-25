/** Which shares are still usable: not revoked and not past their expiry date. */
import { useEffect, useMemo, useState } from 'react';
import { useProfile, type Item } from '../../account/profile';

export const statusOf = (i: Item) => String(i.status ?? 'waiting');

export const isExpired = (i: Item, now: number) => {
  const at = Number(i.expires ?? 0);
  return at > 0 && now >= at;
};

export const isActive = (i: Item, now: number) => statusOf(i) !== 'revoked' && !isExpired(i, now);

/** Timers can't be set further ahead than about 24 days, and a sleeping device pauses them. */
const MAX_WAIT = 60 * 60_000;

/** Every share, newest first, split in two. A share that expires moves over by itself. */
export function useShares(): { active: Item[]; past: Item[]; now: number } {
  const vault = useProfile((s) => s.items.vault);
  const [now, setNow] = useState(() => Date.now());
  const split = useMemo(() => {
    const all = vault
      .filter((i) => i.type === 'share')
      .sort((a, b) => Number(b.created ?? 0) - Number(a.created ?? 0));
    return { active: all.filter((i) => isActive(i, now)), past: all.filter((i) => !isActive(i, now)) };
  }, [vault, now]);
  useEffect(() => {
    const ends = split.active.map((i) => Number(i.expires ?? 0)).filter((t) => t > 0);
    if (!ends.length) return;
    const look = () => setNow(Date.now());
    const timer = setTimeout(look, Math.min(MAX_WAIT, Math.max(0, Math.min(...ends) - Date.now())));
    document.addEventListener('visibilitychange', look);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', look);
    };
  }, [split]);
  return { ...split, now };
}
