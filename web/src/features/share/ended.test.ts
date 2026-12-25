import { afterEach, beforeEach, expect, it, vi } from 'vitest';

const drop = vi.hoisted(() => vi.fn());
vi.mock('../../account/profile', async () => {
  const { create } = await import('zustand');
  return {
    useProfile: create(() => ({ phase: 'unlocked', items: { vault: [] as unknown[] } })),
    mutate: async (_: string, fn: () => Promise<unknown>) => fn(),
  };
});
vi.mock('../../crypto/client', () => ({ crypto: { profileDropEnded: drop } }));
import { useProfile, type Item } from '../../account/profile';
import { pairEnds, startTidy } from './ended';

const HOUR = 3_600_000;
const pair = (o: object = {}) =>
  ({
    id: 'p',
    type: 'login',
    shareId: 'PS-1',
    pickupPassword: { $secret: true },
    updatedAt: 1,
    ...o,
  }) as Item;
const share = (o: object = {}) => ({ id: 's', type: 'share', shareId: 'PS-1', updatedAt: 1, ...o }) as Item;
const vault = (...items: Item[]) => useProfile.setState({ items: { vault: items } } as never);
let stop = () => {};

beforeEach(() => {
  vi.useFakeTimers({ now: 1000 });
  // Like Rust: whatever is due goes.
  drop.mockReset().mockImplementation(async () => vault(share()));
  vault();
});
afterEach(() => {
  stop();
  vi.useRealTimers();
});

it('an entry ends with its share, and entries without a date use the date of the share', () => {
  expect(pairEnds(pair({ expires: 5 }), [])).toBe(5);
  expect(pairEnds(pair(), [share({ expires: 7 })])).toBe(7);
  expect(pairEnds(pair({ expires: 0 }), [share({ status: 'released' })])).toBe(0);
  expect(pairEnds(pair({ expires: 9e15 }), [share({ status: 'revoked' })])).toBe(1);
});

it('deletes an entry the moment it expires while the page is open, and not before', async () => {
  vault(share(), pair({ expires: 1000 + 3 * HOUR }));
  stop = startTidy();
  await vi.advanceTimersByTimeAsync(3 * HOUR - 1);
  expect(drop).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  expect(drop).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(5 * HOUR);
  expect(drop).toHaveBeenCalledTimes(1);
});

it('deletes at once when another device revoked the share, and tries again later if it could not', async () => {
  drop.mockRejectedValueOnce(new Error('read-only'));
  stop = startTidy();
  vault(share({ status: 'revoked' }), pair({ expires: 0 }));
  await vi.advanceTimersByTimeAsync(0);
  expect(drop).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(drop).toHaveBeenCalledTimes(2);
});
