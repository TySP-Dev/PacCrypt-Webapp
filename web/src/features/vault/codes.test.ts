import { afterEach, beforeEach, expect, it, vi } from 'vitest';

const ask = vi.hoisted(() => vi.fn());
vi.mock('../../crypto/client', () => ({
  crypto: { vaultTotpCodes: ask },
  terminateCrypto: () => undefined,
  warmCrypto: () => undefined,
}));
import { useProfile, type Item } from '../../account/profile';
import { startCodes, useCodes } from './codes';

const vault = (...ids: string[]) =>
  useProfile.setState((s) => ({
    phase: 'unlocked',
    items: { ...s.items, vault: ids.map((id) => ({ id, type: 'totp', updatedAt: 1 }) as Item) },
  }));
/** WASM's answer for a time, `wait` ms later. */
const answer = (wait: number) => (at: number) =>
  new Promise((r) =>
    setTimeout(
      () =>
        r(
          useProfile
            .getState()
            .items.vault.map(({ id }) => ({ id, code: `${id}${Math.floor(at / 30_000)}`, period: 30 })),
        ),
      wait,
    ),
  );

beforeEach(() => vi.useFakeTimers({ now: 0 }));
afterEach(() => vi.useRealTimers());

it('asks once per code, even while the worker is slow, and drops answers for an old vault', async () => {
  ask.mockImplementation(answer(0));
  startCodes();
  vault('a');
  await vi.advanceTimersByTimeAsync(20_000);
  expect(ask).toHaveBeenCalledTimes(1);
  expect(useCodes.getState().codes.a).toMatchObject({ code: 'a0', remaining: 10 });

  // The code runs out while the worker is busy for 4 seconds: one question, and its answer is used.
  ask.mockImplementation(answer(4_000));
  await vi.advanceTimersByTimeAsync(15_500);
  expect(ask).toHaveBeenCalledTimes(2);
  expect(useCodes.getState().codes.a).toMatchObject({ code: 'a1', remaining: 25 });

  // An edit asks again at once, and the answer it overtakes is ignored.
  vault('a', 'b');
  vault('c');
  await vi.advanceTimersByTimeAsync(4_000);
  expect(Object.keys(useCodes.getState().codes)).toEqual(['c']);
});
