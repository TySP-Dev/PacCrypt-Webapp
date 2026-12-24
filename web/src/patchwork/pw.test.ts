import { pw, PwError, ready, toPwError, describePwError } from './pw';
import type { PatchworkSDK } from './types';

afterEach(() => {
  delete window.Patchwork;
});

describe('patchwork wrapper', () => {
  it('is unavailable without the SDK', async () => {
    await expect(pw((s) => s.saves.list())).rejects.toMatchObject({ code: 'unavailable' });
    expect((await ready()).framed).toBe(false);
  });

  it('maps unknown errors to error and keeps known codes', () => {
    expect(toPwError({ code: 'not_verified' }).code).toBe('not_verified');
    expect(toPwError(new Error('x')).code).toBe('error');
  });

  it('retries busy, then succeeds', async () => {
    vi.useFakeTimers();
    let n = 0;
    window.Patchwork = {
      saves: {
        list: () =>
          ++n < 2 ? Promise.reject({ code: 'busy' }) : Promise.resolve({ slots: 8, slotBytes: 1, saves: [] }),
      },
    } as unknown as PatchworkSDK;
    const p = pw((s) => s.saves.list());
    await vi.runAllTimersAsync();
    await expect(p).resolves.toMatchObject({ slots: 8 });
    expect(n).toBe(2);
    vi.useRealTimers();
  });

  it('does not retry refused', async () => {
    let n = 0;
    window.Patchwork = {
      friends: { list: () => (n++, Promise.reject({ code: 'refused' })) },
    } as unknown as PatchworkSDK;
    await expect(pw((s) => s.friends.list())).rejects.toBeInstanceOf(PwError);
    expect(n).toBe(1);
  });

  it('describes every code', () => {
    for (const c of [
      'unavailable',
      'not_signed_in',
      'not_verified',
      'refused',
      'rate_limited',
      'busy',
      'too_large',
    ] as const)
      expect(describePwError(c).length).toBeGreaterThan(10);
  });
});
