import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { useProfile, type Item } from '../../account/profile';
import { isActive, useShares } from './active';

const share = (id: string, o: Partial<Item> = {}) => ({ id, type: 'share', created: 1, ...o }) as Item;

beforeEach(() => {
  vi.useFakeTimers({ now: 1_000_000 });
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
});
afterEach(() => vi.useRealTimers());

it('counts a share as active until it is revoked or expires', () => {
  expect(isActive(share('a'), 5)).toBe(true); // never expires
  expect(isActive(share('a', { status: 'released', expires: 10 }), 9)).toBe(true);
  expect(isActive(share('a', { expires: 10 }), 10)).toBe(false);
  expect(isActive(share('a', { status: 'revoked', expires: 10 }), 9)).toBe(false);
});

it('moves a share over by itself when it expires while the page is open', () => {
  // Two hours ahead: longer than one timer runs.
  const items = [share('soon', { expires: 1_000_000 + 7_200_000 }), share('never', { expires: 0 })];
  useProfile.setState((s) => ({ items: { ...s.items, vault: items } }));
  function Probe() {
    const { active, past } = useShares();
    return (
      <p>
        {active.map((i) => i.id).join()}|{past.map((i) => i.id).join()}
      </p>
    );
  }
  const el = document.createElement('div');
  const root = createRoot(el);
  act(() => root.render(<Probe />));
  expect(el.textContent).toBe('soon,never|');
  act(() => vi.advanceTimersByTime(3_600_000));
  expect(el.textContent).toBe('soon,never|');
  act(() => vi.advanceTimersByTime(3_600_000));
  expect(el.textContent).toBe('never|soon');
  act(() => root.unmount());
});
