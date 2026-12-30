/** Which part of the start screen to open, for buttons elsewhere that lead there. */
import { create } from 'zustand';
import { lockNow, toStart } from './profile';

export type StartView = 'choose' | 'in' | 'up' | 'code' | 'rec' | 'pickup';

export const useStart = create<{ view: StartView }>(() => ({ view: 'choose' }));
export const showStart = (view: StartView) => useStart.setState({ view });

/** Saves and locks what is open, then shows the start screen. */
export async function openStart(view: StartView) {
  await lockNow('');
  showStart(view);
  toStart();
}
