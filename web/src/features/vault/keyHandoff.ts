/** Passes a vault key handle to the Encrypt tool when the user presses "Use". */
import { create } from 'zustand';

export const useKeyHandoff = create<{ handle: number | null }>(() => ({ handle: null }));
export const setEncryptKey = (handle: number) => useKeyHandoff.setState({ handle });
export const takeEncryptKey = () => {
  const h = useKeyHandoff.getState().handle;
  if (h !== null) useKeyHandoff.setState({ handle: null });
  return h;
};
