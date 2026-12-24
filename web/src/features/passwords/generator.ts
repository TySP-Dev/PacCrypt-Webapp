/**
 * The password generator that Tools and the vault share. The options (never a password) are kept
 * in the encrypted profile, so they follow the player to every device.
 */
import { create } from 'zustand';
import { crypto } from '../../crypto/client';
import { describeError } from '../../crypto/rpc';
import type { PasswordOptions } from '../../crypto/types';
import { setField, useProfile } from '../../account/profile';
import { onLock } from '../../state/session';
import { useSettings } from '../../state/settings';

export const MIN_LENGTH = 8;
export const MAX_LENGTH = 64;

const defaults = (): PasswordOptions => ({
  length: useSettings.getState().settings.passwordDefaultLength,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
  exclude: '',
});

/** Saved options as far as they make sense; anything odd falls back to the default. */
export function cleanOptions(saved: unknown, base: PasswordOptions): PasswordOptions {
  const o = { ...base };
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return o;
  const s = saved as Record<string, unknown>;
  if (Number.isInteger(s.length)) o.length = Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, s.length as number));
  for (const k of ['lower', 'upper', 'digits', 'symbols', 'excludeAmbiguous'] as const)
    if (typeof s[k] === 'boolean') o[k] = s[k];
  return o;
}

interface GeneratorState {
  opts: PasswordOptions | null;
  pw: string;
  bits: number;
  err: string;
}
const empty: GeneratorState = { opts: null, pw: '', bits: 0, err: '' };
export const useGenerator = create<GeneratorState>(() => empty);

const options = () =>
  useGenerator.getState().opts ?? cleanOptions(useProfile.getState().fields.passwordOptions, defaults());

/** Loads the saved options and makes a first password, unless there is one already. */
export function startGenerator() {
  if (useGenerator.getState().opts) return;
  useGenerator.setState({ opts: options() });
  void regenerate();
}

let turn = 0;
export async function regenerate() {
  const mine = ++turn;
  const o = options();
  try {
    const [pw, bits] = await Promise.all([crypto.passwordGenerate(o), crypto.passwordEntropy(o)]);
    if (mine === turn) useGenerator.setState({ pw, bits: Math.round(bits), err: '' });
  } catch (e) {
    if (mine === turn) useGenerator.setState({ pw: '', bits: 0, err: describeError(e) });
  }
}

/** One password with the current options, for a field. The one shown in Tools stays as it is. */
export const makePassword = () => crypto.passwordGenerate(options());

let saving: ReturnType<typeof setTimeout> | undefined;
export function setOptions(change: Partial<PasswordOptions>) {
  const opts = { ...options(), ...change };
  useGenerator.setState({ opts });
  void regenerate();
  clearTimeout(saving);
  saving = setTimeout(() => {
    if (useProfile.getState().phase === 'unlocked')
      void setField('passwordOptions', opts).catch(() => undefined);
  }, 300);
}

onLock(() => {
  turn++;
  clearTimeout(saving);
  useGenerator.setState(empty);
});
