/**
 * App settings: defaults compiled in from patchwork.json, overridden by pw.settings when framed.
 * Values reach every player, so nothing secret ever lives here (PLAN §8).
 */
import { create } from 'zustand';
import manifest from '../../patchwork.json';

export interface AppSettings {
  defaultAlgorithm: 'aes_gcm' | 'aes_cbc' | 'xchacha' | 'rsa_hybrid';
  pbkdf2Iterations: number;
  totpDefaultPeriod: '30' | '60';
  totpDefaultDigits: '6' | '8';
  passwordDefaultLength: number;
  argon2MemoryMiB: number;
  autoLockMinutesDefault: number;
  historyDefaultOn: boolean;
  chatShareEnabled: boolean;
  chatMaxChunks: number;
  liveTransferMaxMB: number;
  enablePacman: boolean;
  accent: string;
}

export const DEFAULT_SETTINGS = Object.fromEntries(
  manifest.settings.map((s) => [s.key, s.default]),
) as unknown as AppSettings;

/** Keeps only known keys with the right type, so a bad value can't break the app. */
export function mergeSettings(incoming: Record<string, unknown> | null | undefined): AppSettings {
  const out = { ...DEFAULT_SETTINGS } as Record<string, unknown>;
  for (const s of manifest.settings) {
    const v = incoming?.[s.key];
    if (v === undefined || v === null) continue;
    if (typeof v !== typeof s.default) continue;
    if (s.type === 'select' && !s.options?.some((o) => o.value === v)) continue;
    if (typeof v === 'number' && ((s.min !== undefined && v < s.min) || (s.max !== undefined && v > s.max)))
      continue;
    if (s.type === 'color' && !/^#[0-9a-f]{6}$/i.test(String(v))) continue;
    out[s.key] = v;
  }
  return out as unknown as AppSettings;
}

interface SettingsState {
  settings: AppSettings;
  apply(incoming: Record<string, unknown> | null | undefined): void;
}

export const useSettings = create<SettingsState>((set) => ({
  settings: DEFAULT_SETTINGS,
  apply: (incoming) => set({ settings: mergeSettings(incoming) }),
}));
