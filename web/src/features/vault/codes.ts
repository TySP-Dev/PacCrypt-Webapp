/**
 * Live authenticator codes. WASM computes them from secrets it never hands out; this store
 * only holds the current and next 6–8 digit codes, refreshed each second while unlocked.
 */
import { create } from 'zustand';
import { crypto } from '../../crypto/client';
import type { TotpCode } from '../../crypto/types';
import { useProfile, type Item } from '../../account/profile';
import { copyText } from '../../app/clipboard';
import { pwQuiet } from '../../patchwork/pw';
import { onLock } from '../../state/session';

interface CodesState {
  codes: Record<string, TotpCode>;
}

export const useCodes = create<CodesState>(() => ({ codes: {} }));

const PALETTE = ['#ffd400', '#ff3ea5', '#39ff88', '#22f3ff', '#a78bfa', '#ff8a3d'];
export function colorFor(id: string): string {
  let h = 0;
  for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return PALETTE[h % PALETTE.length]!;
}

export function totpItems(items: Item[]): Item[] {
  return items.filter((i) => i.type === 'totp');
}

let timer: ReturnType<typeof setInterval> | null = null;

async function tick() {
  const p = useProfile.getState();
  const any = p.items.vault.some((i) => i.type === 'totp' || (i.type === 'share' && !!i.otpSecret));
  if (p.phase !== 'unlocked' || !any) {
    if (Object.keys(useCodes.getState().codes).length) useCodes.setState({ codes: {} });
    return;
  }
  try {
    const list = await crypto.vaultTotpCodes(Date.now());
    useCodes.setState({ codes: Object.fromEntries(list.map((c) => [c.id, c])) });
  } catch {
    /* locked mid-tick */
  }
}

/** Starts the once-a-second refresh (idempotent). */
export function startCodes() {
  if (timer) return;
  void tick();
  timer = setInterval(() => void tick(), 1000);
  useProfile.subscribe((s, prev) => {
    if (s.items.vault !== prev.items.vault) void tick();
  });
}

onLock(() => useCodes.setState({ codes: {} }));

let copies = 0;
let statTimer: ReturnType<typeof setTimeout> | null = null;

export async function copyCode(item: Item) {
  const c = useCodes.getState().codes[item.id];
  if (!c) return;
  // If the code is about to roll over, copy the next one instead.
  const code = c.remaining <= 3 ? c.next : c.code;
  await copyText(code, {
    label: `Copied ${String(item.issuer || item.label || 'code')}`,
    clearAfterMs: 30_000,
  });
  copies++;
  statTimer ??= setTimeout(() => {
    const n = copies;
    copies = 0;
    statTimer = null;
    void pwQuiet((s) => s.stats.add('totp_codes_copied', n));
  }, 10_000);
}

export const spaced = (code: string) =>
  code.length === 6
    ? `${code.slice(0, 3)} ${code.slice(3)}`
    : code.length === 8
      ? `${code.slice(0, 4)} ${code.slice(4)}`
      : code;
