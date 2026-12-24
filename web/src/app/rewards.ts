/** Achievements and stats. Best effort: failures (guest, unframed, rate limits) are ignored. */
import { pwQuiet } from '../patchwork/pw';

let pendingEncrypts = 0;
let flushTimer: ReturnType<typeof setTimeout> | null = null;

/** Batches items_encrypted so pw.stats stays far below 60 calls a minute. */
export function recordEncrypt(n = 1) {
  pendingEncrypts += n;
  void unlock('first-encrypt');
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    const k = pendingEncrypts;
    pendingEncrypts = 0;
    flushTimer = null;
    if (k) void pwQuiet((s) => s.stats.add('items_encrypted', k));
  }, 10_000);
}

const unlocked = new Set<string>();
export async function unlock(id: string) {
  if (unlocked.has(id)) return;
  const r = await pwQuiet((s) => s.achievements.unlock(id));
  if (r) unlocked.add(id);
}
