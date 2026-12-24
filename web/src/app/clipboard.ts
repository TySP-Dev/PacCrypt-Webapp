import { toast } from '../state/toasts';

/**
 * Copies text and clears the clipboard after `clearAfterMs` if it still holds what we wrote.
 * Clipboard access is flagged by the Patchwork scanner; it's explained in the reviewer notes.
 */
export async function copyText(
  text: string,
  opts?: { clearAfterMs?: number; label?: string },
): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast("Couldn't reach the clipboard here. Select the text and copy it yourself.", { kind: 'warn' });
    return false;
  }
  const clear = opts?.clearAfterMs;
  toast(`${opts?.label ?? 'Copied'}${clear ? ` · clears in ${Math.round(clear / 1000)} s` : ''}`, {
    kind: 'ok',
  });
  if (clear) {
    setTimeout(async () => {
      try {
        if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
      } catch {
        /* reading may be denied; nothing more to do */
      }
    }, clear);
  }
  return true;
}
