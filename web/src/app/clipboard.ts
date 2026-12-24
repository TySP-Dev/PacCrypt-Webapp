import { toast } from '../state/toasts';

/**
 * Empties the clipboard if it still holds `text`. Browsers refuse access while the window is
 * unfocused, which is usual here (the player went to paste it), so then it runs on return.
 */
async function wipeIfOurs(text: string) {
  if (!document.hasFocus()) {
    window.addEventListener('focus', () => void wipeIfOurs(text), { once: true });
    return;
  }
  try {
    if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
  } catch {
    /* reading may be denied; nothing more to do */
  }
}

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
  if (clear) setTimeout(() => void wipeIfOurs(text), clear);
  return true;
}
