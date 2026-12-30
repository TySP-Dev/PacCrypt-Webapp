/**
 * Arrow keys, Home and End in every tab list and radio group made of buttons, the way screen readers
 * announce them. One listener for all of them, so no group can forget it.
 */
const STEP: Record<string, number> = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };

export function installArrowKeys() {
  document.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const at = (e.target as Element | null)?.closest?.('button[role="tab"], button[role="radio"]');
    const group = at?.closest('[role="tablist"], [role="radiogroup"]');
    if (!at || !group) return;
    const all = Array.from(group.querySelectorAll<HTMLButtonElement>(`button[role="${at.role}"]`)).filter(
      (b) => !b.disabled,
    );
    const i = all.indexOf(at as HTMLButtonElement);
    const step = STEP[e.key];
    const to =
      step !== undefined
        ? all[(i + step + all.length) % all.length]
        : e.key === 'Home'
          ? all[0]
          : e.key === 'End'
            ? all.at(-1)
            : undefined;
    if (!to) return;
    e.preventDefault();
    to.focus();
    to.click();
  });
}
