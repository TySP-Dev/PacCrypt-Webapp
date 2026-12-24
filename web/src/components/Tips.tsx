import { useEffect, useLayoutEffect, useRef, useState } from 'react';

/**
 * Themed hover tips. Put `data-tip="..."` on any element instead of `title`, which browsers draw
 * themselves. A tip shows after a short hover, or at once on keyboard focus. Esc or a press hides
 * it. A scroll hides a hover tip, but a keyboard tip stays with its element until focus moves on:
 * focusing something can itself scroll the page.
 */
export function Tips() {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  const [text, setText] = useState('');
  const [moved, setMoved] = useState(0);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let current: HTMLElement | null = null;
    let byKeyboard = false;
    const show = (el: HTMLElement | null, wait: number) => {
      if (el === current) return;
      clearTimeout(timer);
      current = el;
      setTarget(null);
      if (el) timer = setTimeout(() => el.isConnected && setTarget(el), wait);
    };
    const find = (e: Event) =>
      e.target instanceof Element ? e.target.closest<HTMLElement>('[data-tip]') : null;
    // Moving onto the tip itself keeps it open, so it can be read at high zoom.
    const onOver = (e: PointerEvent) => {
      if (e.pointerType === 'touch' || (e.target instanceof Element && e.target.closest('#tip'))) return;
      const el = find(e);
      if (byKeyboard && !el) return;
      if (el !== current) byKeyboard = false;
      show(el, 350);
    };
    const onFocus = (e: FocusEvent) => {
      const el = find(e);
      if (!el?.matches(':focus-visible')) return;
      byKeyboard = true;
      show(el, 0);
    };
    const hide = () => {
      clearTimeout(timer);
      setTarget(null);
    };
    const onLeave = () => !byKeyboard && show(null, 0);
    const onBlur = () => {
      byKeyboard = false;
      show(null, 0);
    };
    const onScroll = () => (byKeyboard ? setMoved((n) => n + 1) : hide());
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && hide();
    document.addEventListener('pointerover', onOver);
    document.documentElement.addEventListener('pointerleave', onLeave);
    document.addEventListener('pointerdown', hide);
    document.addEventListener('focusin', onFocus);
    document.addEventListener('focusout', onBlur);
    document.addEventListener('keydown', onKey);
    document.addEventListener('scroll', onScroll, true);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('pointerover', onOver);
      document.documentElement.removeEventListener('pointerleave', onLeave);
      document.removeEventListener('pointerdown', hide);
      document.removeEventListener('focusin', onFocus);
      document.removeEventListener('focusout', onBlur);
      document.removeEventListener('keydown', onKey);
      document.removeEventListener('scroll', onScroll, true);
    };
  }, []);

  // Follow the element while its tip is open: the text can change, or the element can go away.
  useEffect(() => {
    if (!target) return;
    const read = () => {
      if (target.isConnected) setText(target.dataset.tip ?? '');
      else setTarget(null);
    };
    read();
    const mo = new MutationObserver(read);
    mo.observe(document.body, { subtree: true, childList: true, attributeFilter: ['data-tip'] });
    target.setAttribute('aria-describedby', 'tip');
    return () => {
      mo.disconnect();
      target.removeAttribute('aria-describedby');
    };
  }, [target]);

  // Under the element and centred on it, kept on screen; above it when there is no room below.
  useLayoutEffect(() => {
    const el = box.current;
    if (!el || !target) return;
    const t = target.getBoundingClientRect();
    const b = el.getBoundingClientRect();
    const below = t.bottom + 10 + b.height <= innerHeight - 4;
    const mid = t.left + t.width / 2;
    const left = Math.max(8, Math.min(mid - b.width / 2, document.documentElement.clientWidth - b.width - 8));
    el.style.left = `${Math.round(left)}px`;
    el.style.top = `${Math.round(below ? t.bottom + 10 : t.top - 10 - b.height)}px`;
    el.style.setProperty('--nub', `${Math.round(Math.max(12, Math.min(mid - left, b.width - 12)))}px`);
    el.dataset.side = below ? 'below' : 'above';
    el.style.visibility = 'visible';
  }, [target, text, moved]);

  if (!target || !text) return null;
  return (
    <div className="tip" id="tip" role="tooltip" ref={box} style={{ visibility: 'hidden' }}>
      {text}
    </div>
  );
}
