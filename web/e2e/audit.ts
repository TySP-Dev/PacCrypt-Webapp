import type { Page } from '@playwright/test';

// Words that mean something to us and nothing to a player.
const JARGON =
  /\{ v, kind|\bstaging\b|\bkeyring\b|Crockford|\bAAD\b|web worker|WebAssembly|\bWASM\b|\bnonce\b|Re-wraps|\bslots?\b|PIN wrap|otpauth label/i;

/** Returns every layout problem on the current screen, in words. */
export function measure(page: Page) {
  return page.evaluate(() => {
    const out: string[] = [];
    const W = document.documentElement.clientWidth;
    const name = (e: Element) =>
      `${e.tagName.toLowerCase()}${e.id ? `#${e.id}` : ''}.${String(e.getAttribute('class') ?? '')
        .trim()
        .split(/\s+/)
        .join('.')} "${(e.textContent ?? '').trim().slice(0, 30)}"`;
    const shown = (e: Element) => {
      const r = e.getBoundingClientRect();
      const s = getComputedStyle(e);
      return r.width > 1 && r.height > 1 && s.visibility !== 'hidden' && s.opacity !== '0';
    };
    const skip = (e: Element) => !!e.closest('[aria-hidden="true"], [role="img"], svg, .sr, .deck');
    const scroller = (e: Element) => {
      for (let p = e.parentElement; p; p = p.parentElement)
        if (/auto|scroll/.test(getComputedStyle(p).overflowX)) return true;
      return false;
    };
    const all = Array.from(document.querySelectorAll('#root *')).filter((e) => shown(e) && !skip(e));

    // 1. Nothing is wider than the screen.
    if (document.body.scrollWidth > W)
      out.push(`page scrolls sideways (${document.body.scrollWidth} > ${W})`);
    for (const e of all) {
      const r = e.getBoundingClientRect();
      if ((r.right > W + 1 || r.left < -1) && !scroller(e)) out.push(`off screen: ${name(e)}`);
    }
    // 2. Neighbours in a row don't overlap, and children stay inside their box.
    for (const row of all.filter((e) =>
      e.matches('.row, .hdr, .set, .acct, .mini, .list li, .draft, .top, .slot, .dev'),
    )) {
      const kids = Array.from(row.children).filter(
        (k) => shown(k) && !skip(k) && getComputedStyle(k).position !== 'absolute',
      );
      // Everything drawn in `k`, however deep. Text cut off with "…" only counts up to the cut.
      const box = (k: Element): DOMRect => {
        let b = k.getBoundingClientRect();
        if (getComputedStyle(k).overflowX !== 'visible') return b;
        for (const c of Array.from(k.childNodes)) {
          let t: DOMRect;
          if (c instanceof Element) t = box(c);
          else {
            const range = document.createRange();
            range.selectNodeContents(c);
            t = range.getBoundingClientRect();
          }
          if (!t.width) continue;
          const [x, y] = [Math.min(b.left, t.left), Math.min(b.top, t.top)];
          b = new DOMRect(x, y, Math.max(b.right, t.right) - x, Math.max(b.bottom, t.bottom) - y);
        }
        return b;
      };
      const R = kids.map(box);
      for (let i = 0; i < R.length; i++)
        for (let j = i + 1; j < R.length; j++) {
          const x = Math.min(R[i]!.right, R[j]!.right) - Math.max(R[i]!.left, R[j]!.left);
          const y = Math.min(R[i]!.bottom, R[j]!.bottom) - Math.max(R[i]!.top, R[j]!.top);
          if (x > 2 && y > 2) out.push(`overlap: ${name(kids[i]!)} with ${name(kids[j]!)}`);
        }
      const outer = row.getBoundingClientRect();
      R.forEach((r, i) => {
        if (r.right > outer.right + 2 && !scroller(kids[i]!))
          out.push(`spills out of its row: ${name(kids[i]!)}`);
      });
    }
    // 3. Every control is big enough to hit (WCAG 2.5.8).
    for (const b of all.filter((e) => e.matches('button, select, input:not([type=checkbox])'))) {
      const r = b.getBoundingClientRect();
      if (r.width < 24 || r.height < 20 || (r.height < 24 && !b.matches('.linkish, [type=range]')))
        out.push(`too small (${Math.round(r.width)}×${Math.round(r.height)}): ${name(b)}`);
    }
    // No text squashed into a sliver, no placeholder cut off, no radar names on top of each other.
    for (const e of all) {
      const r = e.getBoundingClientRect();
      const text = e.children.length ? '' : (e.textContent ?? '').trim();
      if (text.length > 3 && r.width < 40 && r.height > 3 * parseFloat(getComputedStyle(e).fontSize))
        out.push(`squashed text: ${name(e)}`);
      if (e instanceof HTMLInputElement && e.placeholder && !e.value) {
        const s = getComputedStyle(e);
        const pen = document.createElement('canvas').getContext('2d')!;
        pen.font = s.font;
        // Not clientWidth: for inputs, Chromium leaves the padding out of it.
        const sides = [s.paddingLeft, s.paddingRight, s.borderLeftWidth, s.borderRightWidth];
        const room = sides.reduce((w, side) => w - parseFloat(side), e.offsetWidth);
        if (pen.measureText(e.placeholder).width > room + 1) out.push(`cut-off hint: "${e.placeholder}"`);
      }
    }
    const blips = Array.from(document.querySelectorAll('.blip b')).map((b) => b.getBoundingClientRect());
    blips.forEach((a, i) =>
      blips.slice(i + 1).forEach((b) => {
        if (a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom)
          out.push('radar names overlap');
      }),
    );
    // 4. No unreadably small text.
    for (const e of all) {
      const own = Array.from(e.childNodes).some((n) => n.nodeType === 3 && n.textContent!.trim());
      const px = parseFloat(getComputedStyle(e).fontSize);
      if (own && px < 10) out.push(`tiny text (${px}px): ${name(e)}`);
    }
    // 5. Cards in the main column share both edges and an even gap.
    const cards = Array.from(document.querySelectorAll('#main > section > *')).filter(shown);
    const boxes = cards.filter((e) => e.matches('.glass, .upgrade')).map((e) => e.getBoundingClientRect());
    if (new Set(boxes.map((b) => `${Math.round(b.left)}/${Math.round(b.right)}`)).size > 1)
      out.push('cards have uneven edges');
    const gaps = boxes.slice(1).map((b, i) => Math.round(b.top - boxes[i]!.bottom));
    if (gaps.some((g) => Math.abs(g - 16) > 1)) out.push(`uneven card gaps: ${gaps.join(', ')}`);
    // 6. The header lines up with the content.
    const top = document.querySelector('.top')?.getBoundingClientRect();
    const layout = document.querySelector('.layout');
    if (top && layout) {
      const cols = Array.from(layout.children)
        .filter(shown)
        .map((c) => c.getBoundingClientRect());
      const l = Math.min(...cols.map((c) => c.left));
      const r = Math.max(...cols.map((c) => c.right));
      if (Math.abs(top.left - l) > 2 || Math.abs(top.right - r) > 2)
        out.push(
          `header (${Math.round(top.left)}–${Math.round(top.right)}) is not aligned with content (${Math.round(l)}–${Math.round(r)})`,
        );
      // 7. Empty space: content uses the width, and the side rails are not near-empty.
      if ((r - l) / W < 0.7 && W < 1900)
        out.push(`content uses only ${Math.round(((r - l) / W) * 100)}% of the width`);
      for (const s of Array.from(layout.querySelectorAll('.side')).filter(shown)) {
        const h = Array.from(s.children).reduce((a, c) => a + c.getBoundingClientRect().height, 0);
        if (h < innerHeight * 0.5)
          out.push(`side panel is mostly empty (${Math.round(h)}px of ${innerHeight})`);
      }
    }
    // 8. Grids fill their row.
    for (const g of all.filter((e) => e.matches('.devs, .notes, .pinned, .toolpick'))) {
      const last = Array.from(g.children).filter(shown).at(-1)?.getBoundingClientRect();
      if (last && g.getBoundingClientRect().right - last.right > 24)
        out.push(`hole at the end of ${name(g)}`);
    }
    // Buttons inside fields: one height, and the same distance from the right edge.
    const inField = all
      .filter((e) => e.matches('.withbtns .in') && getComputedStyle(e).position === 'absolute')
      .map((e) => {
        const last = e.lastElementChild!.getBoundingClientRect();
        const field = e.parentElement!.getBoundingClientRect();
        return `${Math.round(last.height)}/${Math.round(field.right - last.right)}`;
      });
    if (new Set(inField).size > 1) out.push(`buttons in fields differ: ${inField.join(', ')}`);
    // Rows for a value or a secret are one height, and their buttons end at one edge.
    const rows = all
      .filter((e) => e.matches('.cred'))
      .map((e) => {
        const r = e.getBoundingClientRect();
        const b = e.querySelector('.btn')?.getBoundingClientRect();
        return `${Math.round(r.height)}/${b ? Math.round(r.right - b.right) : 12}`;
      });
    if (new Set(rows).size > 1) out.push(`value rows differ: ${rows.join(', ')}`);
    // 9. Buttons of one kind look the same.
    for (const kind of ['.btn:not(.sm)', '.btn.sm', '.ibtn']) {
      const looks = new Set(
        all
          .filter((e) => e.matches(kind))
          .map((e) => {
            const s = getComputedStyle(e);
            return [s.borderRadius, s.fontSize, s.borderTopWidth, s.textTransform].join(' ');
          }),
      );
      if (looks.size > 1) out.push(`${kind} drawn ${looks.size} ways: ${[...looks].join(' | ')}`);
    }
    return [...new Set(out)];
  });
}

export async function wording(page: Page) {
  const text = await page.locator('body').innerText();
  const m = JARGON.exec(text);
  return m
    ? [`jargon on screen: "${text.slice(Math.max(0, m.index - 30), m.index + 30).replace(/\s+/g, ' ')}"`]
    : [];
}
