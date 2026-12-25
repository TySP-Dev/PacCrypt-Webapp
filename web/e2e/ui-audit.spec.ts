import AxeBuilder from '@axe-core/playwright';
import { test, expect, openApp, openTab } from './fixtures';
import {
  hold,
  addLogin,
  addNote,
  addTotp,
  addWifi,
  chooseFiles,
  lock,
  pane,
  shareSettings,
  textShare,
} from './helpers';
import type { Page } from '@playwright/test';

/**
 * UI audit: measures every screen at eight widths, with realistic and awkwardly long content.
 * It checks layout (nothing cut off, overlapping or misaligned), uniformity (edges, gaps, control
 * sizes), empty space, and wording (no implementation jargon on screen).
 */
const WIDTHS = [
  [360, 740],
  [412, 900],
  [768, 1024],
  [1024, 768],
  [1120, 800],
  [1280, 720],
  [1440, 900],
  [1920, 1080],
] as const;

// Words that mean something to us and nothing to a player.
const JARGON =
  /\{ v, kind|\bstaging\b|\bkeyring\b|Crockford|\bAAD\b|web worker|WebAssembly|\bWASM\b|\bnonce\b|Re-wraps|\bslots?\b|PIN wrap|otpauth label/i;

test.beforeEach(({ isMobile }) => {
  test.skip(isMobile, 'sets its own widths');
});

/** Returns every layout problem on the current screen, in words. */
function measure(page: Page) {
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

async function wording(page: Page) {
  const text = await page.locator('#root').innerText();
  const m = JARGON.exec(text);
  return m
    ? [`jargon on screen: "${text.slice(Math.max(0, m.index - 30), m.index + 30).replace(/\s+/g, ' ')}"`]
    : [];
}

for (const [width, height] of WIDTHS) {
  test(`layout, uniformity and wording at ${width}×${height}`, async ({ page, browser }) => {
    test.setTimeout(150_000);
    await page.setViewportSize({ width, height });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    const issues: string[] = [];
    const check = async (where: string) => {
      await page.waitForTimeout(150);
      for (const i of [...(await measure(page)), ...(await wording(page))]) issues.push(`${where}: ${i}`);
    };
    await openApp(page, '?pw=framed', '', { profile: false });
    await check('create');
    await openApp(page);
    const tour = async (state: string) => {
      for (const t of ['home', 'share', 'tools', 'me'] as const) {
        await openTab(page, t);
        await check(`${state} ${t}`);
      }
      for (const p of ['codes', 'logins', 'wifi', 'notes', 'keys'] as const) {
        await pane(page, p);
        await check(`${state} vault/${p}`);
      }
    };
    await tour('empty');
    const long = 'someone.with.a.very.long.address@example.test';
    await addTotp(page, 'JBSWY3DPEHPK3PXP', 'A very long issuer name indeed Ltd', long);
    await addTotp(page, 'JBSWY3DPEHPK3PXP', 'GitHub', 'pixelfox');
    await addLogin(
      page,
      'A login with a rather long name',
      long,
      'correct-horse-battery-staple-correct-horse',
    );
    await page.getByRole('button', { name: 'Show password' }).click();
    await check('password shown');
    await page.getByRole('button', { name: /^Share A login/ }).click();
    await page.locator('label:has(#shareCode)').click();
    await page.locator('.shareitem .friend').first().waitFor();
    await check('login, sharing with a 2FA code');
    await page.locator('#shareCodeId [data-code] .pick').first().click();
    await check('login, choosing a 2FA code');
    await addWifi(page, 'The Very Long Arcade Lounge WiFi', 'insert-coin-to-continue');
    await page.getByRole('button', { name: /^QR code for/ }).click();
    await page.getByRole('button', { name: /^Share The Very/ }).click();
    await page.locator('.shareitem .friend').first().waitFor();
    await check('wifi, sharing');
    await addNote(page, 'Jam server', `ports 22, 8080 ${'x'.repeat(90)}`);
    await addNote(page, 'Second', 'short');
    await addNote(page, 'Third', 'short');
    await textShare(page, 'hello');
    await check('share ready');
    await page.locator('#psAgain').click();
    await page.locator('#psSettingsBtn').click();
    await check('share settings');
    await page.locator('#psSettingsBtn').click();
    await shareSettings(page, { kind: 'File', release: true, totp: true });
    await check('share, no files yet');
    await chooseFiles(page, '#psPick', [
      { name: `${'a very long file name '.repeat(6)}.txt`, mimeType: '', buffer: Buffer.from('one') },
      { name: 'map.png', mimeType: '', buffer: Buffer.from('two') },
    ]);
    await check('share, files chosen');
    await page.locator('#psPickupGen').click();
    await expect(page.locator('#psPickup')).toHaveValue(/^.{20}$/);
    const pickup = await page.locator('#psPickup').inputValue();
    await page.locator('#psEnc').fill('encrypt-pass-22');
    await page.locator('#psBuild').click();
    const link = (await page.locator('#psLink').textContent())!;
    await check('files share ready, saved to the vault');
    await page.locator('#shares').getByRole('button', { name: 'Show release code' }).first().click();
    const code = (await page.locator('[data-release-code]').first().textContent())!;
    const otp = (await page.locator('[data-share-otp]').first().textContent())!;
    const ctx = await browser.newContext({ viewport: { width, height } });
    const guest = await ctx.newPage();
    await guest.emulateMedia({ reducedMotion: 'reduce' });
    const look = async (where: string) => {
      await guest.waitForTimeout(150);
      for (const i of [...(await measure(guest)), ...(await wording(guest))]) issues.push(`${where}: ${i}`);
      const r = await new AxeBuilder({ page: guest })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      for (const v of r.violations) issues.push(`${where}: ${v.id} ${v.nodes[0]!.target.join(' ')}`);
    };
    await openApp(guest, '?pw=direct-signedout', '', { profile: false });
    await look('pickup, link');
    await guest.locator('#pkLink').fill(link);
    await guest.locator('#pkLinkGo').click();
    await guest.locator('#pkOpen').click();
    await guest.locator('#pkErr').waitFor();
    await look('pickup, wrong password');
    await guest.locator('#pkPickup').fill(pickup);
    await guest.locator('#pkOpen').click();
    await guest.locator('#pkCode').waitFor();
    await look('pickup, codes');
    await guest.locator('#pkCode').fill(code);
    await guest.locator('#pkOtp').fill(otp.replace(/\s/g, ''));
    await guest.locator('#pkCodeGo').click();
    await guest.locator('#pkEnc').waitFor();
    await look('pickup, encryption password');
    await guest.locator('#pkEnc').fill('encrypt-pass-22');
    await guest.locator('#pkDecrypt').click();
    await guest.locator('#pkDone').waitFor();
    await look('pickup, opened');
    await ctx.close();
    await page.locator('#shares').getByRole('button', { name: 'Show release code' }).first().click();
    await page.locator('[data-friend="ghostbyte"]').click();
    await page.locator('#compose').waitFor();
    await check('share made');
    await hold(page, page.locator('#shares').getByRole('button', { name: 'Revoke' }).first());
    await page.locator('#pastBtn').waitFor();
    await check('past shares, closed');
    await page.locator('#pastBtn').click();
    await check('past shares, open');
    await tour('full');
    await lock(page);
    await check('unlock');
    await page
      .locator('#lock')
      .getByRole('button', { name: /Recovery code/ })
      .click();
    await check('recovery');
    expect(issues, issues.join('\n')).toEqual([]);
  });
}

test('every empty vault pane tells the player what to do next, with a button', async ({ page }) => {
  await openApp(page);
  for (const p of ['codes', 'logins', 'wifi', 'notes', 'keys'] as const) {
    await pane(page, p);
    await expect(page.locator('.vpane .empty-state'), p).toBeVisible();
    await expect(page.locator('.vpane .empty-state').getByRole('button').first(), p).toBeVisible();
  }
});

test('populated screens pass WCAG A/AA at phone and desktop widths', async ({ page }) => {
  test.setTimeout(90_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openApp(page);
  await addTotp(page, 'JBSWY3DPEHPK3PXP', 'GitHub', 'pixelfox');
  await addLogin(page, 'itch.io', 'fox', 'pw-pw-pw-1');
  await addWifi(page, 'Arcade', 'insert-coin');
  await addNote(page, 'Note', 'body');
  await textShare(page, 'hello');
  await hold(page, page.locator('#shares').getByRole('button', { name: 'Revoke' }));
  await page.locator('#pastBtn').waitFor();
  const issues: string[] = [];
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const t of ['home', 'vault', 'share', 'tools', 'me'] as const) {
      await openTab(page, t);
      if (t === 'share') await page.locator('#pastBtn').click();
      const r = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
        .analyze();
      for (const v of r.violations)
        issues.push(`${width} ${t}: ${v.id} ×${v.nodes.length} ${v.nodes[0]!.target.join(' ')}`);
    }
  }
  expect(issues, issues.join('\n')).toEqual([]);
});

test('the whole app can be reached with the keyboard', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  const seen = new Set<string>();
  for (let i = 0; i < 120; i++) {
    await page.keyboard.press('Tab');
    const at = await page.evaluate(() => {
      const e = document.activeElement as HTMLElement;
      const s = getComputedStyle(e);
      const ring = s.outlineStyle !== 'none' || s.boxShadow !== 'none';
      if (e === document.body || e.id === 'root') return { id: 'BODY', ring: true };
      return { id: e.id || e.textContent?.trim().slice(0, 20) || e.tagName, ring };
    });
    if (at.id !== 'BODY') expect(at.ring || at.id.length === 0, `no focus ring on ${at.id}`).toBe(true);
    seen.add(at.id);
  }
  for (const id of [
    'bugBtn',
    'lockBtn',
    'quickSecret',
    'enc-input',
    'enc-password',
    'fileDrop',
    'filePw',
    'regen',
  ])
    expect([...seen]).toContain(id);
});

test('reduced motion stops animation', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'me');
  await page.locator('label:has(input[aria-label="Reduce motion"])').click();
  await expect(page.locator('html')).toHaveClass(/reduce-motion/);
  await page.waitForTimeout(300);
  const running = await page.evaluate(
    () =>
      document
        .getAnimations()
        .filter((a) => a.playState === 'running' && a.effect?.getComputedTiming().iterations === Infinity)
        .length,
  );
  expect(running).toBe(0);
});

test('nothing jitters when the pointer rests on its edge', async ({ page }) => {
  test.slow();
  await openApp(page);
  for (const tab of ['home', 'tools'] as const) {
    await openTab(page, tab);
    // The tab fades in by sliding up. On a busy machine that can take seconds.
    await page.locator('.sec.on').evaluate((e) => Promise.all(e.getAnimations().map((a) => a.finished)));
    const tiles = page.locator('#main .tile');
    for (let i = 0; i < (await tiles.count()); i++) {
      const box = (await tiles.nth(i).boundingBox())!;
      for (const y of [box.y + 1, box.y + box.height - 1]) {
        await page.mouse.move(box.x + box.width / 2, y);
        // A page still settling may shift once; jitter never stops.
        const spots = () =>
          tiles.nth(i).evaluate(
            (e) =>
              new Promise<number>((done) => {
                const seen = new Set<number>();
                let n = 0;
                const look = () => {
                  seen.add(e.getBoundingClientRect().y);
                  if (++n < 20) requestAnimationFrame(look);
                  else done(seen.size);
                };
                look();
              }),
          );
        await expect.poll(spots, { message: `${tab} tile ${i}`, timeout: 15_000 }).toBe(1);
      }
    }
  }
});
