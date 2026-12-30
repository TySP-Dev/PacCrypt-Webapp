import AxeBuilder from '@axe-core/playwright';
import { test, expect, openApp, isSetting, openSettings, openTab, SETTINGS } from './fixtures';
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
import { measure, wording } from './audit';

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

test.beforeEach(({ isMobile }) => {
  test.skip(isMobile, 'sets its own widths');
});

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
      for (const s of SETTINGS) {
        await openSettings(page, s);
        await check(`${state} settings/${s}`);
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
    await openApp(guest, '?pw=visitor', '', { profile: false });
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
    for (const t of ['home', 'vault', 'share', 'tools', 'me', ...SETTINGS] as const) {
      if (isSetting(t)) await openSettings(page, t);
      else await openTab(page, t);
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
  await openSettings(page, 'general');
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
