import { test, expect, openApp, openTab, settledText, PASS } from './fixtures';

test('framed: shows the signed-in player and switches tabs with keys 1-5', async ({ page, isMobile }) => {
  await openApp(page, '?pw=framed');
  await expect(page.locator('#playerChip')).toContainText('@pixelfox');
  await expect(page.locator('#modeChip')).toHaveText('On Patchwork');
  await expect(page.locator('body')).not.toHaveClass(/guest/);
  if (!isMobile) {
    for (const [k, id] of [
      ['2', 's-vault'],
      ['3', 's-share'],
      ['4', 's-tools'],
      ['5', 's-me'],
      ['1', 's-home'],
    ] as const) {
      await page.keyboard.press(k);
      await expect(page.locator(`#${id}`)).toBeVisible();
    }
  }
});

test('unframed: guest mode, nothing online', async ({ page }) => {
  await openApp(page, '?pw=off');
  await expect(page.locator('body')).toHaveClass(/guest/);
  await expect(page.locator('#playerChip')).toContainText('Guest');
  await expect(page.locator('#modeChip')).toHaveText('This device only');
});

test('direct play, signed in', async ({ page }) => {
  await openApp(page, '?pw=direct');
  await expect(page.locator('#modeChip')).toHaveText('Direct play');
});

test('command palette: Ctrl+K, filter, Enter runs', async ({ page, isMobile }) => {
  test.skip(isMobile, 'keyboard shortcut');
  await openApp(page);
  await page.keyboard.press('Control+k');
  await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeVisible();
  await expect(page.locator('#cmdIn')).toBeFocused();
  await page.keyboard.type('password');
  await page.keyboard.press('Enter');
  await expect(page.locator('#t-pass')).toBeVisible();
  await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeHidden();
});

test('lock wipes keys and shows the lock screen; passphrase returns', async ({ page }) => {
  await openApp(page);
  await page.click('#lockBtn');
  await expect(page.locator('#lock')).toBeVisible();
  await expect(page.locator('#dock')).toBeHidden();
  await page.locator('#pass').fill(PASS);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#dock')).toBeVisible();
});

test('password generator uses the core and respects length', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  const out = page.locator('#pwOut');
  await expect(out).not.toHaveText('········');
  await page.locator('input[aria-label="Length"]').fill('32');
  await expect(async () => expect((await settledText(page, '#pwOut')).length).toBe(32)).toPass();
  await expect(page.locator('#pwBits')).toContainText('bits');
});

test('account switch locks the app', async ({ page }) => {
  await openApp(page);
  await expect(page.locator('#dock')).toBeVisible();
  await page.evaluate(() =>
    (
      window as unknown as { Patchwork: { __mock: { switchPlayer(u: string): void } } }
    ).Patchwork.__mock.switchPlayer('ghostbyte'),
  );
  await expect(page.locator('#lock')).toBeVisible();
  await expect(page.locator('#lock')).toContainText('Account changed');
});
