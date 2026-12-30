import { readFileSync } from 'node:fs';
import { test, expect, openApp, openSettings, openTab, settledText, PASS } from './fixtures';

test('Patchwork: shows the signed-in player and switches tabs with keys 1-5', async ({ page, isMobile }) => {
  await openApp(page, '?pw=framed');
  await expect(page.locator('#playerChip, #profileCard').first()).toContainText('@pixelfox');
  await expect(page.locator('#syncChip')).toBeVisible();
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

test('guest: this browser only, nothing online', async ({ page }) => {
  await openApp(page, '?pw=off');
  await expect(page.locator('body')).toHaveClass(/guest/);
  await expect(page.locator('#playerChip, #profileCard').first()).toContainText('Guest');
  await expect(page.locator('#syncChip')).toContainText('this device', { ignoreCase: true });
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

test('hover tips are themed, reachable by keyboard and never the browser’s own', async ({ page }, info) => {
  await openApp(page);
  const tip = page.locator('#tip');
  if (info.project.name === 'desktop') {
    await page.locator('#lockBtn').hover();
    await expect(tip).toHaveText(/Lock now/);
    const box = (await tip.boundingBox())!;
    expect(box.x + box.width).toBeLessThanOrEqual(page.viewportSize()!.width);
    await page.keyboard.press('Escape');
    await expect(tip).toHaveCount(0);
  }
  await page.locator('#mascot').focus();
  await page.keyboard.press('Tab');
  await expect(tip).toHaveText('Report a bug');
  await expect(page.locator('#bugBtn')).toHaveAttribute('aria-describedby', 'tip');
  // Focusing can scroll the page, or move it under a resting mouse. Neither may close the tip.
  await page.evaluate(() => {
    document.dispatchEvent(new Event('scroll'));
    document.body.dispatchEvent(new PointerEvent('pointerover', { bubbles: true, pointerType: 'mouse' }));
  });
  await page.waitForTimeout(200);
  await expect(tip).toHaveText('Report a bug');
  for (const t of ['home', 'vault', 'share', 'tools', 'me'] as const) {
    await openTab(page, t);
    await expect(page.locator('#root [title]')).toHaveCount(0);
  }
});

test('settings open from the header, follow the arrow keys, and Me leads back', async ({ page }, info) => {
  await openApp(page);
  if (info.project.name === 'desktop') await page.locator('#settingsBtn').click();
  else {
    await expect(page.locator('#settingsBtn')).toBeHidden();
    await openSettings(page, 'account');
  }
  await expect(page).toHaveTitle(/^Settings/);
  await expect(page.locator('#patchworkCard')).toBeVisible();
  await expect(page.locator('#set-tab-keys')).toHaveCount(0); // needs a PacCrypt account
  await page.locator('#set-tab-account').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#set-tab-general')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#shortcuts')).toBeAttached();
  await openTab(page, 'me');
  await expect(page.locator('#s-settings')).toHaveCount(0);
});

test('the version beside the logo is the one being released', async ({ page }) => {
  const { version } = JSON.parse(readFileSync('package.json', 'utf8')) as { version: string };
  await openApp(page);
  await expect(page.locator('.brand .ver')).toHaveText(`v${version.replace('-', ' ')}`);
});
