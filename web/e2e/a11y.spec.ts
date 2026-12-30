import AxeBuilder from '@axe-core/playwright';
import { test, expect, openApp, openSettings, openTab, SETTINGS } from './fixtures';

const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;

async function audit(page: import('@playwright/test').Page, where: string) {
  const r = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const issues = r.violations.map(
    (v) =>
      `${where}: ${v.id} (${v.impact}) ×${v.nodes.length}: ${v.nodes
        .slice(0, 3)
        .map((n) => n.target.join(' '))
        .join(' | ')}`,
  );
  return issues;
}

test('no WCAG A/AA violations on any tab or the lock screen', async ({ page }) => {
  test.setTimeout(90_000);
  const issues: string[] = [];
  // Reduced motion: entrance fades would otherwise be sampled mid-animation.
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openApp(page, '?pw=framed', '', { profile: false });
  issues.push(...(await audit(page, 'create')));
  await openApp(page);
  for (const t of TABS) {
    await openTab(page, t);
    issues.push(...(await audit(page, t)));
  }
  for (const s of SETTINGS) {
    await openSettings(page, s);
    issues.push(...(await audit(page, `settings ${s}`)));
  }
  expect(issues, issues.join('\n')).toEqual([]);
});

test('the unlock, lock and guest screens pass too', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openApp(page);
  await page.locator('#lockBtn').click();
  await page.locator('#vPass').waitFor();
  const issues = await audit(page, 'unlock');
  await openApp(page, '?pw=off');
  issues.push(...(await audit(page, 'guest')));
  expect(issues, issues.join('\n')).toEqual([]);
});

test('everything fits a 320 pixel wide screen (WCAG reflow, and 400% zoom)', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await openApp(page);
  for (const t of TABS) {
    await openTab(page, t);
    const wide = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(wide, t).toBeLessThanOrEqual(320);
  }
  for (const s of SETTINGS) {
    await openSettings(page, s);
    const wide = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(wide, s).toBeLessThanOrEqual(320);
  }
});

test('keyboard: skip link, focus follows the tab, arrow keys, and shortcuts can be off', async ({ page }) => {
  await openApp(page);
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await page.keyboard.press('Tab');
  await expect(page.locator('.skip')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main')).toBeFocused();

  await page.locator('#dock [data-tab="vault"]').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#s-vault h2').first()).toBeFocused();
  await expect(page).toHaveTitle(/^Vault/);
  await page.locator('#vseg [data-pane="codes"]').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#vseg [data-pane="logins"]')).toBeFocused();
  await expect(page.locator('#vseg [data-pane="logins"]')).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('Home');
  await expect(page.locator('#vseg [data-pane="codes"]')).toBeFocused();

  await openSettings(page, 'general');
  await page.locator('#shortcuts').focus();
  await page.keyboard.press('Space');
  await expect(page.locator('#shortcuts')).not.toBeChecked();
  await page.locator('#dock [data-tab="me"]').focus();
  await page.keyboard.press('2');
  await expect(page.locator('#s-settings')).toBeVisible();
  await expect(page.locator('#s-vault')).toHaveCount(0);
});

test('an idle lock warns first, and any key stays unlocked', async ({ page }) => {
  await page.clock.install();
  await openApp(page, '?pw=off');
  await openSettings(page, 'security');
  await page.locator('#autolock button').first().click();
  const minutes = Number.parseInt((await page.locator('#autolock button').first().textContent())!, 10);
  await page.clock.runFor(minutes * 60_000 - 20_000);
  await expect(page.locator('#lockWarning')).toContainText('about to lock');
  await page.locator('#stayUnlocked').click();
  await expect(page.locator('#lockWarning')).toHaveCount(0);
  await page.clock.runFor(minutes * 60_000 - 20_000);
  await expect(page.locator('#lockWarning')).toBeVisible();
  await page.clock.runFor(30_000);
  await expect(page.locator('#lock')).toBeVisible();
});
