import { test, expect, openApp, openTab } from './fixtures';
import { pane, watchErrors } from './helpers';

// Smoke: every mode boots, and every tab and pane opens, without a single error.

const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;

for (const [mode, chip] of [
  ['?pw=framed', 'On Patchwork'],
  ['?pw=direct', 'Direct play'],
  ['?pw=off', 'This device only'],
  ['?pw=signedout', 'On Patchwork'],
  ['?pw=framed&unverified=1', 'On Patchwork'],
] as const) {
  test(`${mode}: every tab and vault pane opens without errors`, async ({ page }) => {
    const errors = watchErrors(page);
    await openApp(page, mode);
    await expect(page.locator('#modeChip')).toHaveText(chip);
    for (const t of TABS) {
      await openTab(page, t);
      await expect(page.locator(`#s-${t}`)).not.toBeEmpty();
      await expect(page.getByText('Loading…', { exact: true })).toHaveCount(0);
    }
    for (const p of ['codes', 'logins', 'notes', 'keys'] as const) {
      await pane(page, p);
      await expect(page.locator('.vpane')).not.toBeEmpty();
    }
    // The missing favicon is the preview server's, not the app's.
    expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
  });
}

test('direct play, signed out, shows only the share opener', async ({ page }) => {
  const errors = watchErrors(page);
  await openApp(page, '?pw=direct-signedout', '', { profile: false });
  await expect(page.locator('#pickup')).toBeVisible();
  await expect(page.locator('#dock')).toHaveCount(0);
  expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
});

test('every command in the palette runs', async ({ page, isMobile }) => {
  test.skip(isMobile, 'keyboard shortcut');
  const errors = watchErrors(page);
  await openApp(page);
  await page.keyboard.press('Control+k');
  const names = await page.locator('#cmdList .ci span:nth-child(2)').allTextContents();
  expect(names.length).toBeGreaterThan(9);
  await page.keyboard.press('Escape');
  for (const n of names) {
    await page.keyboard.press('Control+k');
    await page.locator('#cmdIn').fill(n);
    await page.keyboard.press('Enter');
    await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeHidden();
  }
  // "Lock now" is last.
  await expect(page.locator('#vPass')).toBeVisible();
  expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
});
