import { test, expect, openApp, openSettings, openTab, SETTINGS } from './fixtures';
import { pane, watchErrors } from './helpers';

// Smoke: every mode boots, and every tab and pane opens, without a single error.

const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;

for (const [mode, chip] of [
  ['?pw=framed', '@pixelfox'],
  ['?pw=off', 'Guest'],
  ['?pw=framed&unverified=1', '@pixelfox'],
] as const) {
  test(`${mode}: every tab and vault pane opens without errors`, async ({ page }) => {
    const errors = watchErrors(page);
    await openApp(page, mode);
    await expect(page.locator('#playerChip, #profileCard').first()).toContainText(chip);
    for (const t of TABS) {
      await openTab(page, t);
      await expect(page.locator(`#s-${t}`)).not.toBeEmpty();
      await expect(page.getByText('Loading…', { exact: true })).toHaveCount(0);
    }
    for (const s of SETTINGS) {
      await openSettings(page, s);
      await expect(page.locator('#set-panel')).not.toBeEmpty();
    }
    for (const p of ['codes', 'logins', 'wifi', 'notes', 'keys'] as const) {
      await pane(page, p);
      await expect(page.locator('.vpane')).not.toBeEmpty();
    }
    // The missing favicon is the preview server's, not the app's.
    expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
  });
}

test('a visitor can open a share without any account', async ({ page }) => {
  const errors = watchErrors(page);
  await openApp(page, '?pw=visitor', '', { profile: false });
  await expect(page.locator('#pickup')).toBeVisible();
  await expect(page.locator('#dock')).toHaveCount(0);
  expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
});
