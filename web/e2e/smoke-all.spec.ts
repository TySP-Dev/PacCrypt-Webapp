import { test, expect, openApp, openTab } from './fixtures';
import { pane, watchErrors } from './helpers';

// Smoke: every mode boots, and every tab and pane opens, without a single error.

const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;

for (const [mode, chip] of [
  ['?pw=framed', '@pixelfox'],
  ['?pw=direct', '@pixelfox'],
  ['?pw=off', 'Guest'],
  ['?pw=signedout', 'Guest'],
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
    for (const p of ['codes', 'logins', 'wifi', 'notes', 'keys'] as const) {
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
