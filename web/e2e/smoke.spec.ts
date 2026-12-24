import { test, expect, openApp } from './fixtures';

test('boots without errors and the worker answers', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await openApp(page);
  await expect(page.locator('#dock')).toBeVisible();
  expect(await page.evaluate(() => typeof (window as unknown as { Patchwork?: unknown }).Patchwork)).toBe(
    'object',
  );
  expect(errors).toEqual([]);
});

test('makes no request outside its own origin', async ({ page }) => {
  const outside: string[] = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (!['localhost', '127.0.0.1'].includes(u.hostname) && !['blob:', 'data:'].includes(u.protocol))
      outside.push(r.url());
  });
  await openApp(page);
  await page.waitForTimeout(500);
  expect(outside).toEqual([]);
});

test('still runs when the SDK script is missing entirely', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto('./');
  // No SDK: a guest profile on this device.
  await expect(page.locator('#vCreate')).toBeVisible();
  await expect(page.locator('#lock .who')).toContainText('this device only');
  expect(errors).toEqual([]);
});
