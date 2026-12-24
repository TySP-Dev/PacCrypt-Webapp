import { test, expect, openApp } from './fixtures';

test('boots and reaches the WASM core through the worker', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await openApp(page);
  await expect(page.locator('#hello')).toContainText('PacCrypt core');
  expect(errors).toEqual([]);
});

test('makes no request outside its own origin', async ({ page }) => {
  const outside: string[] = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (
      !['localhost', '127.0.0.1'].includes(u.hostname) &&
      !u.protocol.startsWith('blob') &&
      !u.protocol.startsWith('data')
    )
      outside.push(r.url());
  });
  await openApp(page);
  await page.waitForTimeout(500);
  expect(outside).toEqual([]);
});
