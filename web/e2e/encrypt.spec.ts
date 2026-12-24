import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test, expect, openApp, openTab, settledText } from './fixtures';

const known = JSON.parse(
  readFileSync(resolve(process.cwd(), '../crates/paccrypt-core/tests/vectors/known.json'), 'utf8'),
);

test.describe.configure({ mode: 'serial' });

for (const alg of ['aes_gcm', 'xchacha', 'aes_cbc']) {
  test(`round-trips text with ${alg} and clears the password`, async ({ page }) => {
    await openApp(page);
    await openTab(page, 'tools');
    await openTab(page, 'tools');
    await page.locator(`[data-alg="${alg}"]`).click();
    await page.fill('#enc-input', 'wakka wakka 🍒');
    await page.fill('#enc-password', 'hunter2');
    await page.click('#enc-run');
    const out = page.locator('#enc-output');
    await expect(out).not.toBeEmpty();
    await expect(page.locator('#enc-password')).toHaveValue('');
    const ct = await settledText(page, '#enc-output');
    await page.locator('#t-text').getByRole('tab', { name: 'Decrypt' }).click();
    await page.getByRole('radio', { name: 'Auto' }).click();
    await page.fill('#enc-input', ct);
    await page.fill('#enc-password', 'hunter2');
    await page.keyboard.press('Enter');
    await expect(page.locator('#enc-output')).toHaveText('wakka wakka 🍒');
  });
}

test('decrypts fixed ciphertext in the browser', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('#t-text').getByRole('tab', { name: 'Decrypt' }).click();
  for (const item of [known.text[1], known.text[7], known.text[12]]) {
    await page.locator(`[data-alg="${item.alg}"]`).click();
    await page.fill('#enc-input', item.ciphertext);
    await page.fill('#enc-password', item.password);
    await page.click('#enc-run');
    await expect(page.locator('#enc-output')).toHaveText(item.plaintext);
  }
});

test('RSA hybrid: imports a key, decrypts fixed ciphertext, round-trips', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('[data-alg="rsa_hybrid"]').click();
  await page.fill('textarea[aria-label="PEM key"]', known.rsa.private_pem);
  await page.getByRole('button', { name: 'Import PEM' }).click();
  await expect(page.locator('.keyline')).toContainText('Key pair');
  await expect(page.locator('textarea[aria-label="PEM key"]')).toHaveValue('');
  await page.fill('#enc-input', 'rsa round trip');
  await page.click('#enc-run');
  const ct = await settledText(page, '#enc-output');
  await page.locator('#t-text').getByRole('tab', { name: 'Decrypt' }).click();
  for (const [c, want] of [
    [ct, 'rsa round trip'],
    [known.rsa.items[0].ciphertext, known.rsa.items[0].plaintext],
  ]) {
    await page.fill('#enc-input', c);
    await page.click('#enc-run');
    await expect(page.locator('#enc-output')).toHaveText(want);
  }
});

test('wrong password shows a friendly error', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('#t-text').getByRole('tab', { name: 'Decrypt' }).click();
  await page.locator('[data-alg="aes_gcm"]').click();
  await page.fill('#enc-input', known.text[0].ciphertext);
  await page.fill('#enc-password', 'nope');
  await page.click('#enc-run');
  await expect(page.locator('.status.error')).toContainText('Wrong password');
});
