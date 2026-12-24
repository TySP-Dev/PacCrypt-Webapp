import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test, expect, openApp, openTab } from './fixtures';
import type { Page } from '@playwright/test';

const known = JSON.parse(
  readFileSync(resolve(process.cwd(), '../crates/paccrypt-core/tests/vectors/known.json'), 'utf8'),
);

async function addFiles(page: Page, paths: string[]) {
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.locator('#fileDrop').click()]);
  await chooser.setFiles(paths);
}

test('bulk encrypt, then decrypt one back to the original bytes', async ({ page }, info) => {
  const a = info.outputPath('level-03.png');
  const b = info.outputPath('theme.ogg');
  const dataA = Buffer.from(Array.from({ length: 2_500_000 }, (_, i) => (i * 31) % 251)); // > 2 chunks
  writeFileSync(a, dataA);
  writeFileSync(b, Buffer.from('short file'));
  await openApp(page);
  await openTab(page, 'tools');
  await addFiles(page, [a, b]);
  await page.locator('#filePw').fill('file-pass-123');
  await page.locator('#fileRun').click();
  const rowA = page.locator('#fileJobs li[data-file="level-03.png"]');
  await expect(rowA).toContainText('level-03.png.paccrypt', { timeout: 30_000 });
  await expect(page.locator('#fileJobs li[data-file="theme.ogg"]')).toContainText('theme.ogg.paccrypt');
  await expect(page.locator('#filePw')).toHaveValue('');
  const [dl] = await Promise.all([
    page.waitForEvent('download'),
    rowA.getByRole('button', { name: 'Save' }).click(),
  ]);
  const enc = info.outputPath('level-03.png.paccrypt');
  await dl.saveAs(enc);
  expect(readFileSync(enc).subarray(0, 4).toString()).toBe('PCF2');

  await page.locator('#t-files').getByRole('tab', { name: 'Decrypt' }).click();
  await addFiles(page, [enc]);
  await page.locator('#filePw').fill('wrong');
  await page.locator('#fileRun').click();
  await expect(page.locator('#fileJobs li[data-file="level-03.png.paccrypt"] [role=alert]')).toContainText(
    'Wrong password',
  );
  await page.locator('#filePw').fill('file-pass-123');
  await page.locator('#fileRun').click();
  const back = page.locator('#fileJobs li[data-file="level-03.png.paccrypt"]');
  await expect(back.getByRole('button', { name: 'Save' })).toBeVisible({ timeout: 30_000 });
  const [out] = await Promise.all([
    page.waitForEvent('download'),
    back.getByRole('button', { name: 'Save' }).click(),
  ]);
  expect(out.suggestedFilename()).toBe('level-03.png');
  expect(readFileSync(await out.path()).equals(dataA)).toBe(true);
});

test('decrypts .encrypted files', async ({ page }, info) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('#t-files').getByRole('tab', { name: 'Decrypt' }).click();
  const vec = known.file.find((f: { plaintext_b64: string }) => f.plaintext_b64.length > 0);
  const p = info.outputPath(`notes.txt.${vec.alg}.encrypted`);
  writeFileSync(p, Buffer.from(vec.ciphertext_b64, 'base64'));
  await addFiles(page, [p]);
  await page.locator('#filePw').fill(vec.password);
  await page.locator('#fileRun').click();
  const row = page.locator('#fileJobs li').first();
  const [out] = await Promise.all([
    page.waitForEvent('download'),
    row.getByRole('button', { name: 'Save' }).click(),
  ]);
  expect(out.suggestedFilename()).toBe('notes.txt');
  expect(readFileSync(await out.path()).toString('base64')).toBe(vec.plaintext_b64);
});
