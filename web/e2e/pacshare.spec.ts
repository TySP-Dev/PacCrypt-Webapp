import { hold, shareSettings } from './helpers';
import { readFileSync, writeFileSync } from 'node:fs';
import { test, expect, openApp, openTab } from './fixtures';
import type { Page } from '@playwright/test';

async function createShare(
  page: Page,
  o: { text?: string; file?: string; release?: boolean; totp?: boolean },
) {
  await openTab(page, 'share');
  const kind = o.text !== undefined ? 'Text' : 'File';
  await shareSettings(page, { kind, release: o.release, totp: o.totp });
  if (o.text !== undefined) {
    await page.locator('#psText').fill(o.text);
  } else {
    const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.locator('#psPick').click()]);
    await chooser.setFiles(o.file!);
  }
  await page.locator('#psPickup').fill('pickup-pass-1');
  await page.locator('#psEnc').fill('encrypt-pass-22');
}

async function releaseCode(page: Page, shareId: string) {
  const row = page.locator(`[data-share="${shareId}"]`);
  await row.getByRole('button', { name: 'Show release code' }).click();
  return (await row.locator('[data-release-code]').textContent())!;
}

test('text share via link: pickup password, release code, authenticator, encryption password', async ({
  page,
  browser,
}) => {
  await openApp(page);
  await createShare(page, { text: 'meet at the arcade at 7', totp: true });
  await page.locator('#psBuild').click();
  const link = (await page.locator('#psLink').textContent())!;
  expect(link).toMatch(/\/#ps1\./);
  const shareId = (await page.locator('#psMade .sid').textContent())!;
  const code = await releaseCode(page, shareId);
  expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/);
  // Neither secret is in the link.
  expect(link).not.toContain(code);
  expect(link).not.toContain(code.replace('-', ''));

  // Recipient: direct play, signed out, no account.
  const r = await browser.newPage();
  const hash = link.slice(link.indexOf('#'));
  await openApp(r, '?pw=direct-signedout', hash, { profile: false });
  await expect(r.locator('#pickup')).toBeVisible();
  expect(new URL(r.url()).hash).toBe(''); // fragment removed from the address bar
  await r.locator('#pkPickup').fill('wrong');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkErr')).toContainText("pickup password didn't work");
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkMeta')).toContainText(shareId);
  await expect(r.locator('#pkMeta')).toContainText('Ask');

  await r.locator('#pkCode').fill(code.toLowerCase());
  await r.locator('#pkOtp').fill('000000');
  await r.locator('#pkCodeGo').click();
  await expect(r.locator('#pkErr')).toContainText('authenticator code');
  const otp = (await page.locator(`[data-share="${shareId}"] [data-share-otp]`).textContent())!;
  await r.locator('#pkCode').fill(code);
  await r.locator('#pkOtp').fill(otp.replace(/\s/g, ''));
  await r.locator('#pkCodeGo').click();
  await r.locator('#pkEnc').fill('encrypt-pass-22');
  await r.locator('#pkDecrypt').click();
  await expect(r.locator('#pkText')).toHaveText('meet at the arcade at 7');
});

test('a wrong release code cannot open the share, and revoke removes the code', async ({ page, browser }) => {
  await openApp(page);
  await createShare(page, { text: 'secret plans' });
  await page.locator('#psBuild').click();
  const link = (await page.locator('#psLink').textContent())!;
  const shareId = (await page.locator('#psMade .sid').textContent())!;
  const row = page.locator(`[data-share="${shareId}"]`);
  await hold(page, row.getByRole('button', { name: /^Revoke/ }));
  await expect(row).toHaveCount(0);
  await page.locator('#pastBtn').click();
  await expect(row).toContainText('revoked');
  await expect(row.getByRole('button', { name: 'Show release code' })).toHaveCount(0);

  const r = await browser.newPage();
  await openApp(r, '?pw=direct-signedout', link.slice(link.indexOf('#')), { profile: false });
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkOpen').click();
  await r.locator('#pkCode').fill('AAAAA-BBBBB');
  await r.locator('#pkCodeGo').click();
  await r.locator('#pkEnc').fill('encrypt-pass-22');
  await r.locator('#pkDecrypt').click();
  await expect(r.locator('#pkErr')).toContainText("didn't work");
});

test('file share as .pacshare, two-password mode, opened from the file', async ({ page, browser }, info) => {
  const src = info.outputPath('sprites.bin');
  const data = Buffer.from(Array.from({ length: 40_000 }, (_, i) => (i * 13) % 256));
  writeFileSync(src, data);
  await openApp(page);
  await createShare(page, { file: src, release: false });
  const [dl] = await Promise.all([page.waitForEvent('download'), page.locator('#psBuild').click()]);
  expect(dl.suggestedFilename()).toMatch(/^PS-.{4}\.pacshare$/);
  const pkg = await dl.path();

  const r = await browser.newPage();
  await openApp(r, '?pw=direct-signedout', '', { profile: false });
  const [chooser] = await Promise.all([r.waitForEvent('filechooser'), r.locator('#pkFile').click()]);
  await chooser.setFiles(pkg);
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkMeta')).toContainText('sprites.bin');
  const [out] = await Promise.all([
    r.waitForEvent('download'),
    (async () => {
      await r.locator('#pkEnc').fill('encrypt-pass-22');
      await r.locator('#pkDecrypt').click();
    })(),
  ]);
  expect(out.suggestedFilename()).toBe('sprites.bin');
  expect(readFileSync(await out.path()).equals(data)).toBe(true);
});

test('a signed-in player opening a link sees the share first', async ({ page, browser }) => {
  await openApp(page);
  await createShare(page, { text: 'hi', release: false });
  await page.locator('#psBuild').click();
  const link = (await page.locator('#psLink').textContent())!;
  const r = await browser.newPage();
  await openApp(r, '?pw=framed&as=ghostbyte', link.slice(link.indexOf('#')), { profile: false });
  await expect(r.locator('#pickup')).toBeVisible();
  await r.getByRole('button', { name: 'Continue to PacCrypt →' }).click();
  await expect(r.locator('#vCreate')).toBeVisible();
});
