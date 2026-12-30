import type { Browser, Page } from '@playwright/test';
import { expect, openTab, signUp, test, visitor } from './fixtures';
import { hold } from '../e2e/helpers';

const PICKUP = 'pickup-word-1';
const ENC = 'a longer encryption password';

async function share(p: Page, text: string, setup?: () => Promise<void>) {
  await openTab(p, 'share');
  await p.locator('#psSettingsBtn').click();
  await p.locator('#psSettings').getByRole('radio', { name: 'Text', exact: true }).click();
  if (await p.locator('#psRelease').isChecked())
    await p.locator('label.sw', { has: p.locator('#psRelease') }).click();
  await setup?.();
  await p.locator('#psText').fill(text);
  await p.locator('#psPickup').fill(PICKUP);
  await p.locator('#psEnc').fill(ENC);
  await p.locator('#psBuild').click();
  await p.locator('#psMade').waitFor();
  return (await p.locator('#psLink').textContent())!.trim();
}

async function open(browser: Browser, link: string) {
  const r = await visitor(browser, `./${link.slice(link.indexOf('#'))}`);
  await r.locator('#pickupFlow').waitFor();
  return r;
}

test('a hosted share: short link, opened without an account, counted, then ended', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  const sent: string[] = [];
  p.on('request', (r) => sent.push(r.postDataBuffer()?.toString('latin1') ?? ''));
  const link = await share(p, 'meet at the old arcade', async () => {
    await p
      .locator('#psSettings')
      .getByRole('radiogroup', { name: 'Downloads' })
      .getByText('1', { exact: true })
      .click();
  });
  expect(link).toMatch(/^http:\/\/127\.0\.0\.1:4300\/#ps2\.[\w-]{22}$/);
  // The server never got anything readable.
  for (const secret of ['meet at the old arcade', PICKUP, ENC]) expect(sent.join()).not.toContain(secret);

  const r = await open(browser, link);
  expect(r.url()).not.toContain('ps2');
  // A mistyped password doesn't use up the one download.
  await r.locator('#pkPickup').fill('wrong-word');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkErr')).toBeVisible();
  await r.locator('#pkPickup').fill(PICKUP);
  await r.locator('#pkOpen').click();
  await r.locator('#pkEnc').fill(ENC);
  await r.locator('#pkDecrypt').click();
  await expect(r.locator('#pkText')).toHaveText('meet at the old arcade');

  const late = await open(browser, link);
  await expect(late.locator('#pkErr')).toContainText('has ended');
});

test('revoking a hosted share deletes it from the server', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  const link = await share(p, 'short lived');
  await p.locator('#psAgain').click();
  await hold(p, p.locator('#shares').getByRole('button', { name: /Revoke/ }));
  await expect(p.locator('#pastBtn')).toBeVisible();
  const r = await open(browser, link);
  await expect(r.locator('#pkErr')).toContainText('has ended');
});

test('when the upload fails the share still goes out inside its link', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  await p.route('**/api/v1/shares?**', (r) => r.abort());
  const link = await share(p, 'no server needed');
  expect(link).toContain('#ps1.');
});

test('a damaged email opt-out link says so', async ({ browser }) => {
  const p = await visitor(browser, './#noemail.nonsense');
  await p.locator('#noEmailGo').click();
  await expect(p.locator('#noEmail .status.error')).toContainText('damaged');
});
