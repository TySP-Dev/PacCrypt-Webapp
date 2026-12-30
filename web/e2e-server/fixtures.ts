import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Browser, Page } from '@playwright/test';
import { expect, test } from '@playwright/test';

export { expect, test };
export { openSettings, openTab } from '../e2e/fixtures';
export const PASS = 'orbit pickle lantern velvet 42';

const MOCK_SDK = readFileSync(resolve(process.cwd(), 'dev/__pw/sdk/v1/patchwork.js'), 'utf8');

export const newName = () => `t_${randomBytes(6).toString('hex')}`;

/** A browser of its own, from an address of its own, with Patchwork's script mocked. */
export async function visitor(browser: Browser, path = './'): Promise<Page> {
  const b = randomBytes(3);
  const ctx = await browser.newContext({
    extraHTTPHeaders: { 'x-forwarded-for': `10.${b[0]}.${b[1]}.${b[2]}` },
  });
  const page = await ctx.newPage();
  await page.route('https://patchworklabs.app/sdk/v1/patchwork.js', (r) =>
    r.fulfill({ contentType: 'text/javascript', body: MOCK_SDK }),
  );
  await page.goto(path);
  return page;
}

/** Reads the recovery code off the screen and confirms it. */
export async function saveRecovery(page: Page): Promise<string> {
  await page.locator('#recCode').waitFor({ timeout: 30_000 });
  const code = (await page.locator('#recCode code').allTextContents()).join('-');
  await page.locator('#recConfirm').fill(code.slice(-4));
  await page.locator('#recDone').click();
  await page.locator('#dock').waitFor();
  return code;
}

/** From whichever start view is open to the one wanted. */
export async function startAt(page: Page, view: 'vSignIn' | 'vSignUp' | 'vRecover') {
  await page.locator('#vStart, #vSignIn, #vSignUp').first().waitFor();
  if (await page.locator('#vStart').isVisible())
    await page.locator(view === 'vSignUp' ? '#startUp' : '#startIn').click();
  if (view === 'vRecover') await page.getByRole('button', { name: /Recovery code/ }).click();
  await page.locator(`#${view}`).waitFor();
}

export async function signUp(page: Page, name = newName(), pass = PASS) {
  await startAt(page, 'vSignUp');
  await page.locator('#upName').fill(name);
  await page.locator('#upPass').fill(pass);
  await page.locator('#upPass2').fill(pass);
  await page.locator('#passStrength', { hasText: 'bits' }).waitFor();
  await page.locator('#upBtn').click();
  return { name, pass, recovery: await saveRecovery(page) };
}

export async function signIn(page: Page, name: string, pass = PASS) {
  await startAt(page, 'vSignIn');
  await page.locator('#inName').fill(name);
  await page.locator('#inPass').fill(pass);
  await page.locator('#inBtn').click();
}

/** The server's own command line, as whoever runs the site would use it. */
export async function cli(...args: string[]): Promise<string> {
  const r = await fetch('http://127.0.0.1:4304/', { method: 'POST', body: JSON.stringify({ args }) });
  const [status, out, err] = (await r.json()) as [number, string, string];
  expect(status, err).toBe(0);
  return out;
}

export const mails = async () => (await (await fetch('http://127.0.0.1:4302/')).json()) as string[];

/** Does something risky, and confirms the master password if the server asks (it doesn't for the
 * first five minutes after signing in). */
export async function sure(page: Page, next: string, pass = PASS) {
  await page.locator(`#sure, ${next}`).first().waitFor();
  if (!(await page.locator('#sure').isVisible())) return;
  await page.locator('#surePass').fill(pass);
  await page.locator('#sureGo').click();
  await page.locator(next).first().waitFor();
}
