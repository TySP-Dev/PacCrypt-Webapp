import { test as base, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const MOCK_SDK = readFileSync(resolve(process.cwd(), 'dev/__pw/sdk/v1/patchwork.js'), 'utf8');

export const PASS = 'orbit pickle lantern velvet 42';

/**
 * Opens the app with the dev mock SDK in the given mode (`framed`, `off`, `direct-signedout`…).
 * By default it also creates a profile and lands in the app; pass `{ profile: false }` to stop
 * at the lock screen. Argon2 memory is turned down (16 MiB) so tests stay quick.
 */
export async function openApp(page: Page, query = '?pw=framed', hash = '', opts: { profile?: boolean } = {}) {
  await page.route('**/__pw/sdk/v1/patchwork.js', (route) =>
    route.fulfill({ contentType: 'text/javascript', body: MOCK_SDK }),
  );
  const q = `${query}${query.includes('?') ? '&' : '?'}set.argon2MemoryMiB=16`;
  await page.goto(`./${q}${hash}`);
  await page.locator('#dock, #lock, #pickup').first().waitFor();
  if (opts.profile !== false && (await page.locator('#vCreate').isVisible())) await createProfile(page);
}

/** Fills in the create-profile view and confirms the recovery code. Returns the code. */
export async function createProfile(page: Page, pass = PASS): Promise<string> {
  await page.locator('#newPass').fill(pass);
  await page.locator('#newPass2').fill(pass);
  await page.locator('#passStrength', { hasText: 'bits' }).waitFor();
  await page.locator('#createBtn').click();
  await page.locator('#recCode').waitFor({ timeout: 30_000 });
  const code = ((await page.locator('#recCode code').allTextContents()) as string[]).join('-');
  await page.locator('#recConfirm').fill(code.slice(-4));
  await page.locator('#recDone').click();
  await page.locator('#dock').waitFor();
  return code;
}

/** Text of a ScrambleText output once its animation has settled. */
export async function settledText(page: Page, selector: string): Promise<string> {
  await page.locator(`${selector}[data-done]`).waitFor();
  return (await page.locator(selector).textContent()) ?? '';
}

/** Opens a tab from the dock (bottom bar on phones). */
export async function openTab(page: Page, tab: 'home' | 'vault' | 'share' | 'tools' | 'me') {
  await page.locator(`#dock [data-tab="${tab}"]`).click();
  await page.locator(`#s-${tab}`).waitFor();
}

export const test = base;
export { expect } from '@playwright/test';
