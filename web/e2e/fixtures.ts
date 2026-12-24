import { test as base, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const MOCK_SDK = readFileSync(resolve(process.cwd(), 'dev/__pw/sdk/v1/patchwork.js'), 'utf8');

/** Opens the app with the dev mock SDK in the given mode (`framed`, `off`, `direct-signedout`…). */
export async function openApp(page: Page, query = '?pw=framed', hash = '') {
  await page.route('**/__pw/sdk/v1/patchwork.js', (route) =>
    route.fulfill({ contentType: 'text/javascript', body: MOCK_SDK }),
  );
  await page.goto(`./${query}${hash}`);
  await page.locator('#dock, #lock, #pickup').first().waitFor();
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
