import { test as base, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const MOCK_SDK = readFileSync(resolve(process.cwd(), 'dev/__pw/sdk/v1/patchwork.js'), 'utf8');

export const PASS = 'orbit pickle lantern velvet 42';

const SDK_URL = 'https://patchworklabs.app/sdk/v1/patchwork.js';

/** The app defaults an admin would set, from `set.<key>=<value>` in the query. */
function settingsFrom(q: string) {
  const out: Record<string, unknown> = {};
  for (const [k, v] of new URLSearchParams(q))
    if (k.startsWith('set.'))
      out[k.slice(4)] =
        v === 'true' ? true : v === 'false' ? false : /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : v;
  return out;
}

export const CONFIG = {
  version: 'test',
  signups: true,
  apiRequests: true,
  support: '',
  email: false,
  patchworkApp: 'paccrypt',
  share: { maxMb: 100, defaultHours: 168, maxHours: 720, maxDownloads: 0, email: false },
  settings: {},
};

/** Stands in for the parts of the outside world a page without a server needs. */
export async function mockWorld(page: Page, query = '') {
  await page.route(SDK_URL, (route) => route.fulfill({ contentType: 'text/javascript', body: MOCK_SDK }));
  await page.route('**/api/v1/config', (route) =>
    route.fulfill({ json: { ...CONFIG, settings: settingsFrom(query) } }),
  );
}

/**
 * Opens the app as a Patchwork player (`?pw=framed`), as a guest (`?pw=off`) or as a visitor who
 * hasn't chosen anything (`?pw=visitor`, which lands on the PacShare opener). By default it also
 * creates a profile and lands in the app; pass `{ profile: false }` to stop at the lock screen.
 * Argon2 memory is turned down (16 MiB) so tests stay quick.
 */
export async function openApp(page: Page, query = '?pw=framed', hash = '', opts: { profile?: boolean } = {}) {
  const q = `${query}${query.includes('?') ? '&' : '?'}set.argon2MemoryMiB=16`;
  await mockWorld(page, q);
  const mode = new URLSearchParams(q).get('pw');
  const use = mode === 'off' ? 'guest' : mode === 'visitor' ? null : 'patchwork';
  await page.addInitScript((u) => {
    if (u) localStorage.setItem('paccrypt:use', u);
    else localStorage.removeItem('paccrypt:use');
  }, use);
  await page.goto(`./${q}${hash}`);
  await page.locator('#dock, #lock, #pickup').first().waitFor();
  if (mode === 'visitor' && !hash) await page.locator('#startPickup').click();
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

/** The settings sections everyone has. API keys need a PacCrypt account. */
export const SETTINGS = ['account', 'general', 'security', 'data', 'privacy'] as const;
export const isSetting = (t: string): t is (typeof SETTINGS)[number] =>
  (SETTINGS as readonly string[]).includes(t);

/** Opens one section of the settings page, the way a phone does: through Me. */
export async function openSettings(
  page: Page,
  section: 'account' | 'general' | 'security' | 'data' | 'keys' | 'privacy',
) {
  await openTab(page, 'me');
  await page.locator(`#settingsCard [data-section="${section}"]`).click();
  await page.locator(`#set-tab-${section}[aria-selected="true"]`).waitFor();
}

export const test = base;
export { expect } from '@playwright/test';
