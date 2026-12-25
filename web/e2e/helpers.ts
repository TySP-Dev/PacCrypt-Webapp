import type { Browser, Locator, Page } from '@playwright/test';
import { expect, openTab } from './fixtures';

export const SAVES = 'pwmock:saves:pixelfox';
export type Slots = Record<string, { data: Record<string, unknown>; bytes: number; updatedAt: string }>;

/** Holds a "press and hold" button until its progress fill has run to the end. */
export async function hold(page: Page, target: Locator) {
  await target.scrollIntoViewIfNeeded();
  await target.hover();
  const button = await target.elementHandle();
  const filling = (want: boolean) =>
    expect
      .poll(() => button!.evaluate((b) => b.isConnected && (b as HTMLElement).style.backgroundImage !== ''), {
        timeout: 20_000,
        intervals: [50],
      })
      .toBe(want);
  await page.mouse.down();
  await filling(true);
  await filling(false);
  await page.mouse.up();
}

/** Waits until every edit has been sealed and written. */
export async function synced(page: Page) {
  await expect(page.locator('#syncChip')).toHaveAttribute('data-status', 'Synced', { timeout: 15_000 });
}

/** Locks, which also writes anything still pending. */
export async function lock(page: Page) {
  await page.locator('#lockBtn').click();
  await expect(page.locator('#lock')).toBeVisible();
}

export async function unlock(page: Page, pass: string) {
  await page.locator('#pass').fill(pass);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#dock')).toBeVisible();
}

export async function pane(page: Page, name: 'codes' | 'logins' | 'wifi' | 'notes' | 'keys') {
  await openTab(page, 'vault');
  await page.locator(`#vseg [data-pane="${name}"]`).click();
}

export async function addTotp(page: Page, secret: string, issuer: string, label: string) {
  await pane(page, 'codes');
  await page.getByRole('button', { name: 'Enter secret' }).click();
  await page.locator('#totpSecret').fill(secret);
  await page.locator('#totpIssuer').fill(issuer);
  await page.locator('#totpLabel').fill(label);
  await page.locator('#totpAdd').click();
  await expect(page.locator('#totp .acct', { hasText: issuer })).toBeVisible();
}

export async function addLogin(page: Page, name: string, user: string, password: string) {
  await pane(page, 'logins');
  await page
    .locator('#loginNew')
    .or(page.locator('#s-vault').getByRole('button', { name: '+ Add a login' }))
    .click();
  await page.locator('#loginName').fill(name);
  await page.locator('#loginUser').fill(user);
  await page.locator('#loginPass').fill(password);
  await page.locator('#loginSave').click();
  await expect(page.locator('#logins li', { hasText: name })).toBeVisible();
}

export async function addNote(page: Page, title: string, body: string) {
  await pane(page, 'notes');
  await page
    .locator('#noteNew')
    .or(page.locator('#s-vault').getByRole('button', { name: '+ Write a note' }))
    .click();
  await page.locator('#noteTitle').fill(title);
  await page.locator('#noteBody').fill(body);
  await page.locator('#noteSave').click();
  await expect(page.locator('#notes .note', { hasText: title })).toBeVisible();
}

/** Sets up the PacShare form through its Settings panel, and closes the panel again. */
export async function shareSettings(
  page: Page,
  o: { kind?: 'File' | 'Text'; release?: boolean; totp?: boolean },
) {
  await page.locator('#psSettingsBtn').click();
  const panel = page.locator('#psSettings');
  if (o.kind) await panel.getByRole('radio', { name: o.kind }).click();
  // The checkbox itself is invisible: its label is what a player presses.
  for (const [id, want] of [
    ['#psRelease', o.release],
    ['#psTotp', o.totp],
  ] as const)
    if (want !== undefined && (await panel.locator(id).isChecked()) !== want)
      await panel.locator(`label:has(${id})`).click();
  await page.locator('#psSettingsBtn').click();
  await expect(panel).toHaveCount(0);
}

export async function addWifi(page: Page, name: string, password: string) {
  await pane(page, 'wifi');
  await page
    .locator('#wifiNew')
    .or(page.locator('#s-vault').getByRole('button', { name: '+ Add a network' }))
    .click();
  await page.locator('#wifiName').fill(name);
  await page.locator('#wifiPass').fill(password);
  await page.locator('#wifiSave').click();
  await expect(page.locator('#wifi li', { hasText: name })).toBeVisible();
}

/** Chooses files through the system picker that `target` opens. */
export async function chooseFiles(
  page: Page,
  target: string,
  files: { name: string; mimeType: string; buffer: Buffer }[],
) {
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.locator(target).click()]);
  await chooser.setFiles(files);
}

/** Makes a text share and returns its link fragment (`#ps1.…`). */
export async function textShare(page: Page, text: string, opts: { release?: boolean; note?: string } = {}) {
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text', release: opts.release });
  await page.locator('#psText').fill(text);
  await page.locator('#psPickup').fill('pickup-pass-1');
  await page.locator('#psEnc').fill('encrypt-pass-22');
  if (opts.note) await page.getByLabel('Note for the recipient').fill(opts.note);
  await page.locator('#psBuild').click();
  const link = (await page.locator('#psLink').textContent())!;
  return link.slice(link.indexOf('#'));
}

export const readSlots = (page: Page, key = SAVES) =>
  page.evaluate((k) => JSON.parse(localStorage.getItem(k) ?? '{}') as Slots, key);

/** A new browser ("another device") whose cloud saves are `slots`. */
export async function deviceWith(browser: Browser, slots: Slots, key = SAVES) {
  const page = await (await browser.newContext()).newPage();
  await page.addInitScript(
    ([k, s]) => {
      if (!localStorage.getItem(k!)) localStorage.setItem(k!, s!);
    },
    [key, JSON.stringify(slots)],
  );
  return page;
}

/** Everything this browser has stored, as one string: localStorage, sessionStorage, IndexedDB, cookies. */
export function dumpStorage(page: Page) {
  return page.evaluate(async () => {
    const out: unknown[] = [Object.entries(localStorage), Object.entries(sessionStorage), document.cookie];
    for (const { name } of await indexedDB.databases()) {
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const r = indexedDB.open(name!);
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      });
      for (const store of Array.from(db.objectStoreNames)) {
        const rows = await new Promise<unknown[]>((res, rej) => {
          const r = db.transaction(store).objectStore(store).getAll();
          r.onsuccess = () => res(r.result);
          r.onerror = () => rej(r.error);
        });
        out.push(
          rows.map((v) =>
            JSON.stringify(v, (_k, x) =>
              x instanceof ArrayBuffer || ArrayBuffer.isView(x)
                ? new TextDecoder().decode(x as ArrayBuffer)
                : x,
            ),
          ),
        );
      }
      db.close();
    }
    return JSON.stringify(out);
  });
}

/** Collects uncaught errors and console errors. */
export function watchErrors(page: Page) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(`uncaught: ${e.message}`));
  page.on('console', (m) => m.type() === 'error' && errors.push(`console: ${m.text()}`));
  return errors;
}
