import { test, expect, openApp, openTab, PASS } from './fixtures';
import {
  addLogin,
  addTotp,
  addWifi,
  dumpStorage,
  lock,
  pane,
  shareSettings,
  synced,
  unlock,
  watchErrors,
} from './helpers';
import { totp } from './totp';
import type { Browser, BrowserContext, Page } from '@playwright/test';

const SECRET = 'JBSWY3DPEHPK3PXP';
const CONV = 'pwmock:chat:dm:ghostbyte+pixelfox';
const clipboard = (page: Page) => page.evaluate(() => navigator.clipboard.readText());

/** Pixel Fox and Ghost Byte, each with the other's chat key. */
async function twoPlayers(browser: Browser): Promise<[BrowserContext, Page, Page]> {
  const ctx = await browser.newContext();
  const a = await ctx.newPage();
  const b = await ctx.newPage();
  await openApp(a, '?pw=framed&as=pixelfox');
  await openApp(b, '?pw=framed&as=ghostbyte');
  await openTab(a, 'share');
  await a.locator('[data-friend="ghostbyte"]').click();
  await openTab(b, 'share');
  await b.locator('[data-friend="pixelfox"]').click();
  await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');
  await expect(b.locator('[data-friend="pixelfox"]')).toContainText('key pinned');
  return [ctx, a, b];
}

async function shareInChat(page: Page, name: string) {
  await page.getByRole('button', { name: `Share ${name}`, exact: true }).click();
  const panel = page.locator('[data-share-item]');
  await expect(panel.locator('[data-friend="cherrybit"]')).toBeDisabled();
  await expect(panel).toContainText('no PacCrypt key yet');
  await panel.locator('[data-friend="ghostbyte"]').click();
  await panel.locator('[data-share-send]').click();
  await expect(panel).toHaveCount(0, { timeout: 30_000 });
}

/** Attaches a vault entry to the PacShare form, sets both passwords and returns the link's fragment. */
async function shareByLink(page: Page, name: string, minutes?: number) {
  await page.getByRole('button', { name: `Share ${name}`, exact: true }).click();
  const panel = page.locator('[data-share-item]');
  await panel.getByRole('radio', { name: /PacShare/ }).click();
  if (minutes) {
    await panel.getByRole('radio', { name: 'Custom' }).click();
    await panel.locator('#shareMinutes').fill(String(minutes));
  }
  await panel.locator('[data-share-link]').click();
  await expect(page.locator('#psEntry')).toHaveText(name);
  await page.locator('#psPickup').fill('pickup-pass-1');
  await page.locator('#psEnc').fill('encrypt-pass-22');
  if (!minutes) await shareSettings(page, { release: false });
  await page.locator('#psBuild').click();
  const link = (await page.locator('#psLink').textContent())!;
  return link.slice(link.indexOf('#'));
}

async function openLink(page: Page, query: string, fragment: string) {
  await openApp(page, query, fragment, { profile: false });
  await enterPasswords(page);
}
async function enterPasswords(page: Page) {
  await page.locator('#pkPickup').fill('pickup-pass-1');
  await page.locator('#pkOpen').click();
  await page.locator('#pkEnc').fill('encrypt-pass-22');
  await page.locator('#pkDecrypt').click();
}

test('PacShare settings: all in one panel, remembered after a lock, with no password in them', async ({
  page,
}) => {
  await openApp(page);
  await openTab(page, 'share');
  await expect(page.locator('#psSummary')).toHaveText('File · Release code on · Expires in 7 days');
  await expect(page.locator('#pacshare').getByRole('checkbox')).toHaveCount(0);
  await expect(page.locator('#pacshare').getByRole('slider')).toHaveCount(0);
  await page.locator('#psSummary').click(); // the summary opens the panel too
  const panel = page.locator('#psSettings');
  await panel.getByRole('radio', { name: 'Text' }).click();
  await panel.locator('label:has(#psRelease)').click();
  await panel.locator('label:has(#psTotp)').click();
  await panel.getByRole('radio', { name: '30d' }).click();
  await panel.getByRole('slider').fill('33');
  const summary = 'Text · Release code off · Authenticator code on · Expires in 30 days';
  await expect(page.locator('#psSummary')).toHaveText(summary);
  await page.locator('#psPickupGen').click();
  await expect(page.locator('#psPickup')).toHaveValue(/^.{33}$/);
  // Make sure a change was saved before locking: the write starts a moment after the click.
  await page.waitForTimeout(600);
  await synced(page);
  await lock(page);
  await unlock(page, PASS);
  await openTab(page, 'share');
  await expect(page.locator('#psSummary')).toHaveText(summary);
  await expect(page.locator('#psText')).toBeVisible();
  await expect(page.locator('#psPickup')).toHaveValue('');
});

test('a finished share: everything to hand over, in order, and the form is back afterwards', async ({
  page,
  context,
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text' });
  await page.locator('#psText').fill('hello');
  await page.locator('#psPickupGen').click();
  await expect(page.locator('#psPickup')).toHaveValue(/^.{20}$/);
  const pickup = await page.locator('#psPickup').inputValue();
  await page.locator('#psEnc').fill('encrypt-pass-22');
  await page.locator('#psBuild').click();
  const made = page.locator('#psMade');
  await expect(made).toContainText('needs a release code');
  await expect(page.locator('#ps-send')).toHaveCount(0);
  // Only the generated one is offered: the typed one is known already.
  await expect(made.getByRole('button', { name: 'Copy encryption password' })).toHaveCount(0);
  await expect(made).not.toContainText(pickup);
  await made.getByRole('button', { name: 'Show pickup password' }).click();
  await expect(made).toContainText(pickup);
  await made.getByRole('button', { name: 'Copy link' }).click();
  await expect.poll(() => clipboard(page)).toContain('#ps1.');
  await made.getByRole('button', { name: 'Copy release code' }).click();
  await expect.poll(() => clipboard(page)).toMatch(/^[0-9A-Z]{5}-[0-9A-Z]{5}$/);
  // The code can be drawn dark on light for older cameras.
  const qr = made.locator('.qr button');
  await expect(qr).toHaveAttribute('aria-pressed', 'false');
  await qr.click();
  await expect(qr).toHaveAttribute('aria-pressed', 'true');
  await page.locator('#psAgain').click();
  await expect(made).toHaveCount(0);
  await expect(page.locator('#psText')).toHaveValue('');
  await expect(page.locator('#psPickup')).toHaveValue('');
});

test('Wi-Fi: add, edit, search, show a QR code, and no password on an open network', async ({
  page,
  context,
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await pane(page, 'wifi');
  await page.getByRole('button', { name: '+ Add a network' }).click();
  await page.locator('#wifiSave').click();
  await expect(page.locator('#wifiForm')).toContainText('Type the network name');
  await page.locator('#wifiName').fill('ééééééééééééééééé'); // 17 letters, 34 bytes
  await page.locator('#wifiSave').click();
  await expect(page.locator('#wifiForm')).toContainText('too long');
  await page.locator('#wifiName').fill('Arcade Lounge');
  await page.locator('#wifiSave').click();
  await expect(page.locator('#wifiForm')).toContainText('Type the Wi-Fi password');
  await page.locator('#wifiPassGen').click();
  await expect(page.locator('#wifiPass')).toHaveValue(/^.{20}$/);
  await page.locator('#wifiPass').fill('insert-coin');
  await page.locator('label:has(#wifiHidden)').click();
  await page.locator('#wifiSave').click();
  const row = page.locator('#wifi li');
  await expect(row).toContainText('hidden network');
  await expect(row).not.toContainText('insert-coin');
  await row.getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(() => clipboard(page)).toBe('insert-coin');
  await row.getByRole('button', { name: /^QR code/ }).click();
  await expect(row.locator('.qr svg')).toBeVisible();
  await expect(row).toContainText('Anyone who scans it gets the password');

  // Editing keeps the password unless a new one is typed.
  await row.getByRole('button', { name: /^Edit/ }).click();
  await expect(page.locator('#wifiPass')).toHaveValue('');
  await page.locator('#wifiName').fill('Arcade Upstairs');
  await page.locator('#wifiSave').click();
  await row.getByRole('button', { name: 'Show password' }).click();
  await expect(row.locator('[data-pw]')).toHaveText('insert-coin');

  await page.locator('#vaultSearch').fill('upstairs');
  await expect(page.locator('#vaultResults [data-group="Wi-Fi"]')).toBeVisible();
  await page.locator('#vaultSearch').fill('insert-coin');
  await expect(page.locator('#vaultResults')).toContainText('Nothing found');
  await page.locator('#vaultSearch').fill('');

  await row.getByRole('button', { name: /^Edit/ }).click();
  await page.getByRole('radio', { name: 'No password' }).click();
  await expect(page.locator('#wifiPass')).toHaveCount(0);
  await page.locator('#wifiSave').click();
  await expect(row.getByRole('button', { name: 'Copy password' })).toHaveCount(0);
  await row.getByRole('button', { name: /^QR code/ }).click();
  await expect(row.locator('.qr svg')).toBeVisible();
  await synced(page);
  expect(await dumpStorage(page)).not.toContain('insert-coin');
});

test('a login and a Wi-Fi network shared in chat: seen, copied and saved by the friend', async ({
  browser,
}) => {
  test.slow();
  const [ctx, a, b] = await twoPlayers(browser);
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write']);
  const errors = watchErrors(b);
  await addLogin(a, '<img src=x onerror=alert(1)>', 'fox', 'hunter2-hunter2');
  await shareInChat(a, '<img src=x onerror=alert(1)>');
  await addWifi(a, 'Arcade Lounge', 'insert-coin');
  await shareInChat(a, 'Arcade Lounge');

  // Patchwork only carried ciphertext.
  const raw = await a.evaluate((k) => localStorage.getItem(k)!, CONV);
  for (const word of ['hunter2', 'insert-coin', 'Arcade Lounge']) expect(raw).not.toContain(word);

  await b.bringToFront();
  const login = b.locator('#bubbles [data-item="login"]');
  await expect(login).toContainText('<img src=x onerror=alert(1)>', { timeout: 30_000 });
  await expect(b.locator('#bubbles img')).toHaveCount(0);
  await expect(login).not.toContainText('hunter2');
  await login.getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(() => clipboard(b)).toBe('hunter2-hunter2');
  const wifi = b.locator('#bubbles [data-item="wifi"]');
  await expect(wifi).toBeVisible({ timeout: 30_000 });
  await wifi.getByRole('button', { name: 'QR code' }).click();
  await expect(wifi.locator('.qr svg')).toBeVisible();
  for (const card of [login, wifi]) {
    await card.locator('[data-save-item]').click();
    await expect(card.locator('[data-save-item]')).toHaveText('Saved to your vault');
    await expect(card.locator('[data-save-item]')).toBeDisabled();
  }
  // The sender sees what was sent and has nothing to save.
  await openTab(a, 'share');
  await expect(a.locator('#bubbles .bub.out [data-item]')).toHaveCount(2);
  await expect(a.locator('#bubbles [data-save-item]')).toHaveCount(0);

  await pane(b, 'wifi');
  await b.locator('#wifi li').getByRole('button', { name: 'Show password' }).click();
  await expect(b.locator('#wifi li [data-pw]')).toHaveText('insert-coin');
  await pane(b, 'logins');
  await expect(b.locator('#logins li')).toHaveCount(1);
  await b.locator('#logins li').getByRole('button', { name: 'Show password' }).click();
  await expect(b.locator('#logins li [data-pw]')).toHaveText('hunter2-hunter2');
  expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
  await ctx.close();
});

test('a login shared by PacShare: view and copy signed out, save to a vault when unlocked', async ({
  page,
  browser,
}) => {
  test.slow();
  await openApp(page);
  await addLogin(page, 'itch.io', 'fox', 'hunter2-hunter2');
  const fragment = await shareByLink(page, 'itch.io');
  expect(await dumpStorage(page)).not.toContain('hunter2');

  const guest = await browser.newPage();
  await openApp(guest, '?pw=direct-signedout', fragment, { profile: false });
  await guest.locator('#pkPickup').fill('pickup-pass-1');
  await guest.locator('#pkOpen').click();
  // The first password only says what kind of thing it is.
  await expect(guest.locator('#pkMeta')).toContainText('Login');
  await expect(guest.locator('#pkMeta')).not.toContainText('itch.io');
  await guest.locator('#pkEnc').fill('encrypt-pass-22');
  await guest.locator('#pkDecrypt').click();
  const card = guest.locator('[data-item="login"]');
  await expect(card).toContainText('fox');
  await card.getByRole('button', { name: 'Show password' }).click();
  await expect(card.locator('[data-pw]')).toHaveText('hunter2-hunter2');
  await expect(card.locator('[data-save-item]')).toHaveCount(0);

  // The same link, opened inside an unlocked profile.
  const other = await (await browser.newContext()).newPage();
  await openApp(other, '?pw=framed&as=ghostbyte');
  await openTab(other, 'share');
  await other.locator('#psOpenTab').click();
  await other.locator('#pkLink').fill(`https://example.test/${fragment}`);
  await other.locator('#pkLink').press('Enter');
  await enterPasswords(other);
  await other.locator('[data-save-item]').click();
  await expect(other.locator('[data-save-item]')).toHaveText('Saved to your vault');
  await pane(other, 'logins');
  await expect(other.locator('#logins li')).toContainText('itch.io');
});

test('a 2FA code in chat: live and right, no secret sent, gone when its time is up', async ({ browser }) => {
  test.slow();
  const [ctx, a, b] = await twoPlayers(browser);
  await addTotp(a, SECRET, 'GitHub', 'pixelfox');
  await a.getByRole('button', { name: 'Share GitHub', exact: true }).click();
  const panel = a.locator('[data-share-item]');
  await panel.getByRole('radio', { name: 'Custom' }).click();
  await panel.locator('[data-friend="ghostbyte"]').click();
  for (const [bad, ok] of [
    ['', false],
    ['0', false],
    ['241', false],
    ['240', true],
    ['6', true],
  ] as const) {
    await panel.locator('#shareMinutes').fill(bad);
    if (ok) await expect(panel.locator('[data-share-send]')).toBeEnabled();
    else await expect(panel.locator('[data-share-send]')).toBeDisabled();
  }
  await panel.locator('[data-share-send]').click();
  await expect(panel).toHaveCount(0, { timeout: 30_000 });

  await b.bringToFront();
  const card = b.locator('#bubbles [data-item="code"]');
  await expect(card.locator('[data-ends]')).toHaveText(/^Ends in 0[56]:\d\d$/, { timeout: 30_000 });
  await expect(async () => {
    const shown = (await card.locator('[data-live-code]').textContent())!.replace(/\s/g, '');
    const now = Date.now() / 1000;
    expect([totp(SECRET, now), totp(SECRET, now - 2)]).toContain(shown);
  }).toPass();
  await expect(card.locator('[data-save-item]')).toHaveCount(0);
  await expect(b.locator('#bubbles .bub.in').getByRole('button', { name: 'Keep' })).toHaveCount(0);
  expect(await dumpStorage(b)).not.toContain(SECRET);

  // Its time runs out.
  await b.evaluate(() => {
    const real = Date.now;
    Date.now = () => real() + 7 * 60_000;
  });
  await expect(card.locator('[data-over]')).toContainText('expired');
  await expect(card.locator('[data-live-code]')).toHaveCount(0);
  await ctx.close();
});

test('a login with its 2FA code in one chat message: the code ends, the login stays', async ({ browser }) => {
  test.slow();
  const [ctx, a, b] = await twoPlayers(browser);
  await addLogin(a, 'GitHub', 'pixelfox', 'hunter2-hunter2');
  // Without a saved code there is nothing to offer.
  await a.getByRole('button', { name: 'Share GitHub', exact: true }).click();
  await expect(a.locator('#shareCode')).toHaveCount(0);
  await a.locator('[data-share-item]').getByRole('button', { name: 'Cancel' }).click();
  await addTotp(a, 'GEZDGNBVGY3TQOJQ', 'Mail', 'pixelfox');
  await addTotp(a, SECRET, 'GitHub', 'pixelfox');
  await pane(a, 'logins');
  await a.getByRole('button', { name: 'Share GitHub', exact: true }).click();
  const panel = a.locator('[data-share-item]');
  // Off unless asked for, and then the code that belongs to this login is chosen.
  await expect(panel.locator('#shareCode')).not.toBeChecked();
  await expect(panel.getByRole('radio', { name: '15 min' })).toHaveCount(0);
  await panel.locator('label:has(#shareCode)').click();
  await expect(panel.locator('#shareCodeId [data-code]')).toHaveCount(1);
  await expect(panel.locator('[data-code="GitHub"]')).toContainText('matches login');
  // Another one can be chosen, and the match is still first in the list.
  await panel.getByRole('button', { name: 'Change' }).click();
  await expect(panel.locator('#shareCodeId [data-code]').first()).toHaveAttribute('data-code', 'GitHub');
  await panel.locator('[data-code="Mail"] .pick').click();
  await expect(panel.locator('#shareCodeId [data-code]')).toHaveCount(1);
  await panel.getByRole('button', { name: 'Change' }).click();
  await panel.locator('[data-code="GitHub"] .pick').click();
  await expect(panel.locator('[data-code="GitHub"] .pick')).toHaveAttribute('aria-pressed', 'true');
  await panel.getByRole('radio', { name: 'Custom' }).click();
  await panel.locator('#shareMinutes').fill('6');
  await panel.locator('[data-friend="ghostbyte"]').click();
  await panel.locator('[data-share-send]').click();
  await expect(panel).toHaveCount(0, { timeout: 30_000 });

  await b.bringToFront();
  const card = b.locator('#bubbles [data-item="login"]');
  await expect(card.locator('[data-ends]')).toHaveText(/^Ends in 0[56]:\d\d$/, { timeout: 30_000 });
  await expect(b.locator('#bubbles [data-item]')).toHaveCount(1);
  await expect(async () => {
    const shown = (await card.locator('[data-live-code]').textContent())!.replace(/\s/g, '');
    const now = Date.now() / 1000;
    expect([totp(SECRET, now), totp(SECRET, now - 2)]).toContain(shown);
  }).toPass();
  expect(await dumpStorage(b)).not.toContain(SECRET);

  await b.evaluate(() => {
    const real = Date.now;
    Date.now = () => real() + 7 * 60_000;
  });
  await expect(card.locator('[data-over]')).toContainText('expired');
  await expect(card.locator('[data-live-code]')).toHaveCount(0);
  // The login still works, and saving it brings no code along.
  await card.getByRole('button', { name: 'Show password' }).click();
  await expect(card.locator('[data-pw]')).toHaveText('hunter2-hunter2');
  await card.locator('[data-save-item]').click();
  await expect(card.locator('[data-save-item]')).toHaveText('Saved to your vault');
  await pane(b, 'logins');
  await expect(b.locator('#logins li')).toContainText('GitHub');
  await pane(b, 'codes');
  await expect(b.locator('#totp .acct')).toHaveCount(0);
  await ctx.close();
});

test('many 2FA codes: search, a list of one height, and cards of one size', async ({ page }) => {
  test.slow();
  await openApp(page);
  for (const n of ['Mail', 'Work', 'Forum', 'Cloud', 'Bank', 'Games'])
    await addTotp(page, SECRET, n, `${n}-fox`);
  await addLogin(page, 'Work', 'fox', 'hunter2-hunter2');
  await page.getByRole('button', { name: 'Share Work', exact: true }).click();
  await page.locator('label:has(#shareCode)').click();
  const box = page.locator('#shareCodeId');
  await expect(page.locator('#codeSearch')).toHaveCount(0);
  await box.getByRole('button', { name: 'Change' }).click();
  await expect(box.locator('[data-code]')).toHaveCount(6);
  const sizes = () =>
    box.evaluate((e) => ({
      all: Math.round(e.getBoundingClientRect().height),
      cards: [...new Set([...e.querySelectorAll('.friend')].map((c) => c.getBoundingClientRect().height))],
      sideways: [...e.querySelectorAll('*')].some(
        (c) => c.scrollWidth > c.clientWidth + 1 && c.matches('.friendlist'),
      ),
    }));
  const full = await sizes();
  expect(full).toEqual({ all: full.all, cards: [52], sideways: false });
  expect(full.all).toBeLessThan(360);
  // By username, with one card left: nothing moves and the card doesn't grow.
  await page.locator('#codeSearch').fill('BANK-f');
  await expect(box.locator('[data-code]')).toHaveCount(1);
  expect(await sizes()).toEqual(full);
  await page.locator('#codeSearch').fill('nothing');
  await expect(box).toContainText('No 2FA codes match your search.');
  expect((await sizes()).all).toBe(full.all);
  await page.locator('#codeSearch').fill('cloud');
  await page.locator('#codeSearch').press('Enter');
  await expect(box.locator('[data-code]')).toHaveCount(1);
  await expect(box.locator('[data-code="Cloud"] .pick')).toHaveAttribute('aria-pressed', 'true');
  // Opening the list again starts with an empty search.
  await box.getByRole('button', { name: 'Change' }).click();
  await expect(box.locator('[data-code]')).toHaveCount(6);
});

test('a login with its 2FA code in one link', async ({ page, browser }) => {
  test.slow();
  await openApp(page);
  await addTotp(page, SECRET, 'Work', 'pixelfox');
  await addLogin(page, 'itch.io', 'fox', 'hunter2-hunter2');
  await page.getByRole('button', { name: 'Share itch.io', exact: true }).click();
  const panel = page.locator('[data-share-item]');
  await panel.getByRole('radio', { name: /PacShare/ }).click();
  await panel.locator('label:has(#shareCode)').click();
  // Nothing matches this login, so the player has to say which one.
  await expect(panel.locator('[data-share-link]')).toBeDisabled();
  await panel.locator('[data-code="Work"] .pick').click();
  await panel.getByRole('radio', { name: 'Custom' }).click();
  await panel.locator('#shareMinutes').fill('480');
  await panel.locator('[data-share-link]').click();
  // The code ends early. The share lasts as long as the settings say, release code included.
  await expect(page.locator('#psSummary')).toHaveText(
    'Login · Release code on · 2FA code for 8 hours · Expires in 7 days',
  );
  await shareSettings(page, { release: false });
  await page.locator('#psPickup').fill('pickup-pass-1');
  await page.locator('#psEnc').fill('encrypt-pass-22');
  await page.locator('#psBuild').click();
  await expect(page.locator('#psMade')).toContainText('2FA code: until');
  const link = (await page.locator('#psLink').textContent())!;
  const fragment = link.slice(link.indexOf('#'));

  const guest = await browser.newPage();
  await openLink(guest, '?pw=direct-signedout', fragment);
  const card = guest.locator('[data-item="login"]');
  await expect(card.locator('[data-ends]')).toHaveText(/^Ends in 7:59:\d\d$/);
  await expect(async () => {
    const shown = (await card.locator('[data-live-code]').textContent())!.replace(/\s/g, '');
    const now = Date.now() / 1000;
    expect([totp(SECRET, now), totp(SECRET, now - 2)]).toContain(shown);
  }).toPass();
  await expect(card.locator('[data-save-item]')).toHaveCount(0);

  // A day later the login still opens, and the code says it is over.
  const late = await browser.newPage();
  await late.addInitScript(() => {
    const real = Date.now;
    Date.now = () => real() + 24 * 3_600_000;
  });
  await openLink(late, '?pw=direct-signedout', fragment);
  await expect(late.locator('[data-over]')).toBeVisible();
  await late.locator('[data-item="login"]').getByRole('button', { name: 'Show password' }).click();
  await expect(late.locator('[data-pw]')).toHaveText('hunter2-hunter2');
});

test('a 2FA code by link: behind both passwords, refreshes, and ends', async ({ page, browser }) => {
  test.slow();
  await openApp(page);
  await addTotp(page, SECRET, 'GitHub', 'pixelfox');
  const fragment = await shareByLink(page, 'GitHub', 480);
  await expect(page.locator('#psMade')).toContainText('Until ');
  // No release code unless it was asked for: the code would run out while they wait for it.
  await expect(page.locator('#psMade')).not.toContainText('needs a release code');
  await expect(page.locator('#psMade').getByRole('button', { name: 'Copy release code' })).toHaveCount(0);

  const guest = await browser.newPage();
  await openLink(guest, '?pw=direct-signedout', fragment);
  const card = guest.locator('[data-item="code"]');
  await expect(card.locator('[data-ends]')).toHaveText(/^Ends in 7:59:\d\d$/);
  const at = async (shift: number) => {
    await guest.evaluate((ms) => {
      const w = window as unknown as { realNow?: () => number };
      const real = (w.realNow ??= Date.now);
      Date.now = () => real() + ms;
    }, shift);
    await expect(async () => {
      const shown = (await card.locator('[data-live-code]').textContent())!.replace(/\s/g, '');
      const now = (Date.now() + shift) / 1000;
      expect([totp(SECRET, now), totp(SECRET, now - 2)]).toContain(shown);
    }).toPass({ timeout: 10_000 });
  };
  await at(0);
  await at(90_000);
  await at(5 * 3_600_000);
  await guest.evaluate(() => {
    const real = Date.now;
    Date.now = () => real() + 3 * 3_600_000;
  });
  await expect(card.locator('[data-over]')).toBeVisible();

  // Opened again after the end, the share itself says so.
  const late = await browser.newPage();
  await late.addInitScript(() => {
    const real = Date.now;
    Date.now = () => real() + 9 * 3_600_000;
  });
  await openApp(late, '?pw=direct-signedout', fragment, { profile: false });
  await late.locator('#pkPickup').fill('pickup-pass-1');
  await late.locator('#pkOpen').click();
  await expect(late.locator('#pkErr')).toContainText('expired');
});

test('the chat panel keeps its size, starts at the newest message and keeps your place', async ({
  browser,
}) => {
  test.slow();
  const [ctx, a, b] = await twoPlayers(browser);
  await b.bringToFront();
  const box = b.locator('#bubbles');
  const height = async () => Math.round((await box.boundingBox())!.height);
  const empty = await height();
  expect(empty).toBeGreaterThanOrEqual(280);
  // 200 lines are waiting in the chat; only the newest 50 load at first.
  await b.evaluate((k) => {
    const list = JSON.parse(localStorage.getItem(k)!) as { id: number; at: number; text: string }[];
    const last = list.at(-1)!;
    for (let i = 200; i > 0; i--) list.unshift({ ...last, id: i, at: 1e12 + i * 60_000, text: `old ${i}` });
    localStorage.setItem(k, JSON.stringify(list));
  }, CONV);
  await lock(b);
  await unlock(b, PASS);
  await openTab(b, 'share');
  await b.locator('[data-friend="pixelfox"]').click();
  await expect(b.locator('#bubbles .bub').last()).toContainText('old 200');
  await expect(b.locator('.day').first()).toBeVisible();
  expect(await height()).toBe(empty);
  const below = () => box.evaluate((e) => Math.round(e.scrollHeight - e.clientHeight - e.scrollTop));
  await expect.poll(below).toBeLessThanOrEqual(1);
  // Something growing just before a scroll event is not the player scrolling up.
  await box.evaluate((e) => {
    (e.querySelector('.msglist') as HTMLElement).style.paddingBottom = '90px';
    e.dispatchEvent(new Event('scroll'));
  });
  await expect.poll(below).toBeLessThanOrEqual(1);
  await box.evaluate((e) => ((e.querySelector('.msglist') as HTMLElement).style.paddingBottom = ''));
  await expect.poll(below).toBeLessThanOrEqual(1);

  // Older ones load above without moving what is being read.
  const first = await b.locator('#bubbles .bub').first().getAttribute('data-msg');
  await box.evaluate((e) => (e.scrollTop = 0));
  await expect(b.locator('.chatbox')).toHaveAttribute('data-down', 'true');
  const mark = b.locator(`#bubbles [data-msg="${first}"]`);
  const y = async () => (await mark.boundingBox())!.y;
  const was = await y();
  const count = await b.locator('#bubbles .bub').count();
  await b.locator('#chatOlder').evaluate((e) => (e as HTMLElement).click());
  await expect(b.locator('#bubbles .bub')).toHaveCount(count + 50);
  await expect.poll(async () => Math.abs((await y()) - was)).toBeLessThan(3);
  expect(await below()).toBeGreaterThan(500);

  // A new message doesn't pull the player down; the pill does.
  await box.evaluate((e) => e.scrollIntoView({ block: 'center' }));
  const pageY = await b.evaluate(() => scrollY);
  await a.locator('#compose').fill('are you there?');
  await a.locator('#chatSend').click();
  await expect(b.locator('#bubbles .bub.in', { hasText: 'are you there?' })).toHaveCount(1, {
    timeout: 20_000,
  });
  expect(await below()).toBeGreaterThan(500);
  await b.locator('#chatNew').click();
  await expect.poll(below).toBeLessThanOrEqual(1);
  await expect(b.locator('#chatNew')).toHaveCount(0);
  // At the end, the next one is followed, and the page itself never moved.
  await a.locator('#compose').fill('second');
  await a.locator('#chatSend').click();
  await expect(b.locator('#bubbles .bub.in', { hasText: 'second' })).toBeInViewport({ timeout: 20_000 });
  await expect.poll(below).toBeLessThanOrEqual(1);
  expect(await b.evaluate(() => scrollY)).toBe(pageY);
  expect(await height()).toBe(empty);
  await ctx.close();
});

test('the padlock in the profile card closes under the pointer or focus, and locks', async ({
  page,
  isMobile,
}) => {
  test.skip(isMobile, 'smaller screens have the lock button in the header');
  await openApp(page);
  const lockBtn = page.locator('#profileCard #lockBtn');
  await expect(lockBtn).toHaveAccessibleName('Lock now');
  await expect(page.locator('#profileCard')).not.toContainText('Unlocked');
  const icons = () =>
    lockBtn.locator('svg').evaluateAll((all) => all.map((s) => Number(getComputedStyle(s).opacity)));
  await page.mouse.move(5, 5);
  expect(await icons()).toEqual([1, 0]);
  await lockBtn.hover();
  await expect.poll(icons).toEqual([0, 1]);
  await page.mouse.move(5, 5);
  await expect.poll(icons).toEqual([1, 0]);
  await page.keyboard.press('Tab');
  for (let i = 0; i < 80 && !(await lockBtn.evaluate((e) => e === document.activeElement)); i++)
    await page.keyboard.press('Tab');
  await expect.poll(icons).toEqual([0, 1]);
  await page.keyboard.press('Enter');
  await expect(page.locator('#lock')).toBeVisible();
});
