import { randomBytes } from 'node:crypto';
import { test, expect, openApp, openTab, PASS } from './fixtures';
import { addLogin, addNote, addTotp, dumpStorage, lock, pane, readSlots, synced, unlock } from './helpers';
import { totp } from './totp';
import type { Page } from '@playwright/test';

const SECRET = 'JBSWY3DPEHPK3PXP';
const CONV = 'pwmock:chat:dm:ghostbyte+pixelfox';
interface Line {
  id: number;
  from: { username: string; displayName: string } | null;
  text: string;
  at: number;
  held?: true;
  removed?: true;
}
const clipboard = (page: Page) => page.evaluate(() => navigator.clipboard.readText());

test('vault search looks through codes, logins, notes and keys from any tab', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await addTotp(page, SECRET, 'Orbit mail', 'pixelfox');
  await addLogin(page, 'Orbit forum', 'pixelfox', 'hidden-pass-77');
  await addLogin(page, 'Shop', 'fox', 'other-pass-88');
  await addNote(page, 'Router', 'orbit is the network name');
  await pane(page, 'keys');
  const search = page.locator('#vaultSearch');
  await search.fill('ORBIT');
  const results = page.locator('#vaultResults');
  await expect(results.getByRole('status')).toHaveText('3 found');
  await expect(results.locator('[data-group]')).toHaveText([/Codes · 1/, /Logins · 1/, /Notes · 1/]);
  await expect(page.locator('#vseg [aria-selected="true"]')).toHaveCount(0);
  await results.locator('.acct').click();
  await expect.poll(() => clipboard(page)).toMatch(/^\d{6}$/);
  await results.getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(() => clipboard(page)).toBe('hidden-pass-77');

  // Passwords are never searched.
  await search.fill('hidden-pass');
  await expect(results).toContainText('Nothing found');

  // A result opens in its own tab, ready to edit.
  await search.fill('orbit forum');
  await results.getByRole('button', { name: 'Edit Orbit forum' }).click();
  await expect(page.locator('#loginName')).toHaveValue('Orbit forum');
  await expect(page.locator('#vseg [data-pane="logins"]')).toHaveAttribute('aria-selected', 'true');
  await expect(search).toHaveValue('');
  await search.fill('network');
  await results.locator('.note').click();
  await expect(page.locator('#noteTitle')).toHaveValue('Router');

  // Picking a tab ends the search, and nothing opens by itself.
  await search.fill('orbit');
  await page.locator('#vseg [data-pane="logins"]').click();
  await expect(page.locator('#logins li')).toHaveCount(2);
  await expect(page.locator('#loginForm')).toHaveCount(0);
});

test('PacShare with two generated passwords opens with the copied ones', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await openTab(page, 'share');
  await page.getByRole('radio', { name: 'Text' }).click();
  await page.locator('#psText').fill('two good passwords');
  await expect(page.locator('#psPickupCopy')).toHaveCount(0);
  await page.locator('#psPickupGen').click();
  await expect(page.locator('#psPickup')).toHaveValue(/^.{20}$/);
  // The settings change the generated password and leave a typed one alone.
  await page.locator('#psEnc').fill('typed by me');
  await page.locator('#psEncOpts').click();
  await page.locator('#psGenPanel').getByRole('slider').fill('30');
  await expect(page.locator('#psPickup')).toHaveValue(/^.{30}$/);
  await expect(page.locator('#psEnc')).toHaveValue('typed by me');
  await page.locator('#psEncGen').click();
  await expect(page.locator('#psEnc')).toHaveValue(/^.{30}$/);
  const pickup = await page.locator('#psPickup').inputValue();
  const enc = await page.locator('#psEnc').inputValue();
  expect(pickup).not.toBe(enc);
  await page.locator('#psEncCopy').click();
  await expect.poll(() => clipboard(page)).toBe(enc);

  await page.locator('label:has(#psRelease)').click();
  await page.locator('#psBuild').click();
  await expect(page.locator('#psPickup')).toHaveValue('');
  await page.getByRole('button', { name: 'Copy pickup password' }).click();
  await expect.poll(() => clipboard(page)).toBe(pickup);
  await page.getByRole('button', { name: 'Copy encryption password' }).click();
  await expect.poll(() => clipboard(page)).toBe(enc);
  const link = (await page.locator('#psLink').textContent())!;
  for (const secret of [pickup, enc]) {
    expect(link).not.toContain(secret);
    expect(await dumpStorage(page)).not.toContain(JSON.stringify(secret).slice(1, -1));
  }
  await openTab(page, 'home');
  await openTab(page, 'share');
  await expect(page.locator('#psKept')).toHaveCount(0);

  await page.evaluate((h) => void (location.hash = h), link.slice(link.indexOf('#')));
  await page.locator('#pkPickup').fill(pickup);
  await page.locator('#pkOpen').click();
  await page.locator('#pkEnc').fill(enc);
  await page.locator('#pkDecrypt').click();
  await expect(page.locator('#pkText')).toHaveText('two good passwords');
});

test('PacShare: typed passwords are not offered again', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'share');
  await page.getByRole('radio', { name: 'Text' }).click();
  await page.locator('#psText').fill('typed');
  await page.locator('#psPickup').fill('pickup-pass-1');
  await page.locator('#psEnc').fill('encrypt-pass-22');
  await page.locator('#psBuild').click();
  await expect(page.locator('#psMade')).toBeVisible();
  await expect(page.locator('#psKept')).toHaveCount(0);
});

test('a one-off 2FA code is right, saved nowhere, and gone after a lock', async ({ page }) => {
  await openApp(page);
  await synced(page);
  const before = await readSlots(page);
  await openTab(page, 'tools');
  const secret = page.locator('#quickSecret');
  const shown = async () => (await page.locator('#quickCode').textContent())!.replace(/\s/g, '');
  const near = (digits: number, alg = 'sha1') =>
    [-30, 0, 30].map((d) => totp(SECRET, Date.now() / 1000 + d, digits, 30, alg));

  await secret.fill('not a secret!!');
  await page.locator('#quickStart').click();
  await expect(page.locator('#t-code').getByRole('alert')).not.toBeEmpty();
  await expect(secret).toHaveValue('');

  await secret.fill('jbsw y3dp ehpk 3pxp');
  await secret.press('Enter');
  await expect(page.locator('#quickCode')).toHaveText(/^\d{3} \d{3}$/);
  expect(near(6)).toContain(await shown());
  await expect(page.locator('#t-code').getByRole('alert')).toHaveCount(0);
  await page.locator('#quickClear').click();

  await secret.fill(`otpauth://totp/Jam:fox?secret=${SECRET}&digits=8&algorithm=SHA256&issuer=Jam`);
  await page.locator('#quickStart').click();
  await expect(page.locator('#quickCode')).toHaveText(/^\d{4} \d{4}$/);
  expect(near(8, 'sha256')).toContain(await shown());
  await expect(page.locator('#t-code')).toContainText('Jam');

  await page.waitForTimeout(1500);
  expect(await readSlots(page)).toEqual(before);
  expect(await dumpStorage(page)).not.toContain(SECRET);

  await openTab(page, 'home');
  await openTab(page, 'tools');
  await expect(page.locator('#quickCode')).toHaveCount(0);
  await secret.fill(SECRET);
  await page.locator('#quickStart').click();
  await expect(page.locator('#quickCode')).toBeVisible();
  await lock(page);
  await unlock(page, PASS);
  await openTab(page, 'tools');
  await expect(page.locator('#quickCode')).toHaveCount(0);
});

test('an import made while another save is running still reports that it is saved', async ({ page }) => {
  await openApp(page);
  await synced(page);
  // Hold every save until told otherwise.
  await page.evaluate(() => {
    const w = window as unknown as {
      Patchwork: { saves: { save: (...a: unknown[]) => unknown } };
      release: () => void;
      held?: boolean;
    };
    const real = w.Patchwork.saves.save;
    const gate = new Promise<void>((r) => (w.release = r));
    w.Patchwork.saves.save = (...a) => {
      w.held = true;
      return gate.then(() => real(...a));
    };
  });
  await addNote(page, 'Busy', 'this save is slow');
  await page.waitForFunction(() => (window as unknown as { held?: boolean }).held);
  await pane(page, 'logins');
  await page.getByRole('button', { name: 'Import from another app' }).click();
  const chooser = page.waitForEvent('filechooser');
  await page.locator('#importChoose').click();
  const buffer = Buffer.from('name,username,password\nForum,fox,pw-one-two\n');
  await (await chooser).setFiles({ name: 'export.csv', mimeType: 'text/plain', buffer });
  await page.locator('#importSave').click();
  await page.waitForTimeout(700);
  await page.evaluate(() => (window as unknown as { release: () => void }).release());
  await expect(page.locator('#importer')).toContainText('Now delete the file', { timeout: 15_000 });
});

test('chat shows normal messages too, always marked as not encrypted', async ({ page }) => {
  await openApp(page);
  const them = { username: 'ghostbyte', displayName: 'Ghost Byte' };
  const us = { username: 'pixelfox', displayName: 'Pixel Fox' };
  const t = Date.now() - 1e6;
  const lines: Line[] = [
    { id: 1, from: them, text: '<img src=x onerror=alert(1)> hey', at: t },
    { id: 2, from: us, text: 'hello there', at: t + 1 },
    { id: 3, from: them, text: 'signature ok · decrypted here', at: t + 2 },
    { id: 4, from: them, text: '', at: t + 3 },
    { id: 5, from: them, text: '', at: t + 4, removed: true },
    { id: 6, from: us, text: 'naughty word', at: t + 5, held: true },
    { id: 7, from: null, text: 'from a deleted account', at: t + 6 },
  ];
  await page.evaluate(([k, v]) => localStorage.setItem(k!, v!), [CONV, JSON.stringify(lines)]);
  await openTab(page, 'share');
  await page.locator('[data-friend="ghostbyte"]').click();
  const plain = page.locator('#bubbles [data-plain]');
  await expect(plain).toHaveText([
    /^<img src=x onerror=alert\(1\)> hey/,
    /^hello there/,
    /^signature ok/,
    /Sent a card/,
    /Removed by a moderator/,
    /naughty word.*Waiting for a moderator/,
    /from a deleted account/,
  ]);
  for (const b of await plain.all()) await expect(b.locator('.meta')).toContainText('Not encrypted');
  await expect(page.locator('#bubbles img')).toHaveCount(0);
  await expect(plain.nth(1)).toHaveClass(/out/);
  await expect(plain.nth(0)).toHaveClass(/in/);
  await expect(plain.getByRole('button')).toHaveCount(0);
  // Reading them keeps no copy: PacCrypt's own storage has none of it.
  await lock(page);
  const own = await dumpStorage(page);
  expect(own.split('hello there').length - 1).toBeLessThanOrEqual(1);
});

test('older messages load on request, and one split across pages still opens', async ({ browser }) => {
  test.slow();
  const ctx = await browser.newContext();
  const a = await ctx.newPage();
  await openApp(a, '?pw=framed&as=pixelfox');
  const b = await ctx.newPage();
  await openApp(b, '?pw=framed&as=ghostbyte');
  await openTab(a, 'share');
  await a.locator('[data-friend="ghostbyte"]').click();
  await openTab(b, 'share');
  await b.locator('[data-friend="pixelfox"]').click();
  await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');
  // Random, so it can't be compressed into one piece.
  const long = 'A long secret. ' + randomBytes(500).toString('hex');
  await a.locator('#compose').fill(long);
  await a.locator('#chatSend').click();
  await expect(b.locator('#bubbles .bub.in')).toContainText('A long secret.', { timeout: 20_000 });
  await lock(b);

  // Put 49 normal messages after its first piece's page, so the newest page starts in its middle.
  const chunks = await b.evaluate((k) => {
    const list = JSON.parse(localStorage.getItem(k)!) as Line[];
    const last = list.at(-1)!;
    for (let i = 1; i <= 49; i++) list.push({ ...last, id: last.id + i, at: last.at + i, text: `hi ${i}` });
    for (let i = 60; i > 0; i--) list.unshift({ ...last, id: i, at: 1e12 + i, text: `old ${i}` });
    localStorage.setItem(k, JSON.stringify(list));
    return list.filter((m) => m.text.startsWith('PCMSG1.')).length;
  }, CONV);
  expect(chunks).toBeGreaterThan(1);
  await unlock(b, PASS);
  await openTab(b, 'share');
  await b.locator('[data-friend="pixelfox"]').click();
  await expect(b.locator('#bubbles [data-plain]')).toHaveCount(49);
  await expect(b.locator('#bubbles .bub:not([data-plain])')).toHaveCount(0);
  await b.locator('#chatOlder').click();
  await expect(b.locator('#bubbles .bub:not([data-plain])')).toContainText('A long secret.');
  await b.locator('#chatOlder').click();
  await expect(b.locator('#bubbles [data-plain]')).toHaveCount(109);
  await expect(b.locator('#bubbles .bub').first()).toContainText('old 1');
  await expect(b.locator('#chatOlder')).toHaveCount(0);
  await ctx.close();
});
