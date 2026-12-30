import type { Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { writeFileSync } from 'node:fs';
import { test, expect, openApp, openSettings, openTab, createProfile, settledText, PASS } from './fixtures';
import { addLogin, addNote, addTotp, hold, lock, pane, synced, textShare, unlock } from './helpers';

// Feature tests for behaviour the per-feature specs don't cover.

test('logins: search, copy and delete', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await addLogin(page, 'itch.io', 'pixelfox', 'first-secret-1');
  await addLogin(page, 'GitHub', 'fox', 'second-secret-2');
  await page.locator('#vaultSearch').fill('itch');
  await expect(page.locator('#logins li')).toHaveCount(1);
  await page.locator('#logins li').getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe('first-secret-1');
  await page.locator('#vaultSearch').fill('');
  // A stray tap must not destroy a login; holding does.
  await page.getByRole('button', { name: 'Edit itch.io' }).click();
  const del = page.getByRole('button', { name: /^Delete itch\.io/ });
  await del.click();
  await expect(page.locator('#logins li')).toHaveCount(2);
  await hold(page, del);
  await expect(page.locator('#logins li')).toHaveCount(1);
  await lock(page);
  await unlock(page, PASS);
  await pane(page, 'logins');
  await expect(page.locator('#logins li')).toHaveCount(1);
  await expect(page.locator('#logins li')).toContainText('GitHub');
});

test('authenticator: rename, and delete only when held', async ({ page }) => {
  await openApp(page);
  await addTotp(page, 'JBSWY3DPEHPK3PXP', 'GitHub', 'pixelfox');
  await page.locator('#s-vault').getByRole('button', { name: 'Edit', exact: true }).click();
  await page.getByLabel('Account name for GitHub').fill('renamed');
  await page.getByLabel('Account name for GitHub').blur();
  const del = page.getByRole('button', { name: /^Delete GitHub/ });
  await del.click();
  await expect(page.locator('#totp .acct')).toHaveCount(1);
  await page.locator('#s-vault').getByRole('button', { name: 'Done', exact: true }).click();
  await expect(page.locator('#totp .acct')).toContainText('renamed');
  await expect(page.locator('#totp [data-code]')).not.toHaveText('--- ---');
  await page.locator('#s-vault').getByRole('button', { name: 'Edit', exact: true }).click();
  await hold(page, del);
  await expect(page.locator('#totp .acct')).toHaveCount(0);
});

test('notes: survive a lock, search by body, delete only when held', async ({ page }) => {
  await openApp(page);
  await addNote(page, 'Wi-Fi', 'studio router in the attic');
  await addNote(page, 'Other', 'nothing here');
  await lock(page);
  await unlock(page, PASS);
  await pane(page, 'notes');
  await page.locator('#vaultSearch').fill('attic');
  await expect(page.locator('#notes .note')).toHaveCount(1);
  await page.locator('#notes .note').click();
  await expect(page.locator('#noteBody')).toHaveValue('studio router in the attic');
  const del = page.locator('#noteEditor').getByRole('button', { name: /Delete|delete/ });
  await del.click();
  await expect(page.locator('#noteEditor')).toBeVisible();
  await hold(page, del);
  await expect(page.locator('#noteEditor')).toHaveCount(0);
  await page.locator('#vaultSearch').fill('');
  await expect(page.locator('#notes .note')).toHaveCount(1);
});

test('a draft can be resumed after locking', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('#enc-input').fill('unfinished thought');
  await page.waitForTimeout(2300);
  await lock(page);
  await unlock(page, PASS);
  await openTab(page, 'home');
  await expect(page.locator('#draftsCard')).toContainText('unfinished thought');
  await page.locator('#draftsCard').getByRole('button', { name: 'Resume' }).click();
  await expect(page.locator('#enc-input')).toHaveValue('unfinished thought');
});

test('private history: off by default, records when on, filters by kind', async ({ page }) => {
  await openApp(page);
  await addNote(page, 'n', 'b');
  await openTab(page, 'me');
  await expect(page.locator('#logList')).toContainText('History is off');
  await openSettings(page, 'privacy');
  await page.locator('label:has(#histSw)').click();
  await addLogin(page, 'itch.io', 'fox', 'super-secret-pw');
  await openTab(page, 'me');
  await expect(page.locator('#logList')).toContainText('Saved a login for itch.io');
  await expect(page.locator('#logList')).not.toContainText('super-secret-pw');
  await page.locator('#logcard').getByRole('radio', { name: 'Backup' }).click();
  await expect(page.locator('#logList')).toContainText('No entries match');
});

test('pinned tools can be changed and are remembered', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'home');
  const card = page.locator('#pinnedCard');
  await card.getByRole('button', { name: 'Edit' }).click();
  await card.getByRole('group').getByRole('button', { name: /Notes/ }).click();
  await card.getByRole('button', { name: 'Done' }).click();
  await expect(card.locator('.tile')).toHaveCount(5);
  await lock(page);
  await unlock(page, PASS);
  await expect(card.locator('.tile')).toHaveCount(5);
  await card.locator('.tile', { hasText: 'Notes' }).click();
  await expect(page.locator('#notes')).toBeAttached();
});

test('changing the passphrase: the new one works, the old one does not', async ({ page }) => {
  await openApp(page);
  await addNote(page, 'keep me', 'still here');
  await openSettings(page, 'security');
  await page.locator('#passChange').click();
  await page.locator('#passNew').fill('brass comet willow thunder 58');
  await page.locator('#passNew2').fill('brass comet willow thunder 58');
  await page.locator('#securityCard #passStrength', { hasText: 'bits' }).waitFor();
  await page.locator('#passSave').click();
  await page.locator('#recCode').waitFor({ timeout: 30_000 });
  const code = (await page.locator('#recCode code').allTextContents()).at(-1)!;
  await page.locator('#recConfirm').fill(code);
  await page.locator('#recDone').click();
  await lock(page);
  await page.locator('#pass').fill(PASS);
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#vPass [role=alert]')).toContainText("didn't work");
  await unlock(page, 'brass comet willow thunder 58');
  await pane(page, 'notes');
  await expect(page.locator('#notes')).toContainText('keep me');
});

test('a new recovery code needs a hold, because it cancels the saved one', async ({ page }) => {
  await openApp(page);
  await openSettings(page, 'security');
  await page.locator('#recNew').click();
  await page.waitForTimeout(500);
  await expect(page.locator('#recCode')).toHaveCount(0);
  await hold(page, page.locator('#recNew'));
  await expect(page.locator('#recCode')).toBeVisible({ timeout: 30_000 });
});

test('delete all data really empties the saves and starts over', async ({ page }) => {
  await openApp(page);
  await addNote(page, 'n', 'b');
  await synced(page);
  await openSettings(page, 'privacy');
  await hold(page, page.locator('#nuke'));
  await expect(page.locator('#vCreate')).toBeVisible({ timeout: 15_000 });
  const saves = await page.evaluate(() => localStorage.getItem('pwmock:saves:pixelfox'));
  expect(JSON.parse(saves ?? '{}')).toEqual({});
  await createProfile(page);
  await pane(page, 'notes');
  await expect(page.locator('#notes .note')).toHaveCount(0);
});

test('delete all data says so when Patchwork refuses, and never claims success', async ({ page }) => {
  await openApp(page);
  await addNote(page, 'n', 'b');
  await synced(page);
  await page.evaluate(() => {
    const s = (window as unknown as { Patchwork: { saves: { delete: unknown } } }).Patchwork.saves;
    s.delete = () => Promise.reject(Object.assign(new Error('error'), { code: 'error' }));
  });
  await openSettings(page, 'privacy');
  await hold(page, page.locator('#nuke'));
  await expect(page.getByText(/couldn't be deleted|not deleted/i).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText('All PacCrypt data for this account was deleted')).toHaveCount(0);
});

test('wiping a guest device removes the guest profile', async ({ page }) => {
  await openApp(page, '?pw=off');
  await openSettings(page, 'privacy');
  await hold(page, page.locator('#wipeDevice'));
  await expect(page.locator('#vCreate')).toBeVisible();
  const keys = await page.evaluate(() => Object.keys(localStorage));
  expect(keys.filter((k) => k.startsWith('paccrypt:guest:'))).toEqual([]);
});

test('an expired share is refused with a clear reason', async ({ page, browser }) => {
  await openApp(page);
  const hash = await textShare(page, 'too late', { release: false });
  const r = await (await browser.newContext()).newPage();
  await r.clock.install({ time: Date.now() + 8 * 86_400_000 });
  await openApp(r, '?pw=visitor', hash, { profile: false });
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkErr')).toContainText('expired');
});

test('My shares never offers to extend an expiry it cannot change', async ({ page }) => {
  // The expiry is sealed inside the link or file that was already sent.
  await openApp(page);
  await textShare(page, 'hello');
  await expect(page.locator('#shares .share')).toBeVisible();
  await expect(page.locator('#shares').getByRole('button', { name: /extend/i })).toHaveCount(0);
});

test('a share link opened while PacCrypt is already running shows the share', async ({ page }) => {
  await openApp(page);
  const hash = await textShare(page, 'opened in place', { release: false });
  await openTab(page, 'home');
  await page.evaluate((h) => void (location.hash = h), hash);
  await expect(page.locator('#pickup')).toBeVisible();
  expect(new URL(page.url()).hash).toBe('');
  await page.locator('#pkPickup').fill('pickup-pass-1');
  await page.locator('#pkOpen').click();
  await page.locator('#pkEnc').fill('encrypt-pass-22');
  await page.locator('#pkDecrypt').click();
  await expect(page.locator('#pkText')).toHaveText('opened in place');
});

test('files: empty, unicode-named and AES-CBC files round-trip', async ({ page }, info) => {
  await openApp(page);
  await openTab(page, 'tools');
  const paths = ['empty.bin', 'naïve 🦊.txt'].map((n) => info.outputPath(n));
  writeFileSync(paths[0]!, '');
  writeFileSync(paths[1]!, 'héllo');
  for (const alg of ['XChaCha20', 'AES-CBC']) {
    await page.locator('#t-files').getByRole('tab', { name: 'Encrypt' }).click();
    await page.locator('#t-files').getByRole('radio', { name: alg }).click();
    const pick = page.waitForEvent('filechooser');
    await page.locator('#fileDrop').click();
    await (await pick).setFiles(paths);
    await page.locator('#filePw').fill('pw-1');
    await page.locator('#fileRun').click();
    const rows = page.locator('#fileJobs li');
    await expect(rows.getByRole('button', { name: /^Save / })).toHaveCount(2, { timeout: 30_000 });
    const enc: string[] = [];
    for (let i = 0; i < 2; i++) {
      const dl = page.waitForEvent('download');
      await rows
        .nth(i)
        .getByRole('button', { name: /^Save / })
        .click();
      const d = await dl;
      const p = info.outputPath(`${alg[0]}-${d.suggestedFilename()}`);
      await d.saveAs(p);
      enc.push(p);
    }
    for (let i = 0; i < 2; i++)
      await rows
        .first()
        .getByRole('button', { name: /^Remove/ })
        .click();
    await page.locator('#t-files').getByRole('tab', { name: 'Decrypt' }).click();
    const again = page.waitForEvent('filechooser');
    await page.locator('#fileDrop').click();
    await (await again).setFiles(enc);
    await page.locator('#filePw').fill('pw-1');
    await page.locator('#fileRun').click();
    await expect(rows.getByRole('button', { name: /^Save / })).toHaveCount(2, { timeout: 30_000 });
    for (let i = 0; i < 2; i++)
      await rows
        .first()
        .getByRole('button', { name: /^Remove/ })
        .click();
  }
});

test('password generator honours every option', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  const card = page.locator('#t-pass');
  for (const off of ['A-Z', '!@#', 'a-z']) await card.getByRole('button', { name: off, exact: true }).click();
  await expect(async () => expect(await settledText(page, '#pwOut')).toMatch(/^[0-9]{20}$/)).toPass();
  await card.getByRole('button', { name: '0-9', exact: true }).click();
  await expect(card.locator('.status.error')).toBeVisible();
});

test('a .pacmsg package opens for its recipient only', async ({ browser }) => {
  test.setTimeout(90_000);
  const ctx = await browser.newContext();
  const [a, b, c] = [await ctx.newPage(), await ctx.newPage(), await ctx.newPage()];
  await openApp(a, '?pw=framed&as=pixelfox');
  await openApp(b, '?pw=framed&as=ghostbyte');
  await openApp(c, '?pw=framed&as=cherrybit');
  const pair = async (x: typeof a, peerOfX: string, y: typeof a, peerOfY: string) => {
    await openTab(x, 'share');
    await x.locator(`[data-friend="${peerOfX}"]`).click();
    await openTab(y, 'share');
    await y.locator(`[data-friend="${peerOfY}"]`).click();
    await expect(x.locator(`[data-friend="${peerOfX}"]`)).toContainText('key pinned');
    await expect(y.locator(`[data-friend="${peerOfY}"]`)).toContainText('key pinned');
  };
  await pair(a, 'cherrybit', c, 'pixelfox');
  await pair(a, 'ghostbyte', b, 'pixelfox');
  await a.locator('#compose').fill('for ghostbyte only');
  const dl = a.waitForEvent('download');
  await a.locator('#chatPackage').click();
  const file = await (await dl).path();
  for (const [p, ok] of [
    [b, true],
    [c, false],
  ] as const) {
    await p.bringToFront();
    await p.locator('#psOpenTab').click();
    const pick = p.waitForEvent('filechooser');
    await p.locator('#openPacmsg').click();
    await (await pick).setFiles(file);
    if (ok) await expect(p.locator('#pacmsgOut')).toContainText('for ghostbyte only');
    else await expect(p.locator('#s-share [role=alert]')).toContainText("isn't for you");
  }
  await ctx.close();
});

test('an outage at startup never offers to replace an existing profile', async ({ page, browser }) => {
  await openApp(page);
  await addNote(page, 'Precious', 'still here');
  await synced(page);
  // Same account on a new device, which has no offline copy to fall back on.
  const ctx = await browser.newContext({ storageState: await page.context().storageState() });
  const p = await ctx.newPage();
  const sdk = readFileSync(resolve(process.cwd(), 'dev/__pw/sdk/v1/patchwork.js'), 'utf8');
  const down = `;(() => { const s = window.Patchwork.saves, load = s.load; window.__up = false;
    s.load = (n) => window.__up ? load(n) : Promise.reject(Object.assign(new Error('x'), { code: 'unavailable' })); })();`;
  await p.route('https://patchworklabs.app/sdk/v1/patchwork.js', (r) =>
    r.fulfill({ contentType: 'text/javascript', body: sdk + down }),
  );
  await p.goto('./?pw=framed&set.argon2MemoryMiB=16');
  await expect(p.locator('#vOffline')).toBeVisible({ timeout: 15_000 });
  await expect(p.locator('#vCreate')).toHaveCount(0);
  await p.locator('#retryBtn').click();
  await expect(p.locator('#vOffline')).toBeVisible();
  await p.evaluate(() => void ((window as unknown as { __up: boolean }).__up = true));
  await p.locator('#retryBtn').click();
  await unlock(p, PASS);
  await pane(p, 'notes');
  await expect(p.locator('#notes .note', { hasText: 'Precious' })).toBeVisible();
  await ctx.close();
});

type Saves = { save: (slot: string, data: unknown) => Promise<unknown> };
const savedNotes = (page: Page) =>
  page.evaluate(() => JSON.parse(localStorage.getItem('pwmock:saves:pixelfox') ?? '{}').notes?.data?.ct);

test('an edit whose save fails is kept, reported and saved once Patchwork is back', async ({
  page,
  browser,
}) => {
  await openApp(page);
  await addNote(page, 'First', 'one');
  await synced(page);
  const before = await savedNotes(page);
  await page.evaluate(() => {
    const w = window as unknown as { Patchwork: { saves: Saves }; __save: Saves['save'] };
    w.__save = w.Patchwork.saves.save;
    w.Patchwork.saves.save = () =>
      Promise.reject(Object.assign(new Error('unavailable'), { code: 'unavailable' }));
  });
  await addNote(page, 'Written offline', 'two');
  await expect(page.locator('#syncChip')).toHaveAttribute('data-status', 'Not saved yet', {
    timeout: 15_000,
  });
  // Coming back to the tab must not claim everything is saved.
  await page.evaluate(() => void window.dispatchEvent(new Event('focus')));
  await page.waitForTimeout(1000);
  await expect(page.locator('#syncChip')).not.toHaveAttribute('data-status', 'Synced');
  await page.evaluate(() => {
    const w = window as unknown as { Patchwork: { saves: Saves }; __save: Saves['save'] };
    w.Patchwork.saves.save = w.__save;
    window.dispatchEvent(new Event('focus'));
  });
  await expect.poll(() => savedNotes(page), { timeout: 25_000 }).not.toBe(before);
  await synced(page);
  const ctx = await browser.newContext({ storageState: await page.context().storageState() });
  const p = await ctx.newPage();
  await openApp(p, '?pw=framed', '', { profile: false });
  await unlock(p, PASS);
  await pane(p, 'notes');
  await expect(p.locator('#notes .note', { hasText: 'Written offline' })).toBeVisible();
  await ctx.close();
});

test('the status never says Synced while an edit is still being saved', async ({ page }) => {
  await openApp(page);
  await synced(page);
  await page.evaluate(() => {
    const w = window as unknown as { Patchwork: { saves: Saves }; __seen: string[] };
    const save = w.Patchwork.saves.save;
    w.__seen = [];
    w.Patchwork.saves.save = async (slot, data) => {
      const look = () => w.__seen.push(document.querySelector('#syncChip')!.getAttribute('data-status')!);
      look();
      await new Promise((r) => setTimeout(r, 600));
      look();
      return save(slot, data);
    };
  });
  await addNote(page, 'n', 'b');
  const seen = () => page.evaluate(() => (window as unknown as { __seen: string[] }).__seen);
  await expect.poll(async () => (await seen()).length, { timeout: 15_000 }).toBeGreaterThan(1);
  expect(await seen()).not.toContain('Synced');
});
