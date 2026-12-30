import { test, expect, openApp, openSettings, openTab, createProfile, PASS } from './fixtures';
import { addNote, addTotp, pane, readSlots, synced, unlock } from './helpers';

test.describe('encrypted profile', () => {
  test('create, lock, unlock with passphrase; wrong passphrase is refused', async ({ page }) => {
    await openApp(page, '?pw=framed', '', { profile: false });
    await expect(page.locator('#vCreate')).toBeVisible();
    await createProfile(page);
    // Only ciphertext reaches the save slots.
    const raw = await page.evaluate(() => JSON.stringify(localStorage));
    expect(raw).toContain('keyring');
    expect(raw).not.toContain(PASS);

    await page.locator('#lockBtn').click();
    await expect(page.locator('#vPass')).toBeVisible();
    await page.locator('#pass').fill('not the passphrase');
    await page.locator('#unlockBtn').click();
    await expect(page.locator('#vPass [role=alert]')).toContainText("didn't work");
    await expect(page.locator('#pass')).toHaveValue('');
    await page.locator('#pass').fill(PASS);
    await page.keyboard.press('Enter');
    await expect(page.locator('#dock')).toBeVisible();
  });

  test('nothing is lost when Patchwork gives the game only 3 save slots', async ({ page }) => {
    await openApp(page, '?pw=framed&slots=3');
    await openTab(page, 'vault');
    await pane(page, 'codes');
    await addTotp(page, 'JBSWY3DPEHPK3PXP', 'GitHub', 'pixelfox');
    await pane(page, 'notes');
    await addNote(page, 'Jam server', 'port 2222');
    await synced(page);
    expect(Object.keys(await readSlots(page))).toHaveLength(3);

    // What an update does: the app starts again from the saves.
    await page.reload();
    await unlock(page, PASS);
    await openTab(page, 'vault');
    await pane(page, 'codes');
    await expect(page.locator('#totp .acct', { hasText: 'GitHub' })).toBeVisible();
    await pane(page, 'notes');
    await expect(page.locator('#notes .note', { hasText: 'Jam server' })).toBeVisible();
  });

  test('weak passphrase is refused', async ({ page }) => {
    await openApp(page, '?pw=framed', '', { profile: false });
    await page.locator('#newPass').fill('hunter2');
    await page.locator('#newPass2').fill('hunter2');
    await page.locator('#passStrength', { hasText: 'bits' }).waitFor();
    await page.locator('#createBtn').click();
    await expect(page.locator('#vCreate [role=alert]')).toContainText('stronger');
  });

  test('recovery code resets a forgotten passphrase', async ({ page }) => {
    await openApp(page, '?pw=framed', '', { profile: false });
    const code = await createProfile(page);
    await page.locator('#lockBtn').click();
    await page
      .locator('#lock')
      .getByRole('button', { name: /Recovery code/ })
      .click();
    await page.getByLabel('Group 1').fill(code);
    await page.locator('#recPass').fill('new tangerine cobalt saddle 77');
    await page.locator('#recPass2').fill('new tangerine cobalt saddle 77');
    await page.locator('#vRec .tiny', { hasText: 'bits' }).waitFor();
    await page.locator('#recBtn').click();
    // The used code is spent: everything is re-keyed and a new code is shown once.
    await page.locator('#recCode').waitFor({ timeout: 30_000 });
    const fresh = (await page.locator('#recCode code').allTextContents()).join('-');
    expect(fresh).not.toBe(code);
    await page.locator('#recConfirm').fill(fresh.slice(-4));
    await page.locator('#recDone').click();
    await expect(page.locator('#dock')).toBeVisible();
    await page.locator('#lockBtn').click();
    // The old code no longer opens anything.
    await page
      .locator('#lock')
      .getByRole('button', { name: /Recovery code/ })
      .click();
    await page.getByLabel('Group 1').fill(code);
    await page.locator('#recPass').fill('another sturdy walnut kettle 19');
    await page.locator('#recPass2').fill('another sturdy walnut kettle 19');
    await page.locator('#vRec .tiny', { hasText: 'bits' }).waitFor();
    await page.locator('#recBtn').click();
    await expect(page.locator('#vRec [role=alert]')).toBeVisible({ timeout: 30_000 });
    await page.getByRole('button', { name: 'Back to passphrase' }).click();
    await page.locator('#pass').fill('new tangerine cobalt saddle 77');
    await page.locator('#unlockBtn').click();
    await expect(page.locator('#dock')).toBeVisible();
  });

  test('panic lock: Esc three times', async ({ page }) => {
    await openApp(page);
    await page.locator('body').click();
    for (let i = 0; i < 3; i++) await page.keyboard.press('Escape');
    await expect(page.locator('#vPass')).toBeVisible();
    await expect(page.locator('#lockReason')).toContainText('Panic');
  });

  test('profile edits sync to a second device and merge', async ({ browser }) => {
    // Two browser contexts = two devices; the mock keeps saves in each context's storage,
    // so copy device A's saves into device B to stand in for the cloud.
    const a = await browser.newPage();
    await openApp(a);
    await openTab(a, 'me');
    await a.locator('#nickInput').fill('Fox A');
    await a.locator('#nickInput').press('Enter');
    // The edit is sealed and written once the chip goes from Saving… back to Synced.
    await expect(a.locator('#syncChip')).toHaveAttribute('data-status', 'Saving…');
    await expect(a.locator('#syncChip')).toHaveAttribute('data-status', 'Synced', { timeout: 15_000 });
    const saves = await a.evaluate(() => localStorage.getItem('pwmock:saves:pixelfox'));

    const b = await browser.newPage();
    await b.addInitScript((s) => s && localStorage.setItem('pwmock:saves:pixelfox', s), saves);
    await openApp(b, '?pw=framed', '', { profile: false });
    await b.locator('#pass').fill(PASS);
    await b.locator('#unlockBtn').click();
    await openTab(b, 'me');
    await expect(b.locator('#nickInput')).toHaveValue('Fox A');
  });

  test('guest profile stays on this device', async ({ page }) => {
    await openApp(page, '?pw=off');
    await expect(page.locator('#syncChip')).toContainText('this device', { ignoreCase: true });
    const keys = await page.evaluate(() => Object.keys(localStorage));
    expect(keys).toContain('paccrypt:guest:keyring');
  });

  test('quick unlock with a PIN; wrong PINs count down', async ({ page }) => {
    await openApp(page);
    await openSettings(page, 'security');
    await page.locator('label:has(#pinSwitch)').click();
    await page.locator('#pinNew').fill('482913');
    await page.locator('#pinNew2').fill('482913');
    await page.locator('#pinSave').click();
    await expect(page.locator('#securityMsg')).toContainText('Quick unlock is on');
    await expect(page.locator('#devicesCard')).toContainText('this device');

    await page.locator('#lockBtn').click();
    await expect(page.locator('#vPin')).toBeVisible();
    // Each digit fills one box with a padlock (never the digit), and Delete empties it again.
    const filled = page.locator('#mfa .bx.f');
    await page.keyboard.type('123');
    await expect(filled).toHaveCount(3);
    await expect(filled.last().locator('svg')).toHaveCSS('opacity', '1');
    await expect(page.locator('#mfa')).toHaveText('');
    await expect(page.locator('#mfa')).toHaveAttribute('aria-label', '3 of 6 digits entered');
    // The outline sits exactly on the next box, on phones too.
    const x = async (q: string) => Math.round((await page.locator(q).boundingBox())!.x);
    await expect.poll(async () => (await x('.mfa-hl')) - (await x('#mfa .bx:nth-child(4)'))).toBe(0);
    for (const left of [2, 1, 0]) {
      await page.keyboard.press('Backspace');
      await expect(filled).toHaveCount(left);
    }
    for (const d of '111111')
      await page.locator('#pad').getByRole('button', { name: d, exact: true }).click();
    await expect(page.locator('#vPin [role=alert]')).toContainText('4 tries left');
    await page.keyboard.type('482913');
    await expect(page.locator('#dock')).toBeVisible();
    // A PIN unlock has no master key, so key changes ask for the passphrase.
    await openSettings(page, 'security');
    await expect(page.locator('#devicesCard')).toContainText('needs your passphrase');
  });

  test('backup exports and imports', async ({ page }) => {
    await openApp(page);
    await openTab(page, 'me');
    await page.locator('#nickInput').fill('Backed Up');
    await page.locator('#nickInput').press('Enter');
    await openSettings(page, 'data');
    await page.locator('#backupExport').click();
    await page.locator('#backupPw').fill('backup-pass-123');
    await page.locator('#backupPw2').fill('backup-pass-123');
    const [dl] = await Promise.all([page.waitForEvent('download'), page.locator('#backupGo').click()]);
    expect(dl.suggestedFilename()).toMatch(/^pixelfox-.*\.pacbackup$/);
    const path = await dl.path();

    await openTab(page, 'me');
    await page.locator('#nickInput').fill('Changed');
    await page.locator('#nickInput').press('Enter');
    await openSettings(page, 'data');
    await page.locator('#backupImport').click();
    const [chooser] = await Promise.all([
      page.waitForEvent('filechooser'),
      page.locator('#backupPick').click(),
    ]);
    await chooser.setFiles(path);
    await page.locator('#backupImportPw').fill('wrong password');
    await page.locator('#backupImportGo').click();
    await expect(page.locator('#backupMsg')).toContainText('Wrong password');
    await page.locator('#backupImportPw').fill('backup-pass-123');
    await page.locator('#backupImportGo').click();
    await expect(page.locator('#backupMsg')).toContainText("@pixelfox's backup");
  });

  test('edits on two devices merge', async ({ browser }) => {
    const KEY = 'pwmock:saves:pixelfox';
    const a = await browser.newPage();
    await openApp(a);
    const seed = await a.evaluate((k) => localStorage.getItem(k), KEY);

    const b = await browser.newPage();
    await b.addInitScript(
      ([k, s]) => s && !localStorage.getItem(k!) && localStorage.setItem(k!, s),
      [KEY, seed],
    );
    await openApp(b, '?pw=framed', '', { profile: false });
    await b.locator('#pass').fill(PASS);
    await b.locator('#unlockBtn').click();
    await b.locator('#dock').waitFor();

    // A changes the nickname, B the accent, at the same time.
    await openTab(a, 'me');
    await openSettings(b, 'general');
    await a.locator('#nickInput').fill('Merged Fox');
    await a.locator('#nickInput').press('Enter');
    await b.getByRole('radio', { name: 'Accent #39ff88' }).click();
    for (const p of [a, b])
      await expect(p.locator('#syncChip')).toHaveAttribute('data-status', 'Synced', { timeout: 15_000 });

    // "Cloud": B's save reaches A, then A's merged save reaches B.
    const fromB = await b.evaluate((k) => localStorage.getItem(k), KEY);
    const fromA = await a.evaluate((k) => localStorage.getItem(k), KEY);
    const mergeSaves = (x: string | null, y: string | null) => {
      const X = JSON.parse(x ?? '{}');
      const Y = JSON.parse(y ?? '{}');
      return JSON.stringify({ ...X, profile: Y.profile });
    };
    await a.evaluate(([k, v]) => localStorage.setItem(k!, v!), [KEY, mergeSaves(fromA, fromB)]);
    await a.evaluate(() => window.dispatchEvent(new Event('focus')));
    await expect(a.locator('#nickInput')).toHaveValue('Merged Fox');
    await openSettings(a, 'general');
    await expect(a.getByRole('radio', { name: 'Accent #39ff88' })).toHaveAttribute('aria-checked', 'true');
  });

  test('switching account locks and never shows the old data', async ({ page }) => {
    await openApp(page);
    await page.evaluate(() =>
      (
        window as unknown as { Patchwork: { __mock: { switchPlayer(u: string): void } } }
      ).Patchwork.__mock.switchPlayer('ghostbyte'),
    );
    await expect(page.locator('#vCreate')).toBeVisible();
    await expect(page.locator('#lock .who')).toContainText('@ghostbyte');
  });

  test('guest data stays in this browser', async ({ page }) => {
    await openApp(page, '?pw=off');
    await openTab(page, 'me');
    await page.locator('#nickInput').fill('Guest Fox');
    await page.locator('#nickInput').press('Enter');
    await expect(page.locator('#syncChip')).toHaveAttribute('data-status', /device/, { timeout: 15_000 });
    await page.waitForTimeout(3000);

    // Moving it into an account is in accounts.spec.ts: that needs the real server.
    await page.locator('#lockBtn').click();
    await page.locator('#pass').fill(PASS);
    await page.locator('#unlockBtn').click();
    await openTab(page, 'me');
    await expect(page.locator('#nickInput')).toHaveValue('Guest Fox');
  });
});
