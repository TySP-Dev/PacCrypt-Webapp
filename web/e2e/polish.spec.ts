import { test, expect, openApp, openTab, settledText, PASS } from './fixtures';
import { addLogin, addTotp, hold, lock, pane, unlock, watchErrors } from './helpers';
import { readFileSync, writeFileSync } from 'node:fs';
import type { Page } from '@playwright/test';

const SECRET = 'JBSWY3DPEHPK3PXP';
const stars = (page: Page) => page.locator('#totp .star');
const starOf = (page: Page, issuer: string) =>
  page.locator('#totp .starred', { hasText: issuer }).locator('.star');

test('header: every button and every status chip is the same height', async ({ page }) => {
  await openApp(page);
  const size = async (sel: string) => {
    const b = (await page.locator(sel).boundingBox())!;
    return {
      w: Math.round(b.width),
      h: Math.round(b.height),
      y: Math.round(b.y),
      x: b.x,
      right: b.x + b.width,
    };
  };
  const [cmd, bug, lockB] = [await size('#cmdBtn'), await size('#bugBtn'), await size('#lockBtn')];
  for (const b of [cmd, bug, lockB]) expect(b).toMatchObject({ w: 42, h: 42, y: cmd.y });
  const [player, sync] = [await size('#playerChip'), await size('#syncChip')];
  expect(player).toMatchObject({ h: 42, y: sync.y });
  expect(sync.h).toBe(42);
  if (page.viewportSize()!.width >= 1120) {
    expect(player.y).toBe(cmd.y);
    // The chips end just before the buttons.
    expect(cmd.x - sync.right).toBeGreaterThan(4);
    expect(cmd.x - sync.right).toBeLessThan(20);
  }
  await expect(page.locator('#modeChip')).toHaveCount(0);
});

test('tools: the generator comes first and Fill uses its password for text', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await expect(page.locator('#s-tools .card').first()).toHaveAttribute('id', 't-pass');
  await expect(page.locator('#s-tools .tile')).toHaveText([/Passwords/, /Text/, /Files/, /Arcade/]);
  const pw = await settledText(page, '#pwOut');
  const text = page.locator('#t-text');
  await text.locator('[data-fill]').click();
  await expect(page.locator('#enc-password')).toHaveValue(pw);
  await expect(page.locator('.sms', { hasText: 'Filled in' }).first()).toBeVisible();
  await page.locator('#enc-input').fill('meet at seven');
  await page.locator('#enc-run').click();
  await expect(page.locator('#enc-output')).not.toHaveText('');
  const sealed = await settledText(page, '#enc-output');
  await text.getByRole('tab', { name: 'Decrypt' }).click();
  await expect(text.locator('[data-fill]')).toHaveCount(0);
  await page.locator('#enc-input').fill(sealed);
  await page.locator('#enc-password').fill(pw);
  await page.locator('#enc-run').click();
  await expect(page.locator('#enc-output')).toHaveText('meet at seven');
});

test('tools: Fill for files, and the file opens with that password', async ({ page }, info) => {
  await openApp(page);
  await openTab(page, 'tools');
  const pw = await settledText(page, '#pwOut');
  const files = page.locator('#t-files');
  await files.locator('[data-fill]').click();
  await expect(page.locator('#filePw')).toHaveValue(pw);
  const pick = async (path: string) => {
    const chooser = page.waitForEvent('filechooser');
    await page.locator('#fileDrop').click();
    await (await chooser).setFiles(path);
  };
  const save = page.locator('#fileJobs li').getByRole('button', { name: 'Save', exact: true });
  const plain = info.outputPath('a.txt');
  writeFileSync(plain, 'hello');
  await pick(plain);
  await page.locator('#fileRun').click();
  const saved = page.waitForEvent('download');
  await save.click();
  const sealed = await saved;
  const path = info.outputPath(sealed.suggestedFilename());
  await sealed.saveAs(path);
  await page
    .locator('#fileJobs li')
    .getByRole('button', { name: /^Remove/ })
    .click();
  await files.getByRole('tab', { name: 'Decrypt' }).click();
  await expect(files.locator('[data-fill]')).toHaveCount(0);
  await pick(path);
  await page.locator('#filePw').fill(pw);
  await page.locator('#fileRun').click();
  const opened = page.waitForEvent('download');
  await save.click();
  expect(readFileSync(await (await opened).path(), 'utf8')).toBe('hello');
});

test('vault: generate a password in the login form; the settings are kept', async ({ page }) => {
  await openApp(page);
  await pane(page, 'logins');
  await page.locator('#s-vault').getByRole('button', { name: '+ Add a login' }).click();
  const field = page.locator('#loginPass');

  // Settings never replace something typed.
  await field.fill('typed by hand');
  await page.locator('#loginGenOpts').click();
  const panel = page.locator('#loginGenPanel');
  await panel.getByRole('slider').fill('40');
  await panel.getByRole('button', { name: '!@#' }).click();
  await expect(panel.locator('#lenV')).toHaveText('40');
  await page.waitForTimeout(300);
  await expect(field).toHaveValue('typed by hand');
  await expect(field).toHaveAttribute('type', 'password');

  // Generate shows it, and from then on the settings do change it.
  await page.locator('#loginGen').click();
  await expect(field).toHaveValue(/^[a-zA-Z0-9]{40}$/);
  await expect(field).toHaveAttribute('type', 'text');
  await panel.getByRole('slider').fill('24');
  await expect(field).toHaveValue(/^[a-zA-Z0-9]{24}$/);
  const pw = await field.inputValue();
  await page.locator('#loginName').fill('Forum');
  await page.locator('#loginSave').click();
  await expect(page.locator('#logins li', { hasText: 'Forum' })).toBeVisible();

  await lock(page);
  await unlock(page, PASS);
  await pane(page, 'logins');
  await page.locator('#logins li', { hasText: 'Forum' }).getByRole('button', { name: /^Show/ }).click();
  await expect(page.locator('#logins li', { hasText: 'Forum' })).toContainText(pw);
  await openTab(page, 'tools');
  await expect(page.locator('#t-pass #lenV')).toHaveText('24');
  await expect(page.locator('#pwOut[data-done]')).toHaveText(/^[a-zA-Z0-9]{24}$/);
});

test('vault: opening the settings while editing keeps the stored password', async ({ page }) => {
  await openApp(page);
  await addLogin(page, 'Shop', 'pixelfox', 'stored-secret-1');
  const row = page.locator('#logins li', { hasText: 'Shop' });
  await row.getByRole('button', { name: /^Edit/ }).click();
  await page.locator('#loginGenOpts').click();
  await page.locator('#loginGenPanel').getByRole('slider').fill('30');
  await page.waitForTimeout(300);
  await expect(page.locator('#loginPass')).toHaveValue('');
  await page.locator('#loginSave').click();
  await row.getByRole('button', { name: /^Show/ }).click();
  await expect(row).toContainText('stored-secret-1');
});

test('quick codes: the newest four until some are starred, and stars survive a lock', async ({
  page,
  isMobile,
}) => {
  test.slow();
  await openApp(page);
  for (const c of 'ABCDEF') await addTotp(page, SECRET, `Site ${c}`, 'pixelfox');
  if (isMobile) {
    // No Quick codes panel here, so there is nothing to star for.
    await expect(stars(page)).toHaveCount(6);
    for (const s of await stars(page).all()) await expect(s).toBeHidden();
    return;
  }
  const quick = page.locator('#quick .acctq .n');
  await expect(quick).toHaveCount(4);
  await expect(page.locator('.side').getByRole('button', { name: 'All 6 →' })).toBeVisible();
  for (const n of ['Site B', 'Site A', 'Site D', 'Site E']) {
    await starOf(page, n).click();
    await expect(starOf(page, n)).toHaveAttribute('aria-pressed', 'true');
  }
  await starOf(page, 'Site F').click();
  await expect(page.locator('.sms', { hasText: 'room for 4' }).first()).toBeVisible();
  await expect(starOf(page, 'Site F')).toHaveAttribute('aria-pressed', 'false');
  await expect(quick).toHaveText(['Site B', 'Site A', 'Site D', 'Site E']);

  await lock(page);
  await unlock(page, PASS);
  await pane(page, 'codes');
  await expect(quick).toHaveText(['Site B', 'Site A', 'Site D', 'Site E']);
  await starOf(page, 'Site B').click();
  await expect(quick).toHaveText(['Site A', 'Site D', 'Site E']);

  // A deleted code leaves, and frees its place.
  await page.locator('#s-vault').getByRole('button', { name: 'Edit', exact: true }).click();
  await hold(page, page.locator('#totp').getByRole('button', { name: 'Delete Site D' }));
  await expect(quick).toHaveText(['Site A', 'Site E']);
});

test('logo: one click chomps, five break the vault open, and nothing gets in the way', async ({ page }) => {
  const errors = watchErrors(page);
  await openApp(page);
  const skull = page.locator('#mascot');
  await skull.click();
  await expect(skull.locator('svg')).toHaveClass('chomp');
  await expect(page.locator('.heist')).toHaveCount(0);
  await page.waitForTimeout(2100);
  // Clicked and checked inside the page: five separate clicks can take over 2 s on a busy machine.
  const during = await skull.evaluate(async (b) => {
    for (let i = 0; i < 5; i++) {
      (b as HTMLElement).click();
      await new Promise((r) => setTimeout(r, 20));
    }
    const layer = document.querySelector('.heist');
    return {
      loot: layer?.children.length ?? 0,
      open: document.querySelector('#mascot')!.classList.contains('open'),
      blocks: !!document.elementFromPoint(innerWidth / 2, innerHeight / 2)?.closest('.heist'),
    };
  });
  expect(during).toEqual({ loot: 44, open: true, blocks: false });
  // The page still works underneath, and the burst makes nothing scroll.
  await openTab(page, 'tools');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(page.locator('.heist')).toHaveCount(0);
  await expect(skull).not.toHaveClass(/open/);
  expect(errors.filter((e) => !/favicon|404/.test(e))).toEqual([]);
});

test('logo: reduced motion gets the message without the burst', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openApp(page);
  await page.locator('#mascot').evaluate((b) => {
    for (let i = 0; i < 5; i++) (b as HTMLElement).click();
  });
  await expect(page.locator('.sms', { hasText: 'cracked the lock' }).first()).toBeVisible();
  await expect(page.locator('.heist')).toHaveCount(0);
});
