import { readFileSync } from 'node:fs';
import { expect, openApp, openTab, PASS, test } from './fixtures';
import {
  addLogin,
  chooseFiles,
  dumpStorage,
  hold,
  lock,
  pane,
  shareSettings,
  synced,
  unlock,
  watchErrors,
} from './helpers';
import type { Page } from '@playwright/test';

const file = (name: string, text: string) => ({ name, mimeType: '', buffer: Buffer.from(text) });
const THREE = [file('plan.txt', 'left at the arcade'), file('map.png', 'not a png'), file('empty.dat', '')];

/** Presses Create share and returns the link's fragment. */
async function build(page: Page) {
  await page.locator('#psBuild').click();
  const link = (await page.locator('#psLink').textContent())!;
  return link.slice(link.indexOf('#'));
}

const typed = async (page: Page) => {
  await page.locator('#psPickup').fill('pickup-pass-1');
  await page.locator('#psEnc').fill('encrypt-pass-22');
};

const keep = async (page: Page, choice: 'If generated' | 'Always' | 'Never') => {
  await page.locator('#psSettingsBtn').click();
  await page.getByRole('radio', { name: choice, exact: true }).click();
  await page.locator('#psSettingsBtn').click();
};

test('files can be added, dropped and removed, and going over the limit says so at once', async ({
  page,
}) => {
  await openApp(page);
  await openTab(page, 'share');
  const list = page.locator('#psFiles');
  await chooseFiles(page, '#psPick', THREE.slice(0, 2));
  await expect(list.getByRole('status')).toContainText('2 files ready');
  await expect(list.locator('li .okmark')).toHaveCount(2);

  // The same file again is not added twice (the browser keeps its date), and a dropped one is added.
  await page.locator('#psPick').evaluate((el) => {
    const d = new DataTransfer();
    d.items.add(new File(['x'], 'dropped.txt', { lastModified: 5 }));
    el.dispatchEvent(new DragEvent('dragover', { dataTransfer: d, bubbles: true, cancelable: true }));
  });
  await expect(page.locator('#psPick')).toHaveClass(/over/);
  for (let i = 0; i < 2; i++)
    await page.locator('#psPick').evaluate((el) => {
      const d = new DataTransfer();
      d.items.add(new File(['x'], 'dropped.txt', { lastModified: 5 }));
      el.dispatchEvent(new DragEvent('drop', { dataTransfer: d, bubbles: true, cancelable: true }));
    });
  await expect(page.locator('#psPick')).not.toHaveClass(/over/);
  await expect(list.locator('li')).toHaveCount(3);
  await expect(page.locator('#psSummary')).toContainText('3 files');

  await list.getByRole('button', { name: 'Remove map.png' }).click();
  await expect(list.locator('li')).toHaveCount(2);
  // A removed file can be chosen again.
  await chooseFiles(page, '#psPick', [THREE[1]!]);
  await expect(list.locator('li')).toHaveCount(3);

  await page.locator('#psPick').evaluate((el) => {
    const d = new DataTransfer();
    for (let i = 0; i < 101; i++) d.items.add(new File(['x'], `f${i}.txt`, { lastModified: 5 }));
    el.dispatchEvent(new DragEvent('drop', { dataTransfer: d, bubbles: true, cancelable: true }));
  });
  await expect(list.getByRole('status')).toContainText('100 files ready');
  await expect(page.locator('#ps-send').getByRole('alert')).toContainText('up to 100 files');
  await list.getByRole('button', { name: 'Remove all' }).click();
  await expect(list.locator('li')).toHaveCount(0);
  await page.locator('#psBuild').click();
  await expect(page.locator('#ps-send').getByRole('alert')).toContainText('Choose a file');
});

test('three files in one share arrive as a list, with identical contents', async ({ page, browser }) => {
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'File', release: false });
  await chooseFiles(page, '#psPick', THREE);
  await typed(page);
  const hash = await build(page);
  await expect(page.locator('#shares')).toContainText('3 files');

  const r = await browser.newPage();
  const errors = watchErrors(r);
  await openApp(r, '?pw=direct-signedout', hash, { profile: false });
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkPickup').press('Enter');
  // The names stay hidden until everything is decrypted.
  await expect(r.locator('#pkMeta')).toContainText('3 files');
  await expect(r.locator('#pickup')).not.toContainText('plan.txt');
  await expect(r.locator('#pkEnc')).toBeFocused();
  await r.locator('#pkEnc').fill('encrypt-pass-22');
  await r.locator('#pkEnc').press('Enter');
  await expect(r.locator('#pkDone li')).toHaveCount(3);
  for (const f of THREE) {
    const [d] = await Promise.all([
      r.waitForEvent('download'),
      r.getByRole('button', { name: `Save ${f.name}` }).click(),
    ]);
    expect(d.suggestedFilename()).toBe(f.name);
    expect(readFileSync(await d.path()).equals(f.buffer)).toBe(true);
  }
  const all: string[] = [];
  r.on('download', (d) => all.push(d.suggestedFilename()));
  await r.locator('#pkSaveAll').click();
  await expect.poll(() => all.sort()).toEqual(['empty.dat', 'map.png', 'plan.txt']);
  expect(errors).toEqual([]);
});

test('one file is still sent the old way, saves itself, and can be saved again', async ({
  page,
  browser,
}) => {
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'File', release: false });
  await chooseFiles(page, '#psPick', THREE.slice(0, 1));
  await typed(page);
  const hash = await build(page);
  const r = await browser.newPage();
  await openApp(r, '?pw=direct-signedout', hash, { profile: false });
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkMeta')).toContainText('plan.txt');
  await r.locator('#pkEnc').fill('encrypt-pass-22');
  const [first] = await Promise.all([r.waitForEvent('download'), r.locator('#pkDecrypt').click()]);
  const [again] = await Promise.all([
    r.waitForEvent('download'),
    r.getByRole('button', { name: 'Save plan.txt again' }).click(),
  ]);
  for (const d of [first, again]) expect(readFileSync(await d.path()).equals(THREE[0]!.buffer)).toBe(true);
});

test('generated passwords are saved as one login, and they open the share', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text', release: false });
  await page.locator('#psText').fill('from the vault');
  // One generated, one typed: both are saved.
  await page.locator('#psPickupGen').click();
  await expect(page.locator('#psPickup')).toHaveValue(/^.{20}$/);
  const pickup = await page.locator('#psPickup').inputValue();
  await page.locator('#psEnc').fill('encrypt-pass-22');
  const hash = await build(page);
  const id = (await page.locator('#psMade .sid').textContent())!;
  await page.locator('#psSaved').getByRole('button', { name: 'View in vault' }).click();
  const entry = page.locator('#logins li');
  await expect(entry).toHaveCount(1);
  await expect(entry).toContainText(`PacShare ${id} · Message`);
  await expect(entry.getByRole('button', { name: /^Share/ })).toHaveCount(0);
  await expect(entry).not.toContainText(pickup);
  const read = async (label: string) => {
    await entry.locator('.cred', { hasText: label }).getByRole('button', { name: /^Copy/ }).click();
    return page.evaluate(() => navigator.clipboard.readText());
  };
  await expect.poll(() => read('Pickup password')).toBe(pickup);
  await expect.poll(() => read('Encryption password')).toBe('encrypt-pass-22');

  // Renaming keeps both passwords, and offers no field that would change them.
  await entry.getByRole('button', { name: /^Edit/ }).click();
  await expect(page.locator('#loginPass, #loginUser')).toHaveCount(0);
  await page.locator('#loginName').fill('For Ghost Byte');
  await page.locator('#loginSave').click();
  await expect(entry).toContainText('For Ghost Byte');
  await expect.poll(() => read('Pickup password')).toBe(pickup);
  await expect.poll(() => read('Encryption password')).toBe('encrypt-pass-22');
  await synced(page);
  const stored = await dumpStorage(page);
  expect(stored).not.toContain(JSON.stringify(pickup).slice(1, -1));
  expect(stored).not.toContain('encrypt-pass-22');

  await openApp(page, '?pw=direct-signedout', hash, { profile: false });
  await page.locator('#pkPickup').fill(pickup);
  await page.locator('#pkOpen').click();
  await page.locator('#pkEnc').fill('encrypt-pass-22');
  await page.locator('#pkDecrypt').click();
  await expect(page.locator('#pkText')).toHaveText('from the vault');
});

test('saved passwords are deleted when the share is revoked, and nothing else is', async ({ page }) => {
  await openApp(page);
  await addLogin(page, 'itch.io', 'fox', 'pw-pw-pw-1');
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text', release: true });
  await keep(page, 'Always');
  await page.locator('#psText').fill('one');
  await typed(page);
  await build(page);
  await expect(page.locator('#psSaved')).toContainText(/until \d{4}-\d\d-\d\d/);
  await pane(page, 'logins');
  const pairs = page.locator('#logins li', { hasText: 'PacShare' });
  await expect(pairs).toContainText(/deleted on \d{4}-\d\d-\d\d/);
  await openTab(page, 'share');
  await hold(page, page.locator('#shares').getByRole('button', { name: 'Revoke' }));
  await expect(page.locator('#pastBtn')).toBeVisible();
  await pane(page, 'logins');
  await expect(page.locator('#logins li')).toHaveCount(1);
  await expect(page.locator('#logins li')).toContainText('itch.io');
  // Gone for good, not just from this screen.
  await synced(page);
  await lock(page);
  await unlock(page, PASS);
  await pane(page, 'logins');
  await expect(page.locator('#logins li')).toHaveCount(1);
});

test('saved passwords are deleted once the share expires, also after a rename', async ({ page }) => {
  await page.clock.install();
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text', release: false });
  await keep(page, 'Always');
  await page.locator('#psText').fill('one');
  await typed(page);
  await build(page);
  await pane(page, 'logins');
  await page.getByRole('button', { name: /^Edit PacShare/ }).click();
  await page.locator('#loginName').fill('For Ghost Byte');
  await page.locator('#loginSave').click();
  await expect(page.locator('#logins li')).toContainText('For Ghost Byte');
  await synced(page);
  await page.clock.fastForward(6 * 86_400_000);
  await unlock(page, PASS);
  await pane(page, 'logins');
  await expect(page.locator('#logins li')).toHaveCount(1);
  await synced(page);
  await page.clock.fastForward(2 * 86_400_000);
  await unlock(page, PASS);
  await pane(page, 'logins');
  await expect(page.locator('#s-vault')).toContainText('No logins yet');
});

test('the setting decides whether passwords are saved, and is remembered', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text', release: false });
  const share = async (generate: boolean) => {
    await page.locator('#psText').fill('x');
    await typed(page);
    if (generate) {
      await page.locator('#psEncGen').click();
      await expect(page.locator('#psEnc')).toHaveValue(/^.{20}$/);
    }
    await build(page);
    const saved = await page.locator('#psSaved').count();
    if (!saved) await expect(page.locator('#psMade')).toContainText("aren't saved");
    await page.locator('#psAgain').click();
    return saved;
  };
  expect(await share(false)).toBe(0);
  await keep(page, 'Always');
  expect(await share(false)).toBe(1);
  await keep(page, 'Never');
  expect(await share(true)).toBe(0);
  await pane(page, 'logins');
  await expect(page.locator('#logins li')).toHaveCount(1);
  await synced(page);
  await lock(page);
  await unlock(page, PASS);
  await openTab(page, 'share');
  await page.locator('#psSettingsBtn').click();
  await expect(page.getByRole('radio', { name: 'Never', exact: true })).toBeChecked();
});

test('pickup page: the app header, its easter egg, errors at their step, copy and start over', async ({
  page,
  browser,
}) => {
  await openApp(page);
  await openTab(page, 'share');
  await shareSettings(page, { kind: 'Text', release: true });
  await page.locator('#psText').fill('<b>high</b> score');
  await typed(page);
  const hash = await build(page);

  const ctx = await browser.newContext();
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write']);
  const r = await ctx.newPage();
  await openApp(r, '?pw=direct-signedout', '', { profile: false });
  await expect(r.locator('#pickup .ver')).toBeVisible();
  // All at once: the clicks count only when they are quick.
  await r.locator('#mascot').evaluate((b) => {
    for (let i = 0; i < 5; i++) (b as HTMLElement).click();
  });
  await expect(r.locator('.toasts')).toContainText('You cracked the lock!');

  const errAt = (n: number) =>
    r
      .locator('.step')
      .nth(n - 1)
      .locator('#pkErr');
  await r.locator('#pkLink').press('Enter');
  await expect(errAt(1)).toContainText('Paste the whole PacShare link');
  await r.locator('#pkLink').fill(`paccrypt.example/${hash}`);
  await r.locator('#pkLink').press('Enter');
  await expect(r.locator('#pkErr')).toHaveCount(0);
  await r.locator('#pkPickup').fill('wrong');
  await r.locator('#pkPickup').press('Enter');
  await expect(errAt(2)).toContainText("didn't work");
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkPickup').press('Enter');
  await r.locator('#pkCode').fill('AAA');
  await r.locator('#pkCode').press('Enter');
  await expect(errAt(3)).toContainText('10 characters');
  await page.locator('#shares').getByRole('button', { name: 'Show release code' }).click();
  await r.locator('#pkCode').fill((await page.locator('[data-release-code]').textContent())!);
  await r.locator('#pkCode').press('Enter');
  await r.locator('#pkEnc').fill('nope-nope');
  await r.locator('#pkEnc').press('Enter');
  await expect(errAt(4)).toContainText("didn't work");
  await r.locator('#pkEnc').fill('encrypt-pass-22');
  await r.locator('#pkEnc').press('Enter');
  // Shown as text, never as HTML.
  await expect(r.locator('#pkText')).toHaveText('<b>high</b> score');
  await r.locator('#pkCopy').click();
  await expect(r.locator('.toasts')).toContainText('Message copied');
  expect(await r.evaluate(() => navigator.clipboard.readText())).toBe('<b>high</b> score');
  await r.getByRole('button', { name: 'Start over' }).click();
  await expect(r.locator('#pkLink')).toBeVisible();
  await expect(r.locator('#pickup')).not.toContainText('high');
  await ctx.close();
});
