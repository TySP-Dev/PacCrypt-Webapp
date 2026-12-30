import { test, expect, openApp, openSettings, openTab, PASS } from './fixtures';
import {
  addLogin,
  addNote,
  deviceWith,
  hold,
  lock,
  pane,
  readSlots,
  synced,
  textShare,
  unlock,
  watchErrors,
} from './helpers';
import type { Page } from '@playwright/test';

// Attacks from outside the app: hostile storage, crafted links, a hostile chat peer, PIN guessing.
// The byte-level fuzzing of each format is in crates/paccrypt-core/tests/attacks.rs.

type Sdk = {
  Patchwork: {
    chat: {
      send(id: string, text: string): Promise<unknown>;
      history(id: string): Promise<{ text: string }[]>;
    };
  };
};
const rawSend = (p: Page, conv: string, text: string) =>
  p.evaluate(
    ([c, t]) => (window as unknown as Sdk).Patchwork.chat.send(c!, t!).then(() => true),
    [conv, text],
  );
const history = (p: Page, conv: string) =>
  p.evaluate(
    (c) => (window as unknown as Sdk).Patchwork.chat.history(c).then((h) => h.map((m) => m.text)),
    conv,
  );

test.describe('hostile storage', () => {
  test('swapped slots do not open, stay read-only and are left untouched', async ({ page, browser }) => {
    await openApp(page);
    await addLogin(page, 'itch.io', 'fox', 'pw-1234-abc');
    await addNote(page, 'title', 'body');
    await synced(page);
    const slots = await readSlots(page);
    [slots.vault, slots.notes] = [slots.notes!, slots.vault!];
    const d = await deviceWith(browser, slots);
    await openApp(d, '?pw=framed', '', { profile: false });
    await unlock(d, PASS);
    await expect(d.getByText(/couldn't be opened/).first()).toBeVisible();
    await pane(d, 'logins');
    await expect(d.locator('#logins li')).toHaveCount(0);
    await lock(d);
    const after = await readSlots(d);
    expect(after.vault!.data).toEqual(slots.vault!.data);
    expect(after.notes!.data).toEqual(slots.notes!.data);
  });

  test('a damaged keyring fails cleanly', async ({ page, browser }) => {
    await openApp(page);
    await synced(page);
    const slots = await readSlots(page);
    const w = slots.keyring!.data.wrap_pmk ?? slots.keyring!.data.wrapPmk;
    const ct = (w as { ct: string }).ct;
    (w as { ct: string }).ct = (ct[0] === 'A' ? 'B' : 'A') + ct.slice(1);
    const d = await deviceWith(browser, slots);
    const errors = watchErrors(d);
    await openApp(d, '?pw=framed', '', { profile: false });
    await d.locator('#pass').fill(PASS);
    await d.locator('#unlockBtn').click();
    await expect(d.locator('#vPass [role=alert]')).toBeVisible();
    await expect(d.locator('#dock')).toHaveCount(0);
    expect(errors.filter((e) => e.startsWith('uncaught'))).toEqual([]);
  });

  test('a keyring asking for 4 GB of Argon2 memory is refused at once', async ({ page, browser }) => {
    await openApp(page);
    await synced(page);
    const slots = await readSlots(page);
    (slots.keyring!.data.kdf as { m: number }).m = 4 * 1024 * 1024;
    const d = await deviceWith(browser, slots);
    await openApp(d, '?pw=framed', '', { profile: false });
    await d.locator('#pass').fill(PASS);
    const t0 = Date.now();
    await d.locator('#unlockBtn').click();
    await expect(d.locator('#vPass [role=alert]')).toBeVisible({ timeout: 5_000 });
    expect(Date.now() - t0).toBeLessThan(5_000);
  });

  test("one account's saves never open under another account", async ({ page, browser }) => {
    await openApp(page);
    await synced(page);
    const d = await deviceWith(browser, await readSlots(page), 'pwmock:saves:ghostbyte');
    await openApp(d, '?pw=framed&as=ghostbyte', '', { profile: false });
    await d.locator('#pass').fill(PASS);
    await d.locator('#unlockBtn').click();
    await expect(d.locator('#vPass [role=alert]')).toContainText("didn't work");
  });
});

test('PIN guessing stops at five and destroys the quick-unlock record', async ({ page }) => {
  await openApp(page);
  await openSettings(page, 'security');
  await page.locator('label:has(#pinSwitch)').click();
  await page.locator('#pinNew').fill('482913');
  await page.locator('#pinNew2').fill('482913');
  await page.locator('#pinSave').click();
  await expect(page.locator('#securityMsg')).toContainText('Quick unlock is on');
  await lock(page);
  for (let i = 0; i < 5; i++) {
    await expect(page.locator('#pad button').first()).toBeEnabled();
    await page.keyboard.type(`00000${i}`);
    if (i < 4) await expect(page.locator('#vPin [role=alert]')).toContainText(`${4 - i} tr`);
  }
  await expect(page.locator('#vPass')).toBeVisible();
  await page.reload();
  await expect(page.locator('#vPass')).toBeVisible();
  await expect(page.getByRole('button', { name: /Use PIN/ })).toHaveCount(0);
});

test.describe('crafted PacShare links', () => {
  test('damaged and nonsense links give an error, never a crash', async ({ page, browser }) => {
    await openApp(page);
    const good = await textShare(page, 'payload', { release: false });
    const mid = Math.floor(good.length / 2);
    const flip = (s: string, i: number) => s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1);
    const r = await (await browser.newContext()).newPage();
    const errors = watchErrors(r);
    await openApp(r, '?pw=visitor', '', { profile: false });
    for (const bad of [
      '#ps1.',
      '#ps1.AAAA',
      '#ps1.%%%<script>',
      `#ps1.${'A'.repeat(20_000)}`,
      good.slice(0, 40),
      flip(good, 70),
      flip(good, mid),
      flip(good, good.length - 6),
    ]) {
      await r.locator('#pkLink').fill(bad);
      await r.getByRole('button', { name: 'Continue', exact: true }).click();
      // One that isn't a link at all is turned away before asking for a password.
      await expect(r.locator('#pkErr, #pkPickup').first()).toBeVisible();
      if (await r.locator('#pkErr').isVisible()) continue;
      await r.locator('#pkPickup').fill('pickup-pass-1');
      await r.locator('#pkOpen').click();
      const stage = r.locator('#pkErr, #pkEnc');
      await expect(stage.first()).toBeVisible();
      if (await r.locator('#pkEnc').isVisible()) {
        await r.locator('#pkEnc').fill('encrypt-pass-22');
        await r.locator('#pkDecrypt').click();
      }
      await expect(r.locator('#pkErr')).toBeVisible();
      await expect(r.locator('#pkText')).toHaveCount(0);
      await r.getByRole('button', { name: 'Start over' }).click();
    }
    expect(errors.filter((e) => e.startsWith('uncaught'))).toEqual([]);
  });

  test('a link never signs you in, unlocks you or reaches the vault', async ({ page }) => {
    await openApp(page);
    const hash = await textShare(page, 'x', { release: false });
    // A fresh start of the app: only the hash differs, so leave the page first.
    await page.goto('about:blank');
    await openApp(page, '?pw=framed', hash, { profile: false });
    await expect(page.locator('#pickup')).toBeVisible();
    await expect(page.locator('#dock')).toHaveCount(0);
    await page.getByRole('button', { name: /Continue to PacCrypt/ }).click();
    await expect(page.locator('#vPass')).toBeVisible();
  });
});

test('a hostile chat peer cannot forge, replay or crash the inbox', async ({ browser }) => {
  test.setTimeout(120_000);
  const ctx = await browser.newContext();
  const a = await ctx.newPage();
  const b = await ctx.newPage();
  const errors = watchErrors(a);
  await openApp(a, '?pw=framed&as=pixelfox');
  await openApp(b, '?pw=framed&as=ghostbyte');
  const conv = 'dm:ghostbyte+pixelfox';
  await openTab(a, 'share');
  await a.locator('[data-friend="ghostbyte"]').click();
  await openTab(b, 'share');
  await b.locator('[data-friend="pixelfox"]').click();
  await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');
  await expect(b.locator('[data-friend="pixelfox"]')).toContainText('key pinned');

  // One real message to capture.
  await b.locator('#compose').fill('genuine');
  await b.locator('#chatSend').click();
  const bubbles = a.locator('#bubbles .bub.in');
  await expect(bubbles).toHaveCount(1);
  const real = (await history(b, conv)).filter((t) => t.startsWith('PCMSG1.')).at(-1)!;
  const cards = (await history(b, conv)).filter((t) => t.startsWith('PCKEY1.'));

  // Replay: the same envelope again is shown once.
  await rawSend(b, conv, real);
  // Tampered under a fresh id: shown as a warning, never as text.
  const [id, pos, part] = real.slice('PCMSG1.'.length).split('.') as [string, string, string];
  const newId = id.replace(/^./, (c) => (c === '0' ? '1' : '0'));
  await rawSend(b, conv, `PCMSG1.${newId}.${pos}.${part.slice(0, -4)}AAAA`);
  // pixelfox's own key card sent back by ghostbyte must not replace ghostbyte's key.
  for (const c of cards) await rawSend(b, conv, c);
  await expect(a.locator('#bubbles .bub.in', { has: a.locator('[data-icon="warn"]') })).toHaveCount(1, {
    timeout: 15_000,
  });
  await a.waitForTimeout(12_500); // the platform allows 6 messages per 12 s
  for (const junk of ['PCMSG1.', 'PCMSG1.x.1/99999.AA', 'PCMSG1.x.0/0.AA', 'PCMSG1.y.-1/2.AA', 'PCKEY1.AAAA'])
    await rawSend(b, conv, junk);
  await a.waitForTimeout(500);
  await expect(bubbles).toHaveCount(2);
  await expect(a.locator('#bubbles .bub.in', { hasText: 'genuine' })).toHaveCount(1);
  await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');
  await expect(a.locator('#keyChanged')).toHaveCount(0);

  // And the conversation still works.
  await a.waitForTimeout(8_000);
  await b.locator('#compose').fill('still fine');
  await b.locator('#chatSend').click();
  await expect(a.locator('#bubbles .bub.in', { hasText: 'still fine' })).toBeVisible({ timeout: 20_000 });
  expect(errors.filter((e) => e.startsWith('uncaught'))).toEqual([]);
  await ctx.close();
});

test('hostile game settings are ignored', async ({ page }) => {
  const evil = encodeURIComponent('red;background:url(//evil.example)');
  await openApp(page, `?pw=framed&set.accent=${evil}&set.pbkdf2Iterations=1&set.chatMaxChunks=99999`);
  const accent = await page.evaluate(() =>
    getComputedStyle(document.documentElement).getPropertyValue('--accent'),
  );
  expect(accent).not.toContain('evil');
  await openTab(page, 'share');
  await page.locator('[data-friend="ghostbyte"]').click();
  await expect(page.locator('#chunkTxt')).toContainText('max 8');
});

test('revoking other devices shuts out a stolen copy of the old keyring', async ({ page, browser }) => {
  await openApp(page);
  await addNote(page, 'before', 'old');
  await synced(page);
  const stolen = await readSlots(page);
  await openSettings(page, 'security');
  await hold(page, page.locator('#revokeAll'));
  await page.locator('#recCode').waitFor({ timeout: 30_000 });
  const code = (await page.locator('#recCode code').allTextContents()).at(-1)!;
  await page.locator('#recConfirm').fill(code);
  await page.locator('#recDone').click();
  await addNote(page, 'after', 'new secret');
  await synced(page);
  // The thief has the old keyring and the passphrase, and fetches today's slots.
  const now = await readSlots(page);
  const d = await deviceWith(browser, { ...now, keyring: stolen.keyring! });
  await openApp(d, '?pw=framed', '', { profile: false });
  await d.locator('#pass').fill(PASS);
  await d.locator('#unlockBtn').click();
  await expect(d.getByText(/couldn't be opened/).first()).toBeVisible({ timeout: 15_000 });
  await pane(d, 'notes');
  await expect(d.locator('#notes .note')).toHaveCount(0);
});
