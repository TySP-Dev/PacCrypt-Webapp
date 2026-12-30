import type { Page } from '@playwright/test';
import { test, expect, openApp, openTab, PASS } from './fixtures';
import { addLogin, addNote, addTotp, addWifi, hold, lock, pane, synced, textShare, unlock } from './helpers';
import { totp } from './totp';

/**
 * What keeps PacCrypt feeling quick. These check the causes (work done while nothing happens),
 * not timings, which depend on the machine.
 */

const SECRET = 'JBSWY3DPEHPK3PXP';

/** Counts every call the page makes to the crypto worker, by name. */
async function countCalls(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { calls: Record<string, number> };
    w.calls = {};
    const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
    Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
      const m = (a[0] as { method?: string }).method;
      if (m) w.calls[m] = (w.calls[m] ?? 0) + 1;
      return post.apply(this, a);
    } as typeof Worker.prototype.postMessage;
  });
  return (method: string) =>
    page.evaluate((m) => (window as unknown as { calls: Record<string, number> }).calls[m] ?? 0, method);
}

test('nothing on any tab animates its layout, and cards do not blur what is behind them', async ({
  page,
}) => {
  await openApp(page);
  await addTotp(page, SECRET, 'GitHub', 'pixelfox');
  await synced(page);
  for (const t of ['home', 'vault', 'share', 'tools', 'me'] as const) {
    await openTab(page, t);
    const bad = await page.evaluate(() => {
      const cheap = ['transform', 'opacity', 'offsetDistance'];
      const out = document.getAnimations().flatMap((a) => {
        const e = a.effect as KeyframeEffect;
        if (e.getTiming().iterations !== Infinity) return [];
        const props = new Set(e.getKeyframes().flatMap((f) => Object.keys(f)));
        for (const k of ['offset', 'easing', 'composite', 'computedOffset', ...cheap]) props.delete(k);
        return [...props].map((p) => `${(e.target as Element).className}: ${p}`);
      });
      for (const e of document.querySelectorAll('.glass, .chip, .bgfx'))
        if (getComputedStyle(e).backdropFilter !== 'none') out.push(`${e.className}: backdrop blur`);
      return out;
    });
    expect(bad, t).toEqual([]);
  }
  await expect(page.locator('#syncChip')).toHaveAttribute('data-status', 'Synced');
});

test('the countdown runs without asking for the code every second, and the code is always right', async ({
  page,
}) => {
  const calls = await countCalls(page);
  await page.clock.install();
  await openApp(page);
  await addTotp(page, SECRET, 'GitHub', 'pixelfox');
  await pane(page, 'codes');
  const code = page.locator('#totp [data-code]');
  const right = async () => {
    const [shown, now] = [
      (await code.textContent())!.replace(/\s/g, ''),
      await page.evaluate(() => Date.now()),
    ];
    return shown === totp(SECRET, now / 1000);
  };
  await expect.poll(right).toBe(true);

  const before = await calls('vaultTotpCodes');
  const left = page.locator('#totp .ring span');
  const first = await left.textContent();
  await page.clock.runFor(5_000);
  await expect(left).not.toHaveText(first!);
  // One more at most, when a code happened to run out in between.
  expect((await calls('vaultTotpCodes')) - before).toBeLessThanOrEqual(1);

  // Into the next code, and after a sleep that skipped several.
  await page.clock.runFor(31_000);
  await expect.poll(right).toBe(true);
  await page.clock.fastForward('03:07');
  await page.clock.runFor(1_000);
  await expect.poll(right).toBe(true);

  // A new entry shows its code at once.
  await addTotp(page, 'KRSXG5CTMVRXEZLU', 'Mail', 'pixelfox');
  await expect(page.locator('#totp .acct', { hasText: 'Mail' }).locator('[data-code]')).toHaveText(
    /^\d{3} \d{3}$/,
  );
});

test('a tab opens at the top at once, and a chosen card is still scrolled to', async ({ page, isMobile }) => {
  await openApp(page);
  await openTab(page, 'me');
  await page.evaluate(() => window.scrollTo(0, 600));
  await openTab(page, 'tools');
  expect(await page.evaluate(() => window.scrollY)).toBe(0);
  if (isMobile) return; // the side panels are for wide screens
  await page
    .locator('.side')
    .getByRole('button', { name: /Backup file/ })
    .click();
  await expect
    .poll(() =>
      page.locator('#backupCard').evaluate((e) => {
        const r = e.getBoundingClientRect();
        // It is the last card, so it can't reach the top, but it has to clear the dock.
        return r.top >= 0 && r.bottom <= document.getElementById('dock')!.getBoundingClientRect().top;
      }),
    )
    .toBe(true);
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0);
});

test('a wrong passphrase opens nothing, and the right one works after it', async ({ page }) => {
  const calls = await countCalls(page);
  await openApp(page);
  await addLogin(page, 'itch.io', 'fox', 'pw-pw-pw-1');
  await synced(page);
  await page.reload();
  await page.locator('#pass').fill('not my passphrase');
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#vPass [role=alert]')).toBeVisible();
  // The saves may have arrived already, but only as ciphertext: none was handed over to be opened.
  expect(await calls('profileLoad')).toBe(0);
  expect(await calls('profileView')).toBe(0);
  await unlock(page, PASS);
  await pane(page, 'logins');
  await expect(page.locator('#logins li')).toHaveCount(1);
});

for (const how of ['fails', 'is slow'] as const)
  test(`unlocking when loading the saves ${how}`, async ({ page }) => {
    await openApp(page);
    await addLogin(page, 'itch.io', 'fox', 'pw-pw-pw-1');
    await synced(page);
    await lock(page);
    await page.evaluate((h) => {
      const s = (window as unknown as { Patchwork: { saves: { list: () => Promise<unknown> } } }).Patchwork
        .saves;
      const list = s.list;
      s.list = () =>
        h === 'fails'
          ? Promise.reject(Object.assign(new Error('unavailable'), { code: 'unavailable' }))
          : new Promise((r) => setTimeout(r, 1500)).then(list);
    }, how);
    await unlock(page, PASS);
    await pane(page, 'logins');
    await expect(page.locator('#logins li')).toContainText('itch.io');
  });

test('the edit form is as wide as the list it stands in', async ({ page }) => {
  await openApp(page);
  await addLogin(page, 'itch.io', 'fox', 'pw-pw-pw-1');
  await addWifi(page, 'Arcade', 'insert-coin');
  await addNote(page, 'Note', 'body');
  const same = async (form: string, box: string) => {
    const [f, b] = [await page.locator(form).boundingBox(), await page.locator(box).boundingBox()];
    expect(Math.abs(f!.width - b!.width), form).toBeLessThanOrEqual(6);
  };
  await pane(page, 'logins');
  await page.getByRole('button', { name: 'Edit itch.io' }).click();
  await same('#loginForm', '#logins');
  await pane(page, 'wifi');
  await page.getByRole('button', { name: 'Edit Arcade' }).click();
  await same('#wifi .entryform', '#wifi');
  await pane(page, 'notes');
  await page.locator('#notes .note').click();
  await same('.vpane .entryform, .vpane .sub', '#notes');
});

test('only active shares show; revoked and expired ones wait behind Past shares', async ({ page }) => {
  await page.clock.install();
  await openApp(page);
  await textShare(page, 'one');
  await expect(page.locator('#pastBtn')).toHaveCount(0);
  await page.locator('#psAgain').click();
  await textShare(page, 'two');
  const active = page.locator('#shares .share');
  await expect(active).toHaveCount(2);
  await hold(page, active.first().getByRole('button', { name: 'Revoke' }));
  await expect(active).toHaveCount(1);
  const past = page.locator('#pastBtn');
  await expect(past).toHaveText(/Past shares · 1/);
  await expect(past).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('#pastShares')).toHaveCount(0);
  await past.click();
  await expect(page.locator('#pastShares .share')).toContainText('revoked');
  // Collapsed again on the next visit.
  await openTab(page, 'home');
  await openTab(page, 'share');
  await expect(past).toHaveAttribute('aria-expanded', 'false');

  // A week later the other one has run out: PacCrypt locked itself meanwhile.
  await synced(page);
  await page.clock.fastForward(8 * 86_400_000);
  await expect(page.locator('#lock')).toBeVisible();
  await unlock(page, PASS);
  await expect(page.locator('.side', { hasText: 'Shares waiting' })).toHaveCount(0);
  await openTab(page, 'share');
  await expect(page.locator('#shares')).toHaveText('No active shares.');
  await expect(past).toHaveText(/Past shares · 2/);
  await past.click();
  await expect(page.locator('#pastShares .share .pill')).toHaveText(['revoked', 'expired']);
});
