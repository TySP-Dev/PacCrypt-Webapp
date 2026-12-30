import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { measure, wording } from '../e2e/audit';
import { totp } from '../e2e/totp';
import { cli, expect, openSettings, openTab, signUp, sure, test, visitor } from './fixtures';

/** Axe's rules for WCAG 2.2 AA, the layout and wording checks, and that nothing is wider than the screen. */
async function check(page: Page, where: string): Promise<string[]> {
  await page.waitForTimeout(150);
  const r = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  const out = r.violations.map(
    (v) =>
      `${where}: ${v.id} ${v.nodes
        .slice(0, 3)
        .map((n) => `${n.target.join(' ')} ${n.html.slice(0, 120)}`)
        .join(' | ')}`,
  );
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 800 });
    await page.waitForTimeout(150);
    for (const i of [...(await measure(page)), ...(await wording(page))])
      out.push(`${where} at ${width}: ${i}`);
  }
  await page.setViewportSize({ width: 320, height: 700 });
  const wide = await page.evaluate(() => document.documentElement.scrollWidth);
  if (wide > 320) out.push(`${where}: ${wide} pixels wide on a 320 pixel screen`);
  await page.setViewportSize({ width: 1280, height: 800 });
  return out;
}

test('start, sign-in and public pages', async ({ browser }) => {
  const p = await visitor(browser);
  await p.emulateMedia({ reducedMotion: 'reduce' });
  const bad: string[] = [];
  await p.locator('#vStart').waitFor();
  bad.push(...(await check(p, 'start')));
  await p.locator('#startUp').click();
  bad.push(...(await check(p, 'sign up')));
  await p.goto('/accessibility');
  bad.push(...(await check(p, 'accessibility page')));
  await p.goto('/admin');
  await p.locator('#pgName').waitFor();
  bad.push(...(await check(p, 'admin sign-in')));
  await p.goto('/authorize?client_id=nope&redirect_uri=x');
  await p.getByRole('alert').waitFor();
  bad.push(...(await check(p, 'approval page')));
  expect(bad, bad.join('\n')).toEqual([]);
});

test('account cards, chat and every admin section', async ({ browser }) => {
  test.setTimeout(60_000);
  const p = await visitor(browser);
  await p.emulateMedia({ reducedMotion: 'reduce' });
  const { name } = await signUp(p);
  const bad: string[] = [];
  await openTab(p, 'share');
  await p.locator('#friendName').waitFor();
  const q = await visitor(browser);
  await signUp(q);
  await openTab(q, 'share');
  await q.locator('#friendName').fill(name);
  await q.locator('#friendAdd').click();
  await p.locator('[data-accept-friend]').waitFor();
  bad.push(...(await check(p, 'chat')));
  await openSettings(p, 'keys');
  await p.locator('#keyNew').click();
  bad.push(...(await check(p, 'API keys')));
  for (const s of ['general', 'security', 'data', 'privacy'] as const) {
    await openSettings(p, s);
    bad.push(...(await check(p, `settings ${s}`)));
  }
  await openSettings(p, 'account');
  await p.locator('#tfaOn').click();
  await sure(p, '#tfaSecret');
  const secret = (await p.locator('#tfaSecret').textContent())!.trim();
  bad.push(...(await check(p, 'account')));
  await p.locator('#tfaCode').fill(totp(secret, Date.now() / 1000));
  await p.locator('#tfaSave').click();
  await p.locator('#backupCodes li').first().waitFor();
  bad.push(...(await check(p, 'backup codes')));
  await cli('admin', 'grant', name);
  await p.goto('/admin');
  await p.locator('#admin').waitFor();
  for (const t of await p.getByRole('tab').allTextContents()) {
    await p.getByRole('tab', { name: t, exact: true }).click();
    bad.push(...(await check(p, `admin ${t}`)));
  }
  expect(bad, bad.join('\n')).toEqual([]);
});
