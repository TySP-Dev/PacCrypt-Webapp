import AxeBuilder from '@axe-core/playwright';
import { test, expect, openApp, openTab } from './fixtures';

const TABS = ['home', 'vault', 'share', 'tools', 'me'] as const;

async function audit(page: import('@playwright/test').Page, where: string) {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  const issues = r.violations.map(
    (v) =>
      `${where}: ${v.id} (${v.impact}) ×${v.nodes.length}: ${v.nodes
        .slice(0, 3)
        .map((n) => n.target.join(' '))
        .join(' | ')}`,
  );
  return issues;
}

test('no WCAG A/AA violations on any tab or the lock screen', async ({ page }) => {
  test.setTimeout(90_000);
  const issues: string[] = [];
  // Reduced motion: entrance fades would otherwise be sampled mid-animation.
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openApp(page, '?pw=framed', '', { profile: false });
  issues.push(...(await audit(page, 'create')));
  await openApp(page);
  for (const t of TABS) {
    await openTab(page, t);
    issues.push(...(await audit(page, t)));
  }
  expect(issues, issues.join('\n')).toEqual([]);
});

test('the unlock, lock and guest screens pass too', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await openApp(page);
  await page.locator('#lockBtn').click();
  await page.locator('#vPass').waitFor();
  const issues = await audit(page, 'unlock');
  await openApp(page, '?pw=off');
  issues.push(...(await audit(page, 'guest')));
  expect(issues, issues.join('\n')).toEqual([]);
});
