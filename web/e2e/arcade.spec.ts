import { test, expect, openApp, openTab } from './fixtures';

test('Bit Heist: play, pause, end the run and post to the board', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await expect(page.locator('#arcBoard li[data-user="ghostbyte"]')).toBeVisible();
  await page.locator('#arcPlay').click();
  const game = page.locator('#bitHeist');
  await expect(game).toHaveAttribute('data-phase', 'playing', { timeout: 10_000 });
  await page.locator('#bitHeist [data-dir="left"]').click();
  await expect
    .poll(async () => Number(await page.locator('#arcScore').textContent()), { timeout: 10_000 })
    .toBeGreaterThan(0);

  await page.locator('#arcPause').click();
  await expect(game).toHaveAttribute('data-phase', 'paused');
  const frozen = await page.locator('#arcScore').textContent();
  await page.waitForTimeout(500);
  await expect(page.locator('#arcScore')).toHaveText(frozen!);
  await page.locator('#arcPause').click();
  await expect(game).not.toHaveAttribute('data-phase', 'paused');

  await page.locator('#arcQuit').click();
  await expect(game).toHaveAttribute('data-phase', 'over');
  await expect(page.locator('#arcResult')).toContainText('New best');
  await expect(page.locator('#arcBoard li[data-user="pixelfox"]')).toBeVisible();
  await expect(page.locator('#arcAgain')).toBeVisible();
});

test('the arcade respects enablePacman', async ({ page }) => {
  await openApp(page, '?pw=framed&set.enablePacman=false');
  await openTab(page, 'tools');
  await expect(page.locator('#arcOff')).toBeVisible();
  await expect(page.locator('#arcPlay')).toHaveCount(0);
});

test('guests can play but are asked to sign in to post', async ({ page }) => {
  await openApp(page, '?pw=off');
  await openTab(page, 'tools');
  await page.locator('#arcPlay').click();
  await expect(page.locator('#bitHeist')).toHaveAttribute('data-phase', 'playing', { timeout: 10_000 });
  await page.locator('#bitHeist [data-dir="right"]').click();
  await expect
    .poll(async () => Number(await page.locator('#arcScore').textContent()), { timeout: 10_000 })
    .toBeGreaterThan(0);
  await page.locator('#arcQuit').click();
  await expect(page.locator('#arcResult')).toContainText('Sign in to Patchwork to post');
});
