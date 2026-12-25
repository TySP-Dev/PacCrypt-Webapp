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

test('the game fills its card, and the board fits in the window', async ({ page, isMobile }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('#arcPlay').click();
  await page.locator('#bitHeist canvas').waitFor();
  const sizes = isMobile
    ? [
        [360, 740],
        [412, 900],
        [740, 360],
      ]
    : [
        [1920, 1080],
        [1440, 900],
        [1280, 720],
        [1120, 800],
        [1000, 800],
        [1280, 560],
      ];
  for (const [width, height] of sizes as [number, number][]) {
    await page.setViewportSize({ width, height });
    await expect
      .poll(
        () =>
          page.evaluate(() => {
            const box = (s: string) => document.querySelector(s)!.getBoundingClientRect();
            const [game, wrap, canvas] = [box('#bitHeist'), box('.arcwrap'), box('.arcwrap canvas')];
            const beside = document.querySelector('.heist.beside') ? box('#arcPad').right : wrap.right;
            return {
              left: Math.round(wrap.left - game.left),
              right: Math.round(game.right - beside),
              frame: Math.round(wrap.width - canvas.width),
              below: Math.round(wrap.height - canvas.height),
              fits: wrap.height < Math.max(innerHeight - 90, 280),
            };
          }),
        { message: `${width}×${height}` },
      )
      .toEqual({ left: 0, right: 0, frame: 4, below: 4, fits: true });
  }
});
