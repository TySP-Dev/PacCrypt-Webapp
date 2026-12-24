import { test, expect, openApp, openTab } from './fixtures';

test.describe('Secure Chat Share', () => {
  test('two players swap key cards, chat encrypted and send a live file', async ({ browser }) => {
    test.setTimeout(120_000);
    // One browser context: the mock SDK links tabs through BroadcastChannel.
    const ctx = await browser.newContext();
    const a = await ctx.newPage();
    const b = await ctx.newPage();
    await openApp(a, '?pw=framed&as=pixelfox');
    await openApp(b, '?pw=framed&as=ghostbyte');

    await openTab(a, 'share');
    await a.locator('[data-friend="ghostbyte"]').click();
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('no key yet');

    await openTab(b, 'share');
    await b.locator('[data-friend="pixelfox"]').click();
    // B pins A's card from history; A pins B's card when it arrives.
    await expect(b.locator('[data-friend="pixelfox"]')).toContainText('key pinned');
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');

    const secret = 'The jam server password is in the vault note.';
    await a.locator('#compose').fill(secret);
    await expect(a.locator('#chunkTxt')).toContainText('Sends as 1 chat message');
    await a.locator('#chatSend').click();
    await expect(b.locator('#bubbles .bub.in')).toContainText(secret);
    await expect(b.locator('#bubbles .bub.in .meta')).toContainText('signature ok');

    // Patchwork chat only ever saw ciphertext.
    const raw = await a.evaluate(() =>
      JSON.stringify(Object.entries(localStorage).filter(([k]) => k.includes('chat:'))),
    );
    expect(raw).toContain('🔒pc1.');
    expect(raw).not.toContain('jam server');

    // Safety numbers agree on both sides.
    await a.locator('#safetyBtn').click();
    await b.locator('#safetyBtn').click();
    const na = await a.locator('#safetyNumber').textContent();
    expect(na).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(await b.locator('#safetyNumber').textContent()).toBe(na);
    await a.locator('#safetyMatch').click();
    await expect(a.locator('#verifiedTag')).toBeVisible();

    // Live transfer through a relay room.
    const body = 'sprite pack '.repeat(3000); // ~36 KB → 5 segments
    const chooser = a.waitForEvent('filechooser');
    await a.locator('#chatLive').click();
    await (
      await chooser
    ).setFiles({ name: 'sprites.txt', mimeType: 'text/plain', buffer: Buffer.from(body) });
    const incoming = b.locator('#transfers [data-xfer]');
    await expect(incoming).toHaveAttribute('data-state', 'offered');
    await incoming.locator('[data-accept]').click();
    await expect(incoming).toHaveAttribute('data-state', 'complete', { timeout: 30_000 });
    await expect(a.locator('#transfers [data-xfer]')).toHaveAttribute('data-state', 'complete');
    await b.bringToFront(); // a background tab can't start a download on mobile
    const dl = b.waitForEvent('download');
    await incoming.locator('[data-save]').click();
    const file = await dl;
    expect(file.suggestedFilename()).toBe('sprites.txt');
    const { readFileSync } = await import('node:fs');
    expect(readFileSync((await file.path())!, 'utf8')).toBe(body);
    await ctx.close();
  });

  test('a changed key pauses sending until it is accepted', async ({ browser }) => {
    test.setTimeout(120_000);
    const ctx = await browser.newContext();
    const a = await ctx.newPage();
    const b = await ctx.newPage();
    await openApp(a, '?pw=framed&as=pixelfox');
    await openApp(b, '?pw=framed&as=ghostbyte');
    await openTab(a, 'share');
    await a.locator('[data-friend="ghostbyte"]').click();
    await openTab(b, 'share');
    await b.locator('[data-friend="pixelfox"]').click();
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');

    // ghostbyte makes a new chat identity key (as after a profile reset).
    await b.locator('#rotateKey').hover();
    await b.mouse.down();
    await b.waitForTimeout(1800);
    await b.mouse.up();

    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key changed');
    await expect(a.locator('#keyChanged')).toBeVisible();
    await a.locator('#compose').fill('hello?');
    await expect(a.locator('#chatSend')).toBeDisabled();
    await a.locator('#keyAccept').click();
    await expect(a.locator('#keyChanged')).toHaveCount(0);
    await expect(a.locator('#chatSend')).toBeEnabled();
    await a.locator('#chatSend').click();
    await expect(b.locator('#bubbles .bub.in', { hasText: 'hello?' })).toBeVisible();
    await ctx.close();
  });

  test('refused consent explains and can ask again', async ({ page }) => {
    await openApp(page, '?pw=framed&consent=no');
    await openTab(page, 'share');
    await expect(page.locator('#chatGate')).toContainText('said no');
    await expect(page.locator('#chatAskAgain')).toBeVisible();
  });

  test('guests see the account gate', async ({ page }) => {
    await openApp(page, '?pw=off');
    await openTab(page, 'share');
    await expect(page.locator('#chatShare')).toContainText('needs a Patchwork account');
  });
});
