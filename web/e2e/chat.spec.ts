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
    expect(raw).toContain('PCMSG1.');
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
    // Hold until it reports success, however busy the machine is.
    await expect(b.getByText('New chat key made and sent')).toBeVisible({ timeout: 15_000 });
    await b.mouse.up();

    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key changed', { timeout: 15_000 });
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

  test('a new key reaches a friend who has not sent theirs yet', async ({ browser }) => {
    const ctx = await browser.newContext();
    const b = await ctx.newPage();
    await openApp(b, '?pw=framed&as=ghostbyte');
    await openTab(b, 'share');
    await b.locator('[data-friend="pixelfox"]').click();
    await b.locator('#rotateKey').hover();
    await b.waitForTimeout(1500);
    await b.mouse.down();
    await expect(b.getByText('New chat key made and sent')).toBeVisible({ timeout: 15_000 });
    await b.mouse.up();
    await b.waitForTimeout(1500);
    const a = await ctx.newPage();
    await openApp(a, '?pw=framed&as=pixelfox');
    await openTab(a, 'share');
    await a.locator('[data-friend="ghostbyte"]').click();
    // pixelfox reads the old card and then the new one, so the change has to be accepted.
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key changed', { timeout: 15_000 });
    await a.locator('#keyAccept').click();
    await a.locator('#compose').fill('new key?');
    await a.locator('#chatSend').click();
    await expect(b.locator('#bubbles .bub.in', { hasText: 'new key?' })).toBeVisible({ timeout: 15_000 });
    await ctx.close();
  });

  test('the radar sweeps, friends drift, and it all holds still with reduced motion', async ({ page }) => {
    await openApp(page, '?pw=framed');
    await openTab(page, 'share');
    const dot = page.locator('.blip[data-u="ghostbyte"]');
    const spot = () => dot.evaluate((e) => (e as HTMLElement).style.transform);
    await expect(dot.locator('.keyed')).toBeVisible();
    const from = await spot();
    await expect.poll(spot).not.toBe(from);
    // The beam comes round and decrypts the name.
    await expect(dot.locator('b')).toHaveText('@ghostbyte', { timeout: 15_000 });

    // The skull's eyes follow the pointer.
    const eyes = () => page.locator('.radar .eyes').evaluate((e) => (e as SVGElement).style.transform);
    const box = (await page.locator('.radar .me').boundingBox())!;
    await page.mouse.move(box.x - 90, box.y - 90);
    await expect.poll(eyes).toBe('translate(-1px, 0px)');
    await page.mouse.move(box.x + 140, box.y + 140);
    await expect.poll(eyes).toBe('translate(1px, 1px)');

    await page.emulateMedia({ reducedMotion: 'reduce' });
    await expect(dot.locator('b')).toBeVisible();
    const held = await spot();
    await page.waitForTimeout(400);
    expect(await spot()).toBe(held);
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
