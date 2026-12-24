import { test, expect, openApp, openTab, PASS } from './fixtures';
import { unlock } from './helpers';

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
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('no key');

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
    // ~1 MB, 129 segments: enough to hit the relay's 30-a-second cap if sending isn't paced.
    const body = 'sprite pack '.repeat(88_000);
    const chooser = a.waitForEvent('filechooser');
    await a.locator('#chatLive').click();
    await (
      await chooser
    ).setFiles({ name: 'sprites.txt', mimeType: 'text/plain', buffer: Buffer.from(body) });
    const incoming = b.locator('#bubbles .bub.in [data-xfer]');
    const outgoing = a.locator('#bubbles .bub.out [data-xfer]');
    await expect(incoming).toHaveAttribute('data-state', 'offered');
    await expect(incoming).toContainText('sprites.txt');
    await expect(incoming.locator('[data-deny]')).toBeVisible();
    await expect(outgoing).toHaveAttribute('data-state', 'waiting');
    await expect(outgoing.locator('[data-cancel]')).toBeVisible();
    await incoming.locator('[data-accept]').click();
    await expect(incoming.getByRole('progressbar')).toBeVisible();
    await expect(outgoing.getByRole('progressbar')).toBeVisible();
    await expect(incoming).toHaveAttribute('data-state', 'complete', { timeout: 30_000 });
    await expect(outgoing).toHaveAttribute('data-state', 'complete');
    await b.bringToFront(); // a background tab can't start a download on mobile
    const dl = b.waitForEvent('download');
    await incoming.locator('[data-save]').click();
    const file = await dl;
    expect(file.suggestedFilename()).toBe('sprites.txt');
    const { readFileSync } = await import('node:fs');
    expect(readFileSync((await file.path())!, 'utf8')).toBe(body);

    // After a reload the finished offer doesn't ask again.
    await b.reload();
    await unlock(b, PASS);
    await openTab(b, 'share');
    await b.locator('[data-friend="pixelfox"]').click();
    await expect(incoming).toHaveAttribute('data-state', 'complete');
    await expect(incoming.locator('button')).toHaveCount(0);
    await ctx.close();
  });

  test('live transfers can be cancelled and denied from their message', async ({ browser }) => {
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
    const out = a.locator('#bubbles [data-xfer]');
    const inc = b.locator('#bubbles [data-xfer]');
    const offer = async (name: string, bytes: number) => {
      const chooser = a.waitForEvent('filechooser');
      await a.locator('#chatLive').click();
      await (await chooser).setFiles({ name, mimeType: 'text/plain', buffer: Buffer.alloc(bytes, 'x') });
    };

    // Cancelled before the friend answers: they never joined the room, but still hear of it.
    await offer('one.txt', 100);
    await expect(inc.last()).toHaveAttribute('data-state', 'offered', { timeout: 15_000 });
    // One room at a time.
    await offer('early.txt', 100);
    await expect(a.locator('#chatErr')).toContainText('One live transfer at a time');
    await expect(out).toHaveCount(1);
    await out.last().locator('[data-cancel]').click();
    await expect(out.last()).toContainText('You cancelled it');
    await expect(inc.last()).toContainText('They cancelled it', { timeout: 20_000 });
    await expect(inc.last().locator('button')).toHaveCount(0);

    // Denied by the friend.
    await offer('a-very-long-file-name-for-the-summer-build-with-all-assets-final.txt', 100);
    await expect(inc).toHaveCount(2, { timeout: 20_000 });
    // A long name wraps; the size next to it stays on one line.
    expect((await inc.last().locator('.size').boundingBox())!.height).toBeLessThan(24);
    await inc.last().locator('[data-deny]').click();
    await expect(inc.last()).toContainText('You denied it');
    await expect(out.last()).toContainText('They denied it', { timeout: 20_000 });

    // Cancelled halfway.
    await offer('three.txt', 3_000_000);
    await expect(inc).toHaveCount(3, { timeout: 20_000 });
    await inc.last().locator('[data-accept]').click();
    await expect(out.last()).toHaveAttribute('data-state', 'sending');
    await expect(inc.last()).toContainText('Receiving');
    await out.last().locator('[data-cancel]').click();
    await expect(out.last()).toContainText('You cancelled it');
    await expect(inc.last()).toContainText('They cancelled it', { timeout: 20_000 });
    // The notes that carry this never show as messages.
    await expect(b.locator('#bubbles .bub')).toHaveCount(3);
    await expect(a.locator('#bubbles .bub')).toHaveCount(3);
    await ctx.close();
  });

  test('sharing a key with a friend you never chatted with starts the chat', async ({ browser }) => {
    test.setTimeout(90_000);
    const ctx = await browser.newContext();
    const a = await ctx.newPage();
    const b = await ctx.newPage();
    await openApp(a, '?pw=framed&as=pixelfox&dm=none');
    await openApp(b, '?pw=framed&as=ghostbyte&dm=none');
    await openTab(b, 'share');
    await expect(b.locator('#friends')).toContainText('Friends online · 2 of 2');

    await openTab(a, 'share');
    await a.locator('[data-share="ghostbyte"]').click();
    await expect(a.getByText('Key card sent to @ghostbyte.')).toBeVisible();
    // Shared, so its button is gone; the friend nobody shared with still has one.
    await expect(a.locator('[data-share="ghostbyte"]')).toHaveCount(0);
    await expect(a.locator('[data-share="cherrybit"]')).toBeVisible();
    // ghostbyte only has the tab open: the card arrives in a chat it hadn't heard of.
    await expect(b.locator('[data-friend="pixelfox"]')).toContainText('key pinned', { timeout: 15_000 });
    await b.locator('[data-share="pixelfox"]').click();
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned');
    await ctx.close();
  });

  test('saying no to the new chat is reported, and can be tried again', async ({ page }) => {
    await openApp(page, '?pw=framed&dm=none&newchat=no');
    await openTab(page, 'share');
    await page.locator('[data-share="ghostbyte"]').click();
    await expect(page.getByText('Key card not sent')).toBeVisible();
    await expect(page.getByText("The chat with @ghostbyte wasn't started.")).toBeVisible();
    await expect(page.locator('[data-share="ghostbyte"]')).toBeVisible();
    await expect(page.getByText('Key card sent to')).toHaveCount(0);
  });

  test('a card sent while you were away, 60 messages back, is still picked up', async ({ browser }) => {
    test.setTimeout(90_000);
    const ctx = await browser.newContext();
    const b = await ctx.newPage();
    await openApp(b, '?pw=framed&as=ghostbyte');
    await openTab(b, 'share');
    await b.locator('[data-share="pixelfox"]').click();
    await expect(b.getByText('Key card sent to @pixelfox.')).toBeVisible();
    await expect(b.locator('[data-share="pixelfox"]')).toHaveCount(0);
    // Remembered after a reload, though pixelfox isn't a contact yet: the card is in the chat.
    await b.reload();
    await unlock(b, PASS);
    await openTab(b, 'share');
    await expect(b.locator('[data-share="cherrybit"]')).toBeVisible();
    await expect(b.locator('[data-share="pixelfox"]')).toHaveCount(0);
    await b.evaluate(() => {
      const k = 'pwmock:chat:dm:ghostbyte+pixelfox';
      const list = JSON.parse(localStorage.getItem(k)!) as { id: number; text: string }[];
      const last = list.at(-1)!;
      for (let i = 1; i <= 60; i++) list.push({ ...last, id: last.id + i * 1000, text: `hi ${i}` });
      localStorage.setItem(k, JSON.stringify(list));
    });
    const a = await ctx.newPage();
    await openApp(a, '?pw=framed&as=pixelfox');
    await openTab(a, 'share');
    // Without opening the chat.
    await expect(a.locator('[data-friend="ghostbyte"]')).toContainText('key pinned', { timeout: 15_000 });
    await ctx.close();
  });

  test('a key card the word filter changed is not called sent', async ({ page }) => {
    await openApp(page, '?pw=framed&mask=PCKEY1');
    await openTab(page, 'share');
    await page.locator('[data-friend="ghostbyte"]').click();
    await expect(page.getByText('Your key card was not sent')).toBeVisible();
    await page.locator('[data-share="ghostbyte"]').click();
    await expect(page.getByText('Key card not sent')).toBeVisible();
    await expect(page.getByText('Key card sent to')).toHaveCount(0);
  });

  test('fifteen friends: even cards, a scrolling list and a search', async ({ page }) => {
    await openApp(page, '?pw=framed&friends=15');
    await openTab(page, 'share');
    const cards = page.locator('#friends .friend');
    await expect(cards).toHaveCount(15);
    const boxes = await cards.evaluateAll((els) =>
      els.map((e) => {
        const r = e.getBoundingClientRect();
        return `${Math.round(r.width)}x${Math.round(r.height)}`;
      }),
    );
    expect(new Set(boxes).size).toBe(1);
    // Names may be shortened, the status under them never is.
    expect(
      await cards.locator('small').evaluateAll((els) => els.every((e) => e.scrollWidth <= e.clientWidth)),
    ).toBe(true);
    const list = page.locator('.friendlist');
    expect(await list.evaluate((e) => e.scrollHeight > e.clientHeight && e.clientHeight < 300)).toBe(true);
    expect(await list.evaluate((e) => e.scrollWidth <= e.clientWidth)).toBe(true);
    // Every button sits at the same right edge, inside its list and the card.
    expect(
      await page.evaluate(() => {
        const right = (q: string) => document.querySelector(q)!.getBoundingClientRect().right;
        return (
          right('#friends [data-share]') < right('.friendlist') && right('.friendlist') < right('#chatShare')
        );
      }),
    ).toBe(true);
    const edges = await cards
      .locator('[data-share]')
      .evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().right)));
    expect(new Set(edges).size).toBe(1);

    await page.locator('#friendSearch').fill('@MOSS');
    await expect(cards).toHaveCount(1);
    await expect(cards).toContainText('@moss');
    await page.locator('#friendSearch').fill('nobody');
    await expect(page.locator('#friends')).toContainText('No friends match your search.');
    await page.locator('#friendSearch').fill('');
    await expect(cards).toHaveCount(15);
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
