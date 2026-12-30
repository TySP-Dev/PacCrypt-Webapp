import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Browser, Page, WebSocketRoute } from '@playwright/test';
import { hold, synced } from '../e2e/helpers';
import { expect, openTab, signUp, test, visitor } from './fixtures';

async function person(browser: Browser) {
  const p = await visitor(browser);
  const sockets: WebSocketRoute[] = [];
  await p.routeWebSocket(/\/chat\/ws/, (ws) => {
    ws.connectToServer();
    sockets.push(ws);
  });
  const { name } = await signUp(p);
  await openTab(p, 'share');
  await p.locator('#friendName').waitFor();
  return { p, name, sockets };
}
const pick = (p: Page, name: string) => p.locator(`[data-friend="pc:${name}"]`);

/** Two PacCrypt users who are friends, each with the other's chat open and key pinned. */
async function friends(browser: Browser) {
  const [a, b] = await Promise.all([person(browser), person(browser)]);
  await a.p.locator('#friendName').fill(`@${b.name}`);
  await a.p.locator('#friendAdd').click();
  await expect(a.p.locator(`[data-ask="${b.name}"]`)).toContainText('was asked');
  // Nothing was reloaded: the request arrives by itself.
  await b.p.locator(`[data-ask="${a.name}"] [data-accept-friend]`).click();
  await pick(a.p, b.name).click();
  await pick(b.p, a.name).click();
  for (const { p } of [a, b]) await expect(p.locator('#safetyBtn')).toBeVisible({ timeout: 15_000 });
  return { a, b };
}

async function say(p: Page, text: string) {
  await p.locator('#compose').fill(text);
  await p.locator('#chatSend').click();
  await expect(p.locator('#compose')).toHaveValue('');
}

test('PacCrypt friends chat encrypted, and the server only holds ciphertext', async ({ browser }) => {
  const { a, b } = await friends(browser);
  await say(a.p, 'meet at the arcade, gate nine');
  await expect(b.p.locator('#bubbles')).toContainText('gate nine');
  await say(b.p, 'bringing the lantern');
  await expect(a.p.locator('#bubbles')).toContainText('the lantern');

  // Both see the same safety number.
  for (const { p } of [a, b]) await p.locator('#safetyBtn').click();
  const numbers = await Promise.all([a, b].map(({ p }) => p.locator('#safetyNumber').textContent()));
  expect(numbers[0]).toBe(numbers[1]);

  const stored = await a.p.evaluate(async (n) => (await fetch(`/api/v1/chat/with/${n}`)).text(), b.name);
  const lines = (JSON.parse(stored) as { messages: { text: string }[] }).messages;
  expect(lines.length).toBeGreaterThanOrEqual(4);
  for (const l of lines) expect(l.text).toMatch(/^PC(MSG|KEY)1\./);
  expect(stored).not.toMatch(/gate nine|lantern/);
});

test('what was missed while offline arrives when the connection is back', async ({ browser }) => {
  const { a, b } = await friends(browser);
  // No new connection while offline, and the open one is cut.
  await b.p.context().setOffline(true);
  await b.sockets.at(-1)!.close();
  await say(a.p, 'sent while you were away');
  await b.p.waitForTimeout(1500);
  await expect(b.p.locator('#bubbles')).not.toContainText('while you were away');
  await b.p.context().setOffline(false);
  await expect(b.p.locator('#bubbles')).toContainText('while you were away', { timeout: 20_000 });
});

test('a live transfer goes through the relay and arrives whole', async ({ browser }) => {
  const { a, b } = await friends(browser);
  const buffer = randomBytes(120 * 1024);
  const chooser = a.p.waitForEvent('filechooser');
  await a.p.locator('#chatLive').click();
  await (await chooser).setFiles({ name: 'maze.bin', mimeType: 'application/octet-stream', buffer });
  await b.p.locator('[data-accept]').click();
  const save = b.p.locator('[data-save]');
  await expect(save).toBeVisible({ timeout: 30_000 });
  const dl = b.p.waitForEvent('download');
  await save.click();
  expect(readFileSync(await (await dl).path()).equals(buffer)).toBe(true);
  await expect(a.p.locator('.livexfer')).toContainText('Delivered');
});

test('blocking ends the chat, and the blocked person is not told', async ({ browser }) => {
  const { a, b } = await friends(browser);
  await synced(b.p);
  await hold(b.p, b.p.locator('#blockFriend'));
  await expect(b.p.locator(`[data-ask="${a.name}"]`)).toContainText('is blocked');
  await expect(pick(a.p, b.name)).toHaveCount(0);
  await expect(a.p.locator('#conversation')).toHaveCount(0);
  await a.p.locator('#friendName').fill(b.name);
  await a.p.locator('#friendAdd').click();
  await expect(a.p.getByText('Friend request sent').first()).toBeVisible();
  await expect(b.p.locator('[data-accept-friend]')).toHaveCount(0);
});
