import {
  expect,
  newName,
  openSettings,
  openTab,
  PASS,
  saveRecovery,
  signUp,
  sure,
  test,
  visitor,
} from './fixtures';
import type { Browser, Page } from '@playwright/test';
import { addLogin, hold, synced } from '../e2e/helpers';

// The stand-in for Patchwork approves whoever is named here, one test at a time.
test.describe.configure({ mode: 'serial' });

const VAULT_PASS = 'copper lantern moss orbit 31';

const savedOnPatchwork = (p: Page) =>
  p.evaluate(() => Object.keys(JSON.parse(localStorage.getItem('pwmock:saves:pixelfox') ?? '{}')).sort());

/** A Patchwork-only player with one login saved in Patchwork. */
async function patchworkPlayer(browser: Browser) {
  const p = await visitor(browser, './?pw=signedout');
  await p.locator('#startPw').click();
  await p.locator('#vCreate').waitFor();
  await p.locator('#newPass').fill(VAULT_PASS);
  await p.locator('#newPass2').fill(VAULT_PASS);
  await p.locator('#passStrength', { hasText: 'bits' }).waitFor();
  await p.locator('#createBtn').click();
  await saveRecovery(p);
  await addLogin(p, 'From Patchwork', 'fox', 'came-along-9921');
  await synced(p);
  return p;
}

/** The key cards this player sent to @ghostbyte in Patchwork chat. */
const cards = (p: Page) =>
  p.evaluate(async () => {
    type Chat = {
      conversations(): Promise<{ id: string; with?: { username: string } }[]>;
      history(id: string): Promise<{ text: string; mine: boolean }[]>;
    };
    const { chat } = (window as unknown as { Patchwork: { chat: Chat } }).Patchwork;
    const c = (await chat.conversations()).find((x) => x.with?.username === 'ghostbyte')!;
    return (await chat.history(c.id)).filter((m) => m.mine && m.text.startsWith('PCKEY1.')).length;
  });

async function link(p: Page, player: string) {
  await fetch('http://127.0.0.1:4301/player', { method: 'POST', body: JSON.stringify({ username: player }) });
  await openSettings(p, 'account');
  await p.locator('#linkPw').click();
  await sure(p, '#linkWait, #unlink');
  await expect(p.locator('#patchworkCard')).toContainText(`Linked to @${player}`, { timeout: 15_000 });
}

test('a Patchwork player creates an account; the vault moves, then the old copy goes', async ({
  browser,
}) => {
  const p = await patchworkPlayer(browser);
  const before = await savedOnPatchwork(p);
  expect(before).toContain('vault');
  await openSettings(p, 'account');
  await p.locator('#goAccount').click();
  await p.locator('#guestPass').fill(VAULT_PASS);
  await p.getByRole('button', { name: 'Unlock Patchwork vault' }).click();
  await p.locator('#carryReady').waitFor();
  await signUp(p, newName());
  await openTab(p, 'vault');
  await p.locator('#vseg [data-pane="logins"]').click();
  await expect(p.locator('#logins li', { hasText: 'From Patchwork' })).toBeVisible();
  // The old copy is complete and marked as moved.
  await expect.poll(() => savedOnPatchwork(p)).toEqual([...before, 'staging'].sort());

  await link(p, 'pixelfox');
  await expect(p.locator('#patchworkCard')).toContainText('Connected as @pixelfox');
  await hold(p, p.locator('#deleteOld'));
  await expect.poll(() => savedOnPatchwork(p)).toEqual(['staging']);
  await p.locator('#signOut').click();
  // Starting from Patchwork now leads to the linked account, and still needs the master password.
  await p.locator('#startPw').click();
  await expect(p.locator('#vSignIn')).toContainText('linked to @pixelfox');
  await p.locator('#inName').fill('');
  await p.locator('#inPass').fill(PASS);
  await p.locator('#inBtn').click();
  await p.locator('#dock').waitFor();
  await openSettings(p, 'account');
  await hold(p, p.locator('#unlink'));
  await sure(p, '#linkPw');
  await expect(p.locator('#linkPw')).toBeVisible();
});

test('an existing account takes in a Patchwork vault, whatever fails on the way', async ({ browser }) => {
  const p = await patchworkPlayer(browser);
  await openTab(p, 'share');
  await p.locator('[data-friend="ghostbyte"]').click();
  await expect.poll(() => cards(p)).toBe(1);
  await synced(p);
  const before = await savedOnPatchwork(p);
  await openSettings(p, 'account');
  await p.locator('#goAccount').click();
  await signUp(p, newName());
  await link(p, 'pixelfox');
  const move = async (pass = VAULT_PASS) => {
    await p.locator('#movePass').fill(pass);
    await p.locator('#moveGo').click();
  };
  const oldIsWhole = async () => expect(await savedOnPatchwork(p)).toEqual(before);

  // A wrong passphrase changes nothing.
  await move('wrong wrong wrong 1');
  await expect(p.locator('#moveGo')).toBeVisible();
  await oldIsWhole();
  // The server refuses the save: not marked as moved.
  await p.route('**/api/v1/vault/vault', (r) => (r.request().method() === 'PUT' ? r.abort() : r.continue()));
  await move();
  await expect(p.getByText('The old copy was not touched', { exact: false }).first()).toBeVisible();
  await oldIsWhole();
  await p.unroute('**/api/v1/vault/vault');
  // Saved, but it can't be read back: still not marked.
  await p.route('**/api/v1/vault/vault', (r) => (r.request().method() === 'GET' ? r.abort() : r.continue()));
  await move();
  await expect(p.locator('#moveGo')).toBeVisible({ timeout: 40_000 });
  await oldIsWhole();
  await p.unroute('**/api/v1/vault/vault');
  // The marker can't be written: everything is in both places.
  await p.evaluate(() => {
    const s = (window as unknown as { Patchwork: { saves: { save: unknown } } }).Patchwork.saves;
    (window as unknown as { real: unknown }).real = s.save;
    s.save = () => Promise.reject(Object.assign(new Error('x'), { code: 'unavailable' }));
  });
  await move();
  await expect(p.locator('#moveGo')).toBeVisible();
  await oldIsWhole();
  await p.evaluate(() => {
    const w = window as unknown as { real: unknown; Patchwork: { saves: { save: unknown } } };
    w.Patchwork.saves.save = w.real;
  });
  await move();
  await expect(p.locator('#deleteOld')).toBeVisible();
  await expect.poll(() => savedOnPatchwork(p)).toEqual([...before, 'staging'].sort());
  await openTab(p, 'vault');
  await p.locator('#vseg [data-pane="logins"]').click();
  // Moving it several times didn't make copies.
  await expect(p.locator('#logins li', { hasText: 'From Patchwork' })).toHaveCount(1);
  // Both chats are there now, and the Patchwork one still has its key: a new one would be sent again.
  await openTab(p, 'share');
  await expect(p.locator('#friendName')).toBeVisible();
  await p.getByRole('tab', { name: 'Patchwork', exact: true }).click();
  await p.locator('[data-friend="ghostbyte"]').click();
  await p.locator('#conversation').waitFor();
  await p.waitForTimeout(1500);
  expect(await cards(p)).toBe(1);
  await openSettings(p, 'account');
  await hold(p, p.locator('#unlink'));
  await sure(p, '#linkPw');
  await expect(p.locator('#linkPw')).toBeVisible();
});
