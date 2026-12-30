import {
  cli,
  expect,
  newName,
  openSettings,
  openTab,
  PASS,
  saveRecovery,
  signIn,
  signUp,
  startAt,
  test,
  visitor,
} from './fixtures';
import { addLogin, lock, synced, unlock } from '../e2e/helpers';

const NEXT = 'granite waffle comet harbor 77';

test('sign up, save something, and find it on a second device', async ({ browser }) => {
  const a = await visitor(browser);
  await a.locator('#vStart').waitFor();
  const me = await signUp(a);
  await expect(a.locator('#playerChip, #profileCard').first()).toContainText(`@${me.name}`);
  await addLogin(a, 'Example', 'fox', 'hunter-two-8841');
  await synced(a);

  const b = await visitor(browser);
  await signIn(b, me.name);
  await b.locator('#dock').waitFor();
  await openTab(b, 'vault');
  await b.locator('#vseg [data-pane="logins"]').click();
  await expect(b.locator('#logins li', { hasText: 'Example' })).toBeVisible();

  // Edits from both devices end up on both.
  await addLogin(b, 'From B', 'fox', 'pw-from-b-1234');
  await synced(b);
  await addLogin(a, 'From A', 'fox', 'pw-from-a-1234');
  await synced(a);
  await expect(a.locator('#logins li', { hasText: 'From B' })).toBeVisible();
});

test('a reload asks for the master password, and signing out forgets the device', async ({ browser }) => {
  const p = await visitor(browser);
  const me = await signUp(p);
  await p.reload();
  await expect(p.locator('#pass')).toBeVisible();
  await unlock(p, PASS);
  await lock(p);
  await p.locator('#switchAccount').click();
  await expect(p.locator('#vStart')).toBeVisible();
  expect(
    await p.evaluate(() =>
      fetch('/api/v1/account', { headers: { 'x-paccrypt': '1' } }).then((r) => r.status),
    ),
  ).toBe(401);
  await signIn(p, me.name, 'not the right password 1');
  await expect(p.locator('#vSignIn .status.error')).toBeVisible();
});

test('a taken username is reported without asking for the password again', async ({ browser }) => {
  const first = await signUp(await visitor(browser));
  const p = await visitor(browser);
  await p.locator('#startUp').click();
  await p.locator('#upName').fill(first.name);
  await p.locator('#upPass').fill(PASS);
  await p.locator('#upPass2').fill(PASS);
  await p.locator('#passStrength', { hasText: 'bits' }).waitFor();
  await p.locator('#upBtn').click();
  await expect(p.locator('#vSignUp .status.error')).toContainText('taken');
  await p.locator('#upName').fill(newName());
  await p.locator('#upBtn').click();
  await saveRecovery(p);
});

test('changing the master password signs other devices out and keeps the data', async ({ browser }) => {
  const a = await visitor(browser);
  const me = await signUp(a);
  await addLogin(a, 'Keep me', 'fox', 'still-here-5521');
  await synced(a);
  const b = await visitor(browser);
  await signIn(b, me.name);
  await b.locator('#dock').waitFor();

  await openSettings(a, 'security');
  await a.locator('#passChange').click();
  await a.locator('#passNew').fill(NEXT);
  await a.locator('#passNew2').fill(NEXT);
  await a.locator('#securityCard .strength i.f').nth(2).waitFor();
  await a.locator('#passSave').click();
  await saveRecovery(a);

  await b.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(b.locator('#vStart, #vSignIn').first()).toBeVisible();
  await signIn(b, me.name, PASS);
  await expect(b.locator('#vSignIn .status.error')).toBeVisible();
  await signIn(b, me.name, NEXT);
  await b.locator('#dock').waitFor();
  await openTab(b, 'vault');
  await b.locator('#vseg [data-pane="logins"]').click();
  await expect(b.locator('#logins li', { hasText: 'Keep me' })).toBeVisible();
});

test('a password change the server never answers leaves the old password working', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  await addLogin(p, 'Safe', 'fox', 'safe-and-sound-1');
  await synced(p);
  await p.route('**/api/v1/account/rekey', (r) => r.abort());
  await openSettings(p, 'security');
  await p.locator('#passChange').click();
  await p.locator('#passNew').fill(NEXT);
  await p.locator('#passNew2').fill(NEXT);
  await p.locator('#securityCard .strength i.f').nth(2).waitFor();
  await p.locator('#passSave').click();
  await expect(p.locator('#lockReason')).toContainText('may not have been saved');
  await p.unroute('**/api/v1/account/rekey');
  await unlock(p, PASS);
  await openTab(p, 'vault');
  await p.locator('#vseg [data-pane="logins"]').click();
  await expect(p.locator('#logins li', { hasText: 'Safe' })).toBeVisible();
});

test('the recovery code sets a new master password, once', async ({ browser }) => {
  const a = await visitor(browser);
  const me = await signUp(a);
  await addLogin(a, 'Recovered', 'fox', 'found-again-77');
  await synced(a);
  const b = await visitor(browser);
  const recover = async (pass: string) => {
    await startAt(b, 'vRecover');
    await b.locator('#recName').fill(me.name);
    const groups = me.recovery.split('-');
    for (let i = 0; i < 8; i++) await b.getByLabel(`Group ${i + 1}`).fill(groups[i]!);
    await b.locator('#recPass').fill(pass);
    await b.locator('#recPass2').fill(pass);
    await b.locator('#passStrength', { hasText: 'bits' }).waitFor();
    await b.locator('#recBtn').click();
  };
  await recover(NEXT);
  const fresh = await saveRecovery(b);
  expect(fresh).not.toBe(me.recovery);
  await openTab(b, 'vault');
  await b.locator('#vseg [data-pane="logins"]').click();
  await expect(b.locator('#logins li', { hasText: 'Recovered' })).toBeVisible();
  await lock(b);
  await b.locator('#switchAccount').click();
  await b.locator('#vStart').waitFor();
  await recover('another entirely fresh one 5');
  await expect(b.locator('#vRecover .status.error')).toBeVisible();
});

test('guest data moves into a new account', async ({ browser }) => {
  const p = await visitor(browser);
  await p.locator('#startGuest').click();
  await p.locator('#newPass').fill(PASS);
  await p.locator('#newPass2').fill(PASS);
  await p.locator('#passStrength', { hasText: 'bits' }).waitFor();
  await p.locator('#createBtn').click();
  await saveRecovery(p);
  await addLogin(p, 'Guest login', 'fox', 'from-the-guest-1');
  await openTab(p, 'home');
  await p.locator('#goSignUp').click();
  await p.locator('#guestPass').fill(PASS);
  await p.getByRole('button', { name: 'Unlock guest vault' }).click();
  await expect(p.locator('#carryReady')).toBeVisible();
  const me = await signUp(p, newName(), NEXT);
  const other = await visitor(browser);
  await signIn(other, me.name, NEXT);
  await other.locator('#dock').waitFor();
  await openTab(other, 'vault');
  await other.locator('#vseg [data-pane="logins"]').click();
  await expect(other.locator('#logins li', { hasText: 'Guest login' })).toBeVisible();
});

test('the command line can make an admin', async ({ browser }) => {
  const me = await signUp(await visitor(browser));
  expect(await cli('admin', 'grant', me.name)).toContain(me.name);
});
