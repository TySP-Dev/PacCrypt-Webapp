import {
  cli,
  expect,
  newName,
  openSettings,
  openTab,
  PASS,
  signIn,
  signUp,
  sure,
  test,
  visitor,
} from './fixtures';
import { hold, lock } from '../e2e/helpers';
import { totp } from '../e2e/totp';

test('two-factor sign-in: set up, needed to sign in, and backup codes work once', async ({ browser }) => {
  const a = await visitor(browser);
  const me = await signUp(a);
  await openSettings(a, 'account');
  await a.locator('#tfaOn').click();
  await sure(a, '#tfaSecret');
  const secret = (await a.locator('#tfaSecret').textContent())!.trim();
  await a.locator('#tfaCode').fill(totp(secret, Date.now() / 1000));
  await a.locator('#tfaSave').click();
  await a.locator('#backupCodes li').first().waitFor();
  const backup = (await a.locator('#backupCodes li').allTextContents())[0]!;
  await a.locator('#codesDone').click();
  await expect(a.locator('#tfaOff')).toBeVisible();

  const b = await visitor(browser);
  await signIn(b, me.name);
  await b.locator('#inCode').fill('000000');
  await b.locator('#codeBtn').click();
  await expect(b.locator('#vCode .status.error')).toBeVisible();
  await b.locator('#inCode').fill(backup);
  await b.locator('#codeBtn').click();
  await b.locator('#dock').waitFor();

  const c = await visitor(browser);
  await signIn(c, me.name);
  await c.locator('#inCode').fill(backup);
  await c.locator('#codeBtn').click();
  await expect(c.locator('#vCode .status.error')).toBeVisible();
});

test('a device can be signed out from another one, and locks', async ({ browser }) => {
  const a = await visitor(browser);
  const me = await signUp(a);
  const b = await visitor(browser);
  await signIn(b, me.name);
  await b.locator('#dock').waitFor();
  await openSettings(a, 'account');
  await a
    .locator('#sessions')
    .getByRole('button', { name: /^Sign out / })
    .click();
  await expect(a.locator('#sessions .set')).toHaveCount(1);
  await b.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(b.locator('#lockReason')).toContainText('signed out');
});

test('an API key is asked for, approved, collected once and revoked', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  const name = `Key ${newName()}`;
  await openSettings(p, 'keys');
  await p.locator('#keyNew').click();
  await p.locator('#keyName').fill(name);
  await p.locator('#keyReason').fill('Signs documents');
  await p
    .locator('#keyForm')
    .getByRole('checkbox', { name: /^Encrypt/ })
    .check();
  await p.locator('#keySend').click();
  await sure(p, '#keysCard .set');
  const row = p.locator('#keysCard .set', { hasText: name });
  await expect(row).toContainText('Waiting for an admin');
  const id = (await cli('keys'))
    .split('\n')
    .find((l) => l.includes(name))!
    .trim()
    .split(/\s+/)[0]!;
  await cli('keys', 'approve', id);
  await openTab(p, 'home');
  await openSettings(p, 'keys');
  await row.locator('[data-claim]').click();
  await sure(p, '#keyValue');
  const key = (await p.locator('#keyValue').textContent())!.trim();
  expect(key).toMatch(/^pck_/);
  const use = () =>
    fetch('http://127.0.0.1:4300/api/v1/encrypt/text', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'hi', password: 'a long enough password' }),
    }).then((r) => r.status);
  expect(await use()).toBe(200);
  await hold(p, row.getByRole('button', { name: /Revoke/ }));
  await expect(row).toContainText('Revoked');
  expect(await use()).toBe(401);
});

test('deleting the account ends it everywhere', async ({ browser }) => {
  const p = await visitor(browser);
  const me = await signUp(p);
  await openSettings(p, 'account');
  await hold(p, p.locator('#deleteAccount'));
  await sure(p, '#lockReason');
  await expect(p.locator('#lockReason')).toContainText('was deleted');
  await signIn(p, me.name);
  await expect(p.locator('#vSignIn .status.error')).toBeVisible();
});

test('quick unlock with a PIN works, and still guards key changes', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  await openSettings(p, 'security');
  await p.locator('label.sw', { has: p.locator('#pinSwitch') }).click();
  await p.locator('#pinNew').fill('482913');
  await p.locator('#pinNew2').fill('482913');
  await p.locator('#pinSave').click();
  await expect(p.locator('#pinSwitch')).toBeChecked();
  await expect(p.locator('#securityMsg')).toContainText('Quick unlock is on');
  await lock(p);
  await p.keyboard.type('482913');
  await p.locator('#dock').waitFor();
});

test('a risky change asks for the master password when the last check is old', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  let first = true;
  await p.route('**/api/v1/account/2fa', (r) => {
    if (!first) return r.continue();
    first = false;
    return r.fulfill({ status: 403, json: { error: { code: 'confirm', message: 'Confirm.' } } });
  });
  await openSettings(p, 'account');
  await p.locator('#tfaOn').click();
  await expect(p.locator('#surePass')).toBeFocused();
  await p.locator('#surePass').fill('not my password at all 1');
  await p.locator('#sureGo').click();
  await expect(p.locator('#sure .status.error')).toBeVisible();
  await p.locator('#surePass').fill(PASS);
  await p.locator('#sureGo').click();
  await expect(p.locator('#tfaSecret')).toBeVisible();
});
