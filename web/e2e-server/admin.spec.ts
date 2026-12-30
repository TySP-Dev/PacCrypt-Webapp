import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Page } from '@playwright/test';
import {
  cli,
  expect,
  mails,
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
import { addLogin, hold, synced } from '../e2e/helpers';
import { totp } from '../e2e/totp';
import * as pc from '../../packages/client/dist/index.js';

// One admin, and settings that apply to the whole server, so one after the other.
test.describe.configure({ mode: 'serial' });

let page: Page;
let admin = '';
let secret = '';

async function signInHere(p: Page, name: string, pass = PASS) {
  await p.locator('#pgName').fill(name);
  await p.locator('#pgPass').fill(pass);
  await p.locator('#pgGo').click();
}
const section = (name: string) => page.getByRole('tab', { name, exact: true }).click();

test.beforeAll(async ({ browser }) => {
  page = await visitor(browser);
  admin = (await signUp(page)).name;
});
test.afterAll(() => page.context().close());

test('only admins with two-factor sign-in get in', async ({ browser }) => {
  await page.goto('/admin');
  await expect(page.locator('#notAdmin')).toBeVisible();
  await cli('admin', 'grant', admin);
  await page.reload();
  await expect(page.locator('#needs2fa')).toBeVisible();

  await page.goto('/');
  await page.locator('#pass').fill(PASS);
  await page.locator('#unlockBtn').click();
  await openSettings(page, 'account');
  await page.locator('#tfaOn').click();
  await sure(page, '#tfaSecret');
  secret = (await page.locator('#tfaSecret').textContent())!.trim();
  await page.locator('#tfaCode').fill(totp(secret, Date.now() / 1000));
  await page.locator('#tfaSave').click();
  const backup = page.locator('#backupCodes li');
  await backup.first().waitFor();
  const codes = await backup.allTextContents();

  // A new browser needs the password and a code, and Patchwork's script is never there.
  const other = await visitor(browser, '/admin');
  const outside: string[] = [];
  other.on('request', (r) => !r.url().startsWith('http://127.0.0.1:4300/') && outside.push(r.url()));
  await signInHere(other, admin);
  await other.locator('#pgCode').fill(codes[0]!);
  await other.locator('#pgGo').click();
  await expect(other.locator('#admin')).toBeVisible();
  expect(outside.filter((u) => !/^(data|blob):/.test(u))).toEqual([]);
  expect(await other.evaluate(() => 'Patchwork' in window)).toBe(false);
  await other.context().close();

  await page.goto('/admin');
  await expect(page.locator('#admin .numbers')).toContainText('Users');
});

test('email is set up, tested, and sends a share link without its passwords', async ({ browser }) => {
  await section('Settings');
  await page.locator('#s-host').fill('127.0.0.1');
  await page.locator('#s-port').fill('4303');
  await page.locator('#s-security').selectOption('none');
  await page.locator('#s-from').fill('paccrypt@example.com');
  await page.locator('#saveSettings').click();
  await expect(page.getByText('Settings saved', { exact: false }).first()).toBeVisible();
  await page.locator('#testTo').fill('admin@example.com');
  await page.locator('#testSend').click();
  await expect.poll(async () => (await mails()).some((m) => m.includes('PacCrypt test email'))).toBe(true);
  // Limits are checked by the server.
  await page.locator('#s-shareMaxMb').fill('99999');
  await page.locator('#saveSettings').click();
  await expect(page.getByText('Largest share must be', { exact: false }).first()).toBeVisible();

  const p = await visitor(browser);
  const sender = await signUp(p);
  await openTab(p, 'share');
  await p.locator('#psSettingsBtn').click();
  await p.locator('#psSettings').getByRole('radio', { name: 'Text', exact: true }).click();
  await p.locator('#psText').fill('the secret meeting place');
  await p.locator('#psPickup').fill('pickup-word-9');
  await p.locator('#psEnc').fill('encryption password 9');
  await p.locator('#psBuild').click();
  const link = (await p.locator('#psLink').textContent())!.trim();
  await p.locator('#psMade').getByRole('button', { name: 'Show release code' }).click();
  const release = (await p.locator('[data-pw="release code"]').textContent())!.trim();
  const to = `${newName()}@example.com`;
  await p.locator('#psEmailTo').fill(to);
  await p.locator('#psEmailGo').click();
  await expect(p.getByText('Sent to 1 person', { exact: false }).first()).toBeVisible();
  const mail = (await mails())
    .find((m) => m.includes(to))!
    .replace(/=\r\n/g, '')
    .replace(/=3D/g, '=');
  expect(mail).toContain(link);
  expect(mail).toContain(`@${sender.name}`);
  for (const s of ['pickup-word-9', 'encryption password 9', release, 'secret meeting'])
    expect(mail).not.toContain(s);

  // The recipient can stop them.
  const token = /#noemail\.([\w-]+)/.exec(mail)![1]!;
  const r = await visitor(browser, `./#noemail.${token}`);
  await r.locator('#noEmailGo').click();
  await expect(r.locator('#noEmail')).toContainText("won't get");
  await p.locator('#psEmailTo').fill(to);
  await p.locator('#psEmailGo').click();
  await expect(p.getByText('Not sent to', { exact: false }).first()).toBeVisible();
});

test('a key request is approved with fewer permissions, then revoked', async ({ browser }) => {
  const p = await visitor(browser);
  await signUp(p);
  const name = `Key ${newName()}`;
  await openSettings(p, 'keys');
  await p.locator('#keyNew').click();
  await p.locator('#keyName').fill(name);
  await p.locator('#keyReason').fill('Encrypts reports for our team');
  for (const s of [/^Encrypt/, /^Decrypt/])
    await p.locator('#keyForm').getByRole('checkbox', { name: s }).check();
  await p.locator('#keySend').click();
  await expect(p.locator('#keysCard .set', { hasText: name })).toBeVisible();

  await section('Overview');
  await section('API keys');
  const card = page.locator('article', { hasText: name });
  await card.getByRole('checkbox', { name: /^Decrypt/ }).uncheck();
  await card.getByRole('button', { name: 'Approve' }).click();
  await expect(card).toHaveCount(0);
  await openTab(p, 'home');
  await openSettings(p, 'keys');
  await p.locator('#keysCard .set', { hasText: name }).locator('[data-claim]').click();
  await sure(p, '#keyValue');
  const key = (await p.locator('#keyValue').textContent())!.trim();
  const call = (path: string, body: object) =>
    fetch(`http://127.0.0.1:4300/api/v1${path}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const r = await call('/encrypt/text', { text: 'hi', password: 'a long enough password' });
  expect(r.status).toBe(200);
  const { ciphertext } = (await r.json()) as { ciphertext: string };
  expect((await call('/decrypt/text', { ciphertext, password: 'a long enough password' })).status).toBe(403);

  await hold(page, page.locator('tr', { hasText: name }).getByRole('button', { name: /Revoke/ }));
  await expect(page.locator('tr', { hasText: name })).toContainText('revoked');
  expect((await call('/encrypt/text', { text: 'hi', password: 'a long enough password' })).status).toBe(401);
});

test('suspending someone signs them out and keeps them out', async ({ browser }) => {
  const p = await visitor(browser);
  const user = await signUp(p);
  await synced(p);
  await section('Users');
  await page.locator('#admSearch').fill(user.name);
  const row = page.locator(`[data-user="${user.name}"]`);
  await row.getByRole('button', { name: /Manage/ }).click();
  // Pressed twice instead of held.
  const suspend = row.getByRole('button', { name: /Suspend/ });
  await suspend.click();
  const again = row.getByRole('button', { name: 'Press again to confirm' });
  await expect(again).toBeVisible();
  await page.waitForTimeout(600);
  await again.click();
  await expect(row).toContainText('suspended');
  await p.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(p.locator('#lockReason')).toContainText('signed out');
  await signIn(p, user.name);
  await expect(p.locator('#vSignIn .status.error')).toContainText('suspended');
  await section('Audit log');
  await expect(page.locator('#admin table')).toContainText('user.suspend');
});

test('an official integration connects through the approval page', async ({ browser }) => {
  const id = `sig-${randomBytes(4).toString('hex')}`;
  await section('Official apps');
  await page.locator('#appNew').click();
  await page.locator('#appId').fill(id);
  await page.locator('#appName').fill('Signature PDF');
  await page.locator('#appKind').selectOption('integration');
  await page.locator('#appUris').fill('http://localhost:9/back');
  await page.locator('#appSave').click();
  await expect(page.locator('#appList')).toContainText(id);

  const me = await signUp(await visitor(browser));
  const verifier = randomBytes(32).toString('base64url');
  const q = new URLSearchParams({
    client_id: id,
    redirect_uri: 'http://localhost:9/back',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    state: 'xyz',
  });
  const bad = await visitor(browser, `/authorize?${q.toString().replace('back', 'elsewhere')}`);
  await expect(bad.getByRole('alert')).toContainText("isn't an official");
  const p = await visitor(browser, `/authorize?${q}`);
  await p.route('http://localhost:9/**', (r) => r.fulfill({ body: 'back' }));
  await signInHere(p, me.name);
  await expect(p.locator('#approve')).toContainText('Signature PDF');
  await p.locator('#approveYes').click();
  await p.waitForURL('http://localhost:9/back**');
  const back = new URL(p.url()).searchParams;
  expect(back.get('state')).toBe('xyz');
  const post = (path: string, body: object, token?: string) =>
    fetch(`http://127.0.0.1:4300/api/v1${path}`, {
      method: path === '/vault' ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      ...(path === '/vault' ? {} : { body: JSON.stringify(body) }),
    });
  const r = await post('/oauth/token', {
    code: back.get('code'),
    clientId: id,
    redirectUri: 'http://localhost:9/back',
    codeVerifier: verifier,
  });
  expect(r.status).toBe(200);
  const { accessToken } = (await r.json()) as { accessToken: string };
  expect((await post('/vault', {}, accessToken)).status).toBe(403);
});

test('the client package signs in as an official app and shares one vault with the website', async ({
  browser,
}) => {
  const id = `ext-${randomBytes(4).toString('hex')}`;
  await section('Overview');
  await section('Official apps');
  await page.locator('#appNew').click();
  await page.locator('#appId').fill(id);
  await page.locator('#appName').fill('PacCrypt extension');
  await page.locator('#appSave').click();
  await expect(page.locator('#appList')).toContainText(id);

  const web = await visitor(browser);
  const me = await signUp(web);
  await addLogin(web, 'From the web', 'fox', 'typed-on-the-website-1');
  await synced(web);

  await pc.init(readFileSync('../packages/client/pkg/paccrypt_wasm_bg.wasm'));
  const origin = 'http://127.0.0.1:4300';
  let kept: string | null = null;
  const app = new pc.PacCrypt({
    origin,
    clientId: id,
    device: 'Test',
    onRefreshToken: (t) => void (kept = t),
  });
  await expect(app.signIn(me.name, 'not the password')).rejects.toMatchObject({ code: 'bad_password' });
  await app.signIn(me.name, PASS);
  const found = app.items('vault').find((i) => i.name === 'From the web')!;
  expect(JSON.stringify(found)).not.toContain('typed-on-the-website-1');
  expect(app.reveal('vault', found.id, 'password')).toBe('typed-on-the-website-1');

  // Both change the same section. The app is behind, so it has to merge.
  await addLogin(web, 'Also from the web', 'fox', 'typed-on-the-website-2');
  await synced(web);
  await app.put('vault', {
    type: 'login',
    name: 'From the app',
    username: 'fox',
    password: 'saved-by-the-app-3',
  });
  expect(app.items('vault').map((i) => i.name)).toContain('Also from the web');
  await web.reload();
  await web.locator('#pass').fill(PASS);
  await web.locator('#unlockBtn').click();
  await openTab(web, 'vault');
  await web.locator('#vseg [data-pane="logins"]').click();
  for (const n of ['From the web', 'Also from the web', 'From the app'])
    await expect(web.locator('#logins li', { hasText: n }).first()).toBeVisible();

  // Shares and files, made and opened on this side.
  const passwords = { pickupPassword: 'pickup-word-9', encryptionPassword: 'encryption password 9' };
  const sealed = await pc.sealShare('signed on the device', { ...passwords, sender: me.name });
  const hosted = await app.upload(sealed.file, { hours: 2 });
  const file = await app.download(hosted.url);
  await expect(pc.openShare(file, passwords)).rejects.toBeInstanceOf(pc.PacCryptError);
  const opened = await pc.openShare(file, { ...passwords, releaseCode: sealed.releaseCode! });
  expect(await opened.content.text()).toBe('signed on the device');
  expect((await app.shares()).map((s) => s.id)).toEqual([hosted.id]);
  await app.endShare(hosted.id);
  const big = randomBytes(2_500_000);
  const back = await pc.decryptFile(
    await pc.encryptFile(new Blob([big]), 'a file password'),
    'a file password',
  );
  expect(Buffer.from(await back.arrayBuffer()).equals(big)).toBe(true);
  expect(pc.decryptText(pc.encryptText('hi', 'pw'), 'pw').text).toBe('hi');

  // A restart keeps the session but not the keys, and a refresh token works once.
  const old = kept!;
  app.lock();
  const later = new pc.PacCrypt({ origin, clientId: id, onRefreshToken: (t) => void (kept = t) });
  await later.resume(old);
  await later.unlock(PASS);
  expect(later.items('vault').map((i) => i.name)).toContain('From the app');
  await later.signOut();
  await expect(new pc.PacCrypt({ origin, clientId: id }).resume(old)).rejects.toMatchObject({
    code: 'not_signed_in',
  });
});
