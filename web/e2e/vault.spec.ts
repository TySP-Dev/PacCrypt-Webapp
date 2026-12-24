import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test, expect, openApp, openTab, settledText, PASS } from './fixtures';
import { addLogin } from './helpers';

const known = JSON.parse(
  readFileSync(resolve(process.cwd(), '../crates/paccrypt-core/tests/vectors/known.json'), 'utf8'),
);

/** Independent TOTP (RFC 6238) in Node, to check the WASM codes against. */
function totp(secretB32: string, t: number, digits = 6, period = 30, alg = 'sha1') {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of secretB32.replace(/[\s=]/g, '').toUpperCase())
    bits += A.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(t / period)));
  const h = createHmac(alg, key).update(msg).digest();
  const o = h[h.length - 1]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}

async function addSecret(
  page: import('@playwright/test').Page,
  secret: string,
  issuer: string,
  label: string,
) {
  await page.getByRole('button', { name: 'Enter secret' }).click();
  await page.locator('#totpSecret').fill(secret);
  await page.locator('#totpIssuer').fill(issuer);
  await page.locator('#totpLabel').fill(label);
  await page.locator('#totpAdd').click();
}

/** The shown code matches the reference for now or the neighbouring window (clock edges). */
async function expectCode(text: string, secret: string, digits = 6, period = 30, alg = 'sha1') {
  const now = Date.now() / 1000;
  const ok = [-period, 0, period].map((d) => totp(secret, now + d, digits, period, alg));
  expect(ok).toContain(text.replace(/\s/g, ''));
}

test('authenticator codes match an independent TOTP', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'vault');
  await addSecret(page, 'jbsw y3dp ehpk 3pxp', 'GitHub', 'pixelfox');
  const row = page.locator('#totp .acct').first();
  await expect(row.locator('[data-code]')).not.toHaveText('--- ---');
  await expectCode((await row.locator('[data-code]').textContent())!, 'JBSWY3DPEHPK3PXP');
  // The secret never shows up in the page.
  expect(await page.content()).not.toContain('JBSWY3DPEHPK3PXP');

  await page.getByRole('button', { name: 'Paste URI' }).click();
  await page
    .locator('#totpUri')
    .fill(
      'otpauth://totp/ACME:pixel?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME&algorithm=SHA256&digits=8&period=60',
    );
  await page.locator('#totpAdd').click();
  const acme = page.locator('#totp .acct', { hasText: 'ACME' });
  await expect(acme.locator('[data-code]')).not.toHaveText('--- ---');
  await expectCode(
    (await acme.locator('[data-code]').textContent())!,
    'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    8,
    60,
    'sha256',
  );

  // Bad secrets are refused with a clear message.
  await addSecret(page, 'not base32 !!', 'x', 'y');
  await expect(page.locator('#addTotp [role=alert]')).toContainText('base32');
});

test('new secret shows a QR code; quick codes appear in the side panel', async ({ page, isMobile }) => {
  await openApp(page);
  await openTab(page, 'vault');
  await page.getByRole('button', { name: 'New + QR' }).click();
  await page.locator('#totpIssuer').fill('Jam Server');
  await page.locator('#totpAdd').click();
  await expect(page.locator('#totpQr svg.qr')).toBeVisible();
  const secret = (await page.locator('#totpQr code').textContent())!.replace(/\s/g, '');
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  await expectCode((await page.locator('#totp [data-code]').first().textContent())!, secret);
  if (!isMobile) await expect(page.locator('#quick .acctq')).toHaveCount(1);
});

test('password generator saves a login; the password stays hidden until asked', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  const pw = await settledText(page, '#pwOut');
  await page.getByRole('button', { name: 'Save to vault' }).click();
  await expect(page.locator('#loginForm')).toBeVisible();
  await expect(page.locator('#loginPass')).toHaveValue(pw);
  await page.locator('#loginName').fill('itch.io');
  await page.locator('#loginUser').fill('pixelfox');
  await page.locator('#loginSave').click();
  const row = page.locator('#logins li', { hasText: 'itch.io' });
  await expect(row).toContainText('from the password generator');
  expect(await page.content()).not.toContain(pw);
  await row.getByRole('button', { name: 'Show password' }).click();
  await expect(row.locator('[data-pw]')).toHaveText(pw);

  // Editing without a new password keeps the old one.
  await row.getByRole('button', { name: 'Edit itch.io' }).click();
  await page.locator('#loginUser').fill('pixel.fox');
  await page.locator('#loginSave').click();
  const edited = page.locator('#logins li', { hasText: 'pixel.fox' });
  await edited.getByRole('button', { name: 'Show password' }).click();
  await expect(edited.locator('[data-pw]')).toHaveText(pw);
  await edited.getByRole('button', { name: 'Hide password' }).click();
  await expect(edited.locator('[data-pw]')).not.toHaveText(pw);
});

test('notes: create, filter by tag, edit, and render as text', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'vault');
  await page.locator('#vseg [data-pane="notes"]').click();
  await expect(page.locator('#noteNew')).toHaveCount(0);
  await page.locator('#s-vault').getByRole('button', { name: '+ Write a note' }).click();
  await page.locator('#noteTitle').fill('Jam server');
  await page.locator('#noteBody').fill('<img src=x onerror=alert(1)> ports 22, 8080');
  await page.getByLabel('Tags').fill('jam, ops');
  await page.locator('#noteSave').click();
  const note = page.locator('#notes .note', { hasText: 'Jam server' });
  await expect(note).toContainText('<img src=x');
  await expect(page.locator('#notes img')).toHaveCount(0);
  await page.locator('.tag', { hasText: 'ops' }).first().click();
  await expect(page.locator('#notes .note')).toHaveCount(1);
});

test('RSA key: save to the vault from Encrypt, then use it again', async ({ page }) => {
  await openApp(page);
  await openTab(page, 'tools');
  await page.locator('[data-alg="rsa_hybrid"]').click();
  await page.fill('textarea[aria-label="PEM key"]', known.rsa.private_pem);
  await page.getByRole('button', { name: 'Import PEM' }).click();
  await page.locator('#t-text').getByRole('button', { name: 'Save to vault' }).click();
  await expect(page.locator('#t-text').getByRole('button', { name: 'Save to vault' })).toBeHidden();
  await openTab(page, 'vault');
  await page.locator('#vseg [data-pane="keys"]').click();
  await expect(page.locator('#keys li')).toHaveCount(1);
  await page.locator('#keys li').getByRole('button', { name: 'Use' }).click();
  await expect(page.locator('#t-text .keyline')).toContainText('Key pair');
  await page.locator('#t-text').getByRole('tab', { name: 'Decrypt' }).click();
  await page.fill('#enc-input', known.rsa.items[0].ciphertext);
  await page.click('#enc-run');
  await expect(page.locator('#enc-output')).toHaveText(known.rsa.items[0].plaintext);
});

test('vault syncs to a second device', async ({ browser }) => {
  const KEY = 'pwmock:saves:pixelfox';
  const a = await browser.newPage();
  await openApp(a);
  await openTab(a, 'vault');
  await addSecret(a, 'JBSWY3DPEHPK3PXP', 'GitHub', 'pixelfox');
  await expect(a.locator('#syncChip')).toHaveAttribute('data-status', 'Saving…');
  await expect(a.locator('#syncChip')).toHaveAttribute('data-status', 'Synced', { timeout: 15_000 });
  const saves = await a.evaluate((k) => localStorage.getItem(k), KEY);
  const b = await browser.newPage();
  await b.addInitScript(([k, s]) => s && localStorage.setItem(k!, s), [KEY, saves]);
  await openApp(b, '?pw=framed', '', { profile: false });
  await b.locator('#pass').fill(PASS);
  await b.locator('#unlockBtn').click();
  await openTab(b, 'vault');
  await expect(b.locator('#totp .acct', { hasText: 'GitHub' })).toBeVisible();
  await expectCode((await b.locator('#totp [data-code]').first().textContent())!, 'JBSWY3DPEHPK3PXP');
});

test('logins: one add button at a time, and both parts can be copied', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await openTab(page, 'vault');
  await page.locator('#vseg [data-pane="logins"]').click();
  const top = page.locator('#loginNew');
  const middle = page.locator('#s-vault').getByRole('button', { name: '+ Add a login' });
  // Empty: only the one in the middle. In the form: neither. With a login: only the top one.
  await expect(middle).toBeVisible();
  await expect(top).toHaveCount(0);
  await middle.click();
  await expect(page.locator('#loginForm')).toBeVisible();
  await expect(middle).toHaveCount(0);
  await expect(top).toHaveCount(0);
  await page.locator('#loginName').fill('itch.io');
  await page.locator('#loginUser').fill('pixelfox');
  await page.locator('#loginPass').fill('s3cret one');
  await page.locator('#loginSave').click();
  await expect(top).toBeVisible();
  await expect(middle).toHaveCount(0);
  // A search with no matches isn't an empty vault.
  await page.locator('#vaultSearch').fill('zzz');
  await expect(top).toBeVisible();
  await expect(middle).toHaveCount(0);
  await page.locator('#vaultSearch').fill('');

  const row = page.locator('#logins li');
  const read = () => page.evaluate(() => navigator.clipboard.readText());
  await row.getByRole('button', { name: 'Copy username' }).click();
  await expect.poll(read).toBe('pixelfox');
  await row.getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(read).toBe('s3cret one');
  await top.click();
  await expect(top).toHaveCount(0);
});

test('import passwords and 2FA codes from another app', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openApp(page);
  await openTab(page, 'vault');
  await page.locator('#vseg [data-pane="logins"]').click();
  const choose = async (name: string, body: string | Buffer) => {
    const chooser = page.waitForEvent('filechooser');
    await page.locator('#importChoose').click();
    await (await chooser).setFiles({ name, mimeType: 'text/plain', buffer: Buffer.from(body) });
  };
  const csv = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
    ',,login,itch.io,<b>hi</b>,,0,https://itch.io,pixelfox,"imp0rted, ""pw""",JBSWY3DPEHPK3PXP',
    ',,login,Broken,,,0,https://b.example,fox,second-pw,not base32!',
    ',,note,A note,text,,0,,,,',
  ].join('\r\n');
  await page.getByRole('button', { name: 'Import from another app' }).click();
  await expect(page.locator('#loginNew')).toHaveCount(0);

  await choose('locked.json', '{"encrypted":true,"data":"x"}');
  await expect(page.locator('#importer [role=alert]')).toContainText('without encryption');

  await choose('export.csv', csv);
  await expect(page.locator('#importer [role=status]')).toHaveText('Found 2 logins and 1 2FA code.');
  await expect(page.locator('#importFailed')).toContainText('Broken');
  await expect(page.locator('#importer')).toContainText('1 other item');
  // The page only gets names, and nothing is saved before Import.
  expect(await page.content()).not.toMatch(/imp0rted|second-pw|JBSWY3DP/);
  await expect(page.locator('#logins li')).toHaveCount(0);
  await page.locator('#importSave').click();
  await expect(page.locator('#importer')).toContainText('delete the file', { timeout: 15_000 });
  await page.getByRole('button', { name: 'Done' }).click();
  await expect(page.locator('#logins li')).toHaveCount(2);
  await expect(page.locator('#logins .n')).toHaveText(['Broken', 'itch.io']);
  const row = page.locator('#logins li', { hasText: 'itch.io' });
  await row.getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe('imp0rted, "pw"');

  // The same file again brings nothing new, from the Authenticator tab too.
  await page.locator('#vseg [data-pane="codes"]').click();
  await expect(page.locator('#totp .acct')).toHaveCount(1);
  await expectCode((await page.locator('#totp [data-code]').first().textContent())!, 'JBSWY3DPEHPK3PXP');
  await page.getByRole('button', { name: 'Import file' }).click();
  await choose('export.csv', csv);
  await expect(page.locator('#importer')).toContainText('Nothing new to import');
  await expect(page.locator('#importSave')).toHaveCount(0);
});

test('every saved login is the same size, however long its details are', async ({ page }) => {
  await openApp(page);
  const long = 'a-very-long-password-that-does-not-fit-in-its-box-'.repeat(3);
  await addLogin(page, 'itch.io', 'fox', 'pw');
  await addLogin(
    page,
    'A site with quite a long name for one login',
    `${'long.name.'.repeat(8)}@example.test`,
    long,
  );
  const heights = () =>
    page
      .locator('#logins .login')
      .evaluateAll(
        (l) =>
          new Set(
            l.map((e) =>
              Math.round(
                e.querySelector('.pair')!.getBoundingClientRect().bottom -
                  e.querySelector('.top')!.getBoundingClientRect().top,
              ),
            ),
          ).size,
      );
  await expect(page.locator('#logins .login')).toHaveCount(2);
  expect(await heights()).toBe(1);
  const row = page.locator('#logins li', { hasText: 'A site' });
  await row.getByRole('button', { name: 'Show password' }).click();
  await expect(row.locator('[data-pw]')).toHaveText(long);
  expect(await heights()).toBe(1);
  // The end of a long password can still be reached.
  expect(
    await row.locator('[data-pw]').evaluate((e) => ((e.scrollLeft = 9999), e.scrollLeft)),
  ).toBeGreaterThan(0);
});
