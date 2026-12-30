import { test, expect, openApp, openSettings, openTab, PASS } from './fixtures';
import { addLogin, addNote, addTotp, dumpStorage, lock, pane, synced, textShare, unlock } from './helpers';

// Security tests: the promises in SECURITY.md, checked from the outside.

const SECRET = {
  login: 'Zx9-login-secret-Qw',
  note: 'zebra-note-secret-body',
  totp: 'JBSWY3DPEHPK3PXP',
  share: 'giraffe-share-secret',
  pin: '739164',
};

async function fillProfile(page: import('@playwright/test').Page) {
  await addLogin(page, 'itch.io', 'pixelfox', SECRET.login);
  await addNote(page, 'my note title', SECRET.note);
  await addTotp(page, SECRET.totp, 'GitHub', 'pixelfox');
  await textShare(page, SECRET.share);
}

test('nothing secret is stored, requested, logged or put in the URL', async ({ page }) => {
  const seen: string[] = [];
  page.on('request', (r) => seen.push(`${r.method()} ${r.url()} ${r.postData() ?? ''}`));
  page.on('console', (m) => seen.push(m.text()));
  page.on('framenavigated', (f) => seen.push(f.url()));
  await openApp(page);
  await fillProfile(page);
  await openSettings(page, 'security');
  await page.locator('label:has(#pinSwitch)').click();
  await page.locator('#pinNew').fill(SECRET.pin);
  await page.locator('#pinNew2').fill(SECRET.pin);
  await page.locator('#pinSave').click();
  await expect(page.locator('#securityMsg')).toContainText('Quick unlock is on');
  await synced(page);
  const stored = await dumpStorage(page);
  expect(stored).toContain('keyring');
  const all = stored + seen.join('\n');
  for (const s of [PASS, 'my note title', 'pickup-pass-1', 'encrypt-pass-22', ...Object.values(SECRET)])
    expect(all, `leaked: ${s}`).not.toContain(s);
  // The TOTP secret isn't there as raw bytes in base64 either.
  expect(stored).not.toContain(
    Buffer.from('Hello!\xde\xad\xbe\xef', 'latin1').toString('base64').slice(0, 12),
  );
  expect(await page.evaluate(() => document.cookie)).toBe('');
});

test('locking removes every decrypted value from the page', async ({ page }) => {
  await openApp(page);
  await fillProfile(page);
  await pane(page, 'logins');
  await page.getByRole('button', { name: 'Show password' }).click();
  await expect(page.locator('#logins')).toContainText(SECRET.login);
  await openTab(page, 'tools');
  await page.locator('#enc-input').fill(SECRET.note);
  await lock(page);
  const left = await page.evaluate(
    () =>
      document.documentElement.outerHTML +
      Array.from(document.querySelectorAll('input,textarea'), (e) => (e as HTMLInputElement).value).join(
        '\n',
      ),
  );
  for (const s of ['itch.io', 'my note title', 'GitHub', ...Object.values(SECRET)])
    expect(left, `still in the page: ${s}`).not.toContain(s);
});

test('passphrase fields are cleared as soon as they are read', async ({ page }) => {
  await openApp(page);
  await lock(page);
  await page.locator('#pass').fill('wrong one here');
  await page.locator('#unlockBtn').click();
  await expect(page.locator('#pass')).toHaveValue('');
  await expect(page.locator('#vPass [role=alert]')).toBeVisible();
});

test('auto-lock: idle time and a hidden tab both lock', async ({ page }) => {
  await page.clock.install();
  await openApp(page);
  await page.clock.fastForward('09:00');
  await expect(page.locator('#dock')).toBeVisible();
  await page.clock.fastForward('02:00');
  await expect(page.locator('#lockReason')).toContainText('idle');
  await unlock(page, PASS);
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.clock.fastForward('00:45');
  await expect(page.locator('#lockReason')).toContainText('background');
});

test('a copied password leaves the clipboard, even if the player switched windows', async ({
  page,
  context,
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.clock.install();
  await openApp(page);
  await addLogin(page, 'itch.io', 'fox', SECRET.login);
  // Browsers refuse clipboard access while the window is unfocused: that is the normal case,
  // because people copy a password in order to paste it somewhere else.
  await page.evaluate(() => {
    const w = window as unknown as { away: boolean };
    w.away = false;
    document.hasFocus = () => !w.away;
    const c = navigator.clipboard;
    const read = c.readText.bind(c);
    const write = c.writeText.bind(c);
    const deny = () => Promise.reject(new DOMException('not focused', 'NotAllowedError'));
    c.readText = () => (w.away ? deny() : read());
    c.writeText = (t) => (w.away ? deny() : write(t));
  });
  const read = () => page.evaluate(() => navigator.clipboard.readText());
  await page.locator('#logins li').getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(read).toBe(SECRET.login);
  await page.evaluate(() => void ((window as unknown as { away: boolean }).away = true));
  await page.clock.fastForward('00:31');
  await page.evaluate(() => {
    (window as unknown as { away: boolean }).away = false;
    window.dispatchEvent(new Event('focus'));
  });
  await expect.poll(read).toBe('');
  // It must not wipe something the player copied since.
  await page.locator('#logins li').getByRole('button', { name: 'Copy password' }).click();
  await expect.poll(read).toBe(SECRET.login);
  await page.evaluate(() => navigator.clipboard.writeText('my own text'));
  await page.clock.fastForward('00:31');
  await page.waitForTimeout(200);
  expect(await read()).toBe('my own text');
});

test('hostile text is shown as text everywhere it can appear', async ({ page, browser }) => {
  const evil = '<img src=x onerror="window.__xss=1"><script>window.__xss=1</script>';
  await openApp(page);
  await openTab(page, 'me');
  await page.locator('#nickInput').fill(evil.slice(0, 40));
  await page.locator('#nickInput').press('Enter');
  await addLogin(page, evil, evil, evil);
  await addNote(page, evil, evil);
  await pane(page, 'codes');
  await page.getByRole('button', { name: 'Paste URI' }).click();
  await page
    .locator('#totpUri')
    .fill(
      `otpauth://totp/${encodeURIComponent(evil)}?secret=JBSWY3DPEHPK3PXP&issuer=${encodeURIComponent(evil)}`,
    );
  await page.locator('#totpAdd').click();
  await expect(page.locator('#totp .acct')).toHaveCount(1);
  const hash = await textShare(page, evil, { release: false, note: evil });
  await openTab(page, 'home');
  const clean = async (p: typeof page) => {
    expect(await p.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    await expect(p.locator('#root img[src="x"], #root script')).toHaveCount(0);
  };
  await clean(page);
  const r = await (await browser.newContext()).newPage();
  await openApp(r, '?pw=visitor', hash, { profile: false });
  await r.locator('#pkPickup').fill('pickup-pass-1');
  await r.locator('#pkOpen').click();
  await expect(r.locator('#pkMeta')).toContainText('<img src=x');
  await r.locator('#pkEnc').fill('encrypt-pass-22');
  await r.locator('#pkDecrypt').click();
  await expect(r.locator('#pkText')).toHaveText(evil);
  await clean(r);
});

test('a malformed otpauth link is refused and the vault keeps working', async ({ page }) => {
  await openApp(page);
  await addTotp(page, SECRET.totp, 'GitHub', 'fox');
  await page.getByRole('button', { name: 'Paste URI' }).click();
  await page.locator('#totpUri').fill('otpauth://totp/%é?secret=%é%é');
  await page.locator('#totpAdd').click();
  await expect(page.locator('#addTotp [role=alert]')).toBeVisible();
  await expect(page.locator('#addTotp [role=alert]')).not.toContainText('unreachable');
  await addLogin(page, 'after', 'fox', 'still-works-1');
});

test('the page has no forms, inline handlers or outside links', async ({ page }) => {
  await openApp(page);
  for (const t of ['home', 'vault', 'share', 'tools', 'me'] as const) {
    await openTab(page, t);
    const bad = await page.evaluate(() =>
      Array.from(document.querySelectorAll('*'))
        .filter(
          (e) =>
            e.tagName === 'FORM' ||
            e.tagName === 'IFRAME' ||
            e.getAttributeNames().some((a) => a.startsWith('on')) ||
            new URL(e.getAttribute('href') ?? '', location.href).origin !== location.origin,
        )
        .map((e) => e.outerHTML.slice(0, 120)),
    );
    expect(bad).toEqual([]);
  }
});
