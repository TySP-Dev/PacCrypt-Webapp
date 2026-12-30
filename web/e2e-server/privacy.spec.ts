import type { Page } from '@playwright/test';
import { addLogin, addNote, synced } from '../e2e/helpers';
import { expect, newName, openTab, saveRecovery, startAt, test, visitor } from './fixtures';

// PLAN: the server never sees a master password, a key or anything a user typed into PacCrypt.
// This uses the real app and the real server, then searches everything that was sent and kept.

const SECRET = {
  master: 'Zephyr-quartz-umbrella-7731',
  login: 'Kestrel-login-secret-5520',
  loginName: 'Obsidian Bakery Portal',
  note: 'Marigold note about the lighthouse',
  share: 'Tamarind message inside a share',
  pickup: 'Verbena-pickup-word-44',
  encryption: 'Juniper-encryption-phrase-91',
  chat: 'Saffron words in a chat message',
};

/** A text as it could turn up in a request, a dump or a file: plain, hex, or inside base64. */
function forms(s: string): string[] {
  const b = Buffer.from(s);
  const out = [s, b.toString('hex')];
  for (const pad of [0, 1, 2]) {
    const t = Buffer.concat([Buffer.alloc(pad), b]).toString('base64');
    // Only the characters that don't depend on what comes before and after.
    const mid = t.slice(Math.ceil((pad * 4) / 3), Math.floor(((pad + b.length) * 8) / 6));
    out.push(mid, mid.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  return out;
}

function record(p: Page, into: string[]) {
  p.on('request', (r) => {
    into.push(r.url(), JSON.stringify(r.headers()), r.postDataBuffer()?.toString('latin1') ?? '');
  });
  p.on('websocket', (ws) => ws.on('framesent', (f) => into.push(String(f.payload))));
}

test('nothing readable is sent to the server or kept by it', async ({ browser }) => {
  test.setTimeout(60_000);
  const sent: string[] = [];
  const keys: string[] = [];
  const join = async () => {
    const p = await visitor(browser);
    record(p, sent);
    p.on('request', (r) => {
      const b = r.postData();
      if (!r.url().endsWith('/auth/signup') || !b) return;
      const { authKey, recoveryAuth } = JSON.parse(b) as { authKey: string; recoveryAuth: string };
      keys.push(authKey, recoveryAuth);
    });
    const name = newName();
    await startAt(p, 'vSignUp');
    await p.locator('#upName').fill(name);
    await p.locator('#upPass').fill(SECRET.master);
    await p.locator('#upPass2').fill(SECRET.master);
    await p.locator('#passStrength', { hasText: 'bits' }).waitFor();
    await p.locator('#upBtn').click();
    return { p, name, recovery: await saveRecovery(p) };
  };
  const [a, b] = await Promise.all([join(), join()]);

  await addLogin(a.p, SECRET.loginName, 'fox', SECRET.login);
  await addNote(a.p, 'A title', SECRET.note);

  await openTab(a.p, 'share');
  await a.p.locator('#psSettingsBtn').click();
  await a.p.locator('#psSettings').getByRole('radio', { name: 'Text', exact: true }).click();
  await a.p.locator('#psText').fill(SECRET.share);
  await a.p.locator('#psPickup').fill(SECRET.pickup);
  await a.p.locator('#psEnc').fill(SECRET.encryption);
  await a.p.locator('#psBuild').click();
  await a.p.locator('#psLink').waitFor();
  await a.p.locator('#psMade').getByRole('button', { name: 'Show release code' }).click();
  const release = (await a.p.locator('[data-pw="release code"]').textContent())!.trim();

  await openTab(b.p, 'share');
  await a.p.locator('#friendName').fill(b.name);
  await a.p.locator('#friendAdd').click();
  await b.p.locator(`[data-ask="${a.name}"] [data-accept-friend]`).click();
  await a.p.locator(`[data-friend="pc:${b.name}"]`).click();
  await b.p.locator(`[data-friend="pc:${a.name}"]`).click();
  await a.p.locator('#safetyBtn').waitFor();
  await a.p.locator('#compose').fill(SECRET.chat);
  await a.p.locator('#chatSend').click();
  await expect(b.p.locator('#bubbles')).toContainText(SECRET.chat);
  await synced(a.p);

  const all = sent.join('\n');
  const kept = Buffer.from(await (await fetch('http://127.0.0.1:4304/')).arrayBuffer()).toString('latin1');
  // The search works: names are not secret, and both must be found.
  for (const n of [a.name, b.name]) for (const where of [all, kept]) expect(where).toContain(n);
  expect(forms(a.name).some((f) => Buffer.from(`xx{"n":"${a.name}"}`).toString('base64').includes(f))).toBe(
    true,
  );

  const secrets = { ...SECRET, release, recovery: a.recovery, recoveryBare: a.recovery.replace(/-/g, '') };
  for (const [what, s] of Object.entries(secrets))
    for (const f of forms(s)) {
      expect(all.includes(f), `${what} was sent`).toBe(false);
      expect(kept.includes(f), `${what} is kept`).toBe(false);
    }
  // The proofs are sent, but only their hashes may be kept.
  expect(keys).toHaveLength(4);
  for (const k of keys) {
    expect(all).toContain(k);
    for (const f of [k, Buffer.from(k, 'base64url').toString('hex')])
      expect(kept.includes(f), 'a sign-in key is kept').toBe(false);
  }
});
