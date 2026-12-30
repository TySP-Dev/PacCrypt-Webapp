import { expect, openTab, signUp, test, visitor } from './fixtures';

test('the server serves the app, and an account can be made and opened', async ({ browser }) => {
  const p = await visitor(browser);
  const errors: string[] = [];
  p.on('pageerror', (e) => errors.push(e.message));
  p.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  await signUp(p);
  for (const t of ['home', 'vault', 'share', 'tools', 'me'] as const) await openTab(p, t);
  // Includes anything the Content Security Policy blocked.
  expect(errors.filter((e) => !/favicon/.test(e))).toEqual([]);
});
