import { expect, test } from 'vitest';
import type { Item } from '../../account/profile';
import { codeFor } from './matchCode';

const code = (id: string, issuer: string, label = '') =>
  ({ id, type: 'totp', issuer, label }) as unknown as Item;
const login = (name: string, username = '', url = '') =>
  ({ id: 'l', type: 'login', name, username, url }) as unknown as Item;

test('a login finds its own 2FA code, and none when it is not clear', () => {
  const git = code('g', 'GitHub', 'fox');
  const other = code('o', 'GitHub', 'work');
  const mail = code('m', 'Mail', 'fox');
  expect(codeFor(login('github'), [git, mail])).toBe(git);
  expect(codeFor(login('Code host', '', 'https://github.com/login'), [mail, git])).toBe(git);
  expect(codeFor(login('GitHub', 'work'), [git, other])).toBe(other);
  expect(codeFor(login('GitHub', 'someone'), [git, other])).toBeUndefined();
  expect(codeFor(login('itch.io', 'fox'), [git, mail])).toBeUndefined();
  expect(codeFor(login('Anything'), [code('x', ''), code('y', 'X')])).toBeUndefined();
});
