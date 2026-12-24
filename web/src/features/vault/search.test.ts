import { describe, expect, it } from 'vitest';
import type { Item } from '../../account/profile';
import { searchVault } from './search';

const vault = [
  { id: '1', type: 'totp', issuer: 'GitHub', label: 'pixelfox' },
  {
    id: '2',
    type: 'login',
    name: 'Forum',
    username: 'pixelfox',
    url: 'forum.test',
    note: 'old one',
    password: true,
  },
  { id: '3', type: 'rsa', name: 'Work key' },
  { id: '4', type: 'share', label: 'pixelfox' },
  { id: '5', type: 'identity' },
  { id: '7', type: 'wifi', name: 'Arcade Lounge', note: 'by the attic stairs', password: true },
] as unknown as Item[];
const notes = [{ id: '6', title: 'Router', body: 'in the attic', tags: ['home'] }] as unknown as Item[];
const ids = (q: string) =>
  Object.values(searchVault(q, vault, notes))
    .flat()
    .map((i: Item) => i.id);

describe('vault search', () => {
  it('looks through every kind', () => {
    expect(ids('PixelFox')).toEqual(['1', '2']);
    expect(ids('attic')).toEqual(['7', '6']);
    expect(ids('lounge')).toEqual(['7']);
    expect(ids('home')).toEqual(['6']);
    expect(ids('work')).toEqual(['3']);
    expect(ids('old')).toEqual(['2']);
  });
  it('needs every word, in any order', () => {
    expect(ids('fox git')).toEqual(['1']);
    expect(ids('git attic')).toEqual([]);
  });
  it('never matches the password marker', () => expect(ids('true')).toEqual([]));
});
