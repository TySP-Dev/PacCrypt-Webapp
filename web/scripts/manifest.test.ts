import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
// @ts-expect-error plain .mjs helper without types
import { validateManifest } from './manifest.mjs';

describe('patchwork.json', () => {
  it('passes the manifest checks', () => {
    const m = JSON.parse(readFileSync(resolve(__dirname, '../patchwork.json'), 'utf8'));
    expect(validateManifest(m)).toEqual([]);
  });
  it('catches mistakes', () => {
    expect(validateManifest({ version: 1, features: ['nope'] })).toContain('unknown feature nope');
  });
});
