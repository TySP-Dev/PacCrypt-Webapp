import { DEFAULT_SETTINGS, mergeSettings } from './settings';

describe('settings', () => {
  it('compiles defaults from patchwork.json', () => {
    expect(DEFAULT_SETTINGS.defaultAlgorithm).toBe('aes_gcm');
    expect(DEFAULT_SETTINGS.pbkdf2Iterations).toBe(200000);
    expect(DEFAULT_SETTINGS.accent).toBe('#ffd400');
  });
  it('ignores unknown keys, wrong types and out-of-range values', () => {
    const s = mergeSettings({
      pbkdf2Iterations: 5,
      defaultAlgorithm: 'rot13',
      accent: 'red',
      enablePacman: 'yes',
      evil: '<script>',
      passwordDefaultLength: 32,
    });
    expect(s.pbkdf2Iterations).toBe(200000);
    expect(s.defaultAlgorithm).toBe('aes_gcm');
    expect(s.accent).toBe('#ffd400');
    expect(s.enablePacman).toBe(true);
    expect(s.passwordDefaultLength).toBe(32);
    expect('evil' in s).toBe(false);
  });
});
