import { splitError } from './rpc';

describe('splitError', () => {
  it('splits core error codes', () => {
    expect(splitError('bad_password: wrong password or corrupted data')).toEqual({
      code: 'bad_password',
      message: 'wrong password or corrupted data',
    });
  });
  it('falls back to a generic code', () => {
    expect(splitError('boom')).toEqual({ code: 'error', message: 'boom' });
  });
});
