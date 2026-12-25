import { expect, it } from 'vitest';
import { addFiles, countText, MAX_FILES, MAX_TOTAL } from './files';

const file = (name: string, size = 1, lastModified = 1) => ({ name, size, lastModified }) as File;

it('adds files once, up to the limits, and says what was left out', () => {
  const a = file('a');
  expect(addFiles([a], [file('a'), file('b')]).files.map((f) => f.name)).toEqual(['a', 'b']);
  // The same name with other contents is another file.
  expect(addFiles([a], [file('a', 2)]).files).toHaveLength(2);
  // One file may use all of it; two leave room for the list.
  expect(addFiles([], [file('x', MAX_TOTAL)])).toEqual({ files: [file('x', MAX_TOTAL)], problem: null });
  const over = addFiles([a], [file('big', MAX_TOTAL - 1), file('ok')]);
  expect(over.files.map((f) => f.name)).toEqual(['a', 'ok']);
  expect(over.problem).toBe("big didn't fit. A share holds up to 256 MB in all.");
  const many = addFiles(
    [],
    Array.from({ length: MAX_FILES + 3 }, (_, i) => file(String(i))),
  );
  expect(many.files).toHaveLength(MAX_FILES);
  expect(many.problem).toContain('3 files left out');
  expect([countText(1), countText(3)]).toEqual(['1 file', '3 files']);
});
