/** The files a PacShare is made of. */

export const MAX_FILES = 100;
export const MAX_TOTAL = 256 * 1024 * 1024;
/** Several files need a little room for the list of their names. */
const LIST_ROOM = 256 * 1024;

export const totalOf = (files: { size: number }[]) => files.reduce((n, f) => n + f.size, 0);
export const countText = (n: number) => `${n} file${n === 1 ? '' : 's'}`;

const same = (a: File, b: File) =>
  a.name === b.name && a.size === b.size && a.lastModified === b.lastModified;

/** Adds files as far as they fit, and says which did not and why. */
export function addFiles(have: File[], more: File[]): { files: File[]; problem: string | null } {
  const files = [...have];
  const big: string[] = [];
  let many = 0;
  for (const f of more) {
    if (files.some((x) => same(x, f))) continue;
    const max = files.length ? MAX_TOTAL - LIST_ROOM : MAX_TOTAL;
    if (files.length >= MAX_FILES) many++;
    else if (totalOf(files) + f.size > max) big.push(f.name);
    else files.push(f);
  }
  const problem = big.length
    ? `${big.length === 1 ? big[0] : countText(big.length)} didn't fit. A share holds up to 256 MB in all.`
    : many
      ? `A share holds up to ${MAX_FILES} files. ${countText(many)} left out.`
      : null;
  return { files, problem };
}
