import type { Item } from '../../account/profile';

const plain = (s: unknown) =>
  String(s ?? '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]/gu, '');
/** The 2FA code that belongs to a login, by its name or website. None when it isn't clear. */
export function codeFor(login: Item, codes: Item[]): Item | undefined {
  const [name, url] = [plain(login.name), plain(login.url)];
  const hits = codes.filter((c) => {
    const issuer = plain(c.issuer);
    return issuer.length > 2 && (issuer === name || name.includes(issuer) || url.includes(issuer));
  });
  const mine = hits.filter((c) => plain(c.label) === plain(login.username));
  return mine.length === 1 ? mine[0] : hits.length === 1 ? hits[0] : undefined;
}
