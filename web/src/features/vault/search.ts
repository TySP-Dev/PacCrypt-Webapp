import type { Item } from '../../account/profile';
import { rsaItems } from './Keys';
import { totpItems } from './codes';
import { wifiItems } from './wifiItems';

export interface Found {
  codes: Item[];
  logins: Item[];
  wifi: Item[];
  notes: Item[];
  keys: Item[];
}

/** Everything in the vault that has every word of `query` in it. Passwords and secrets aren't here to search. */
export function searchVault(query: string, vault: Item[], notes: Item[]): Found {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const having =
    (...fields: string[]) =>
    (i: Item) => {
      const text = fields
        .map((f) => (Array.isArray(i[f]) ? (i[f] as unknown[]).join(' ') : String(i[f] ?? '')))
        .join('\n')
        .toLowerCase();
      return words.every((w) => text.includes(w));
    };
  return {
    codes: totpItems(vault).filter(having('issuer', 'label')),
    logins: vault.filter((i) => i.type === 'login').filter(having('name', 'username', 'url', 'note')),
    wifi: wifiItems(vault).filter(having('name', 'note')),
    notes: notes.filter(having('title', 'body', 'tags')),
    keys: rsaItems(vault).filter(having('name')),
  };
}
