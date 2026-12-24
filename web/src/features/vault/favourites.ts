/** The codes Quick codes shows. Kept in the profile, not on the items, so starring doesn't reorder them. */
import { setField, useProfile, type Item, type ProfileFields } from '../../account/profile';
import { toast } from '../../state/toasts';

export const MAX_QUICK = 4;

/** The starred ones, in the order they were starred. Ids of deleted codes don't count. */
export function starred(fields: ProfileFields, codes: Item[]): Item[] {
  const ids = Array.isArray(fields.quickCodes) ? (fields.quickCodes as unknown[]) : [];
  return ids.flatMap((id) => codes.find((c) => c.id === id) ?? []).slice(0, MAX_QUICK);
}

export function toggleStar(it: Item, codes: Item[]) {
  const ids = starred(useProfile.getState().fields, codes).map((c) => c.id);
  if (ids.includes(it.id))
    return setField(
      'quickCodes',
      ids.filter((id) => id !== it.id),
    );
  if (ids.length >= MAX_QUICK) {
    toast(`Quick codes has room for ${MAX_QUICK}. Take the star off another one first.`, { kind: 'warn' });
    return Promise.resolve();
  }
  return setField('quickCodes', [...ids, it.id]);
}
