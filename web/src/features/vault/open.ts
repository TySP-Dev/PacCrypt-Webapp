/** The search result a vault tab should open for editing when it shows next. */
let id: string | null = null;
export const openNext = (item: string) => {
  id = item;
};
export const peekOpen = () => id;
export const clearOpen = () => {
  id = null;
};
