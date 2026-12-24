/** Hands a generated password from the Password tool to a new login, without React state. */
let pending: string | null = null;
export const setPendingPassword = (p: string) => (pending = p);
export const takePendingPassword = () => {
  const p = pending;
  pending = null;
  return p;
};
export const hasPendingPassword = () => pending !== null;
