/** Who is using PacCrypt, whichever kind of account it is. Public details only. */
import { isMember, usePlatform } from '../patchwork/store';
import type { PwPlayer } from '../patchwork/types';
import { useAccount, type Account } from './native';

export interface Me {
  kind: 'account' | 'patchwork' | 'guest';
  name: string;
  username: string | null;
  since: string | null;
  avatar: string | null;
}

function make(a: Account | null, member: boolean, p: PwPlayer): Me {
  if (a)
    return { kind: 'account', name: a.displayName, username: a.username, since: a.createdOn, avatar: null };
  if (member)
    return {
      kind: 'patchwork',
      name: p.displayName ?? p.username ?? 'Player',
      username: p.username ?? null,
      since: p.memberSince ?? null,
      avatar: p.avatar ?? null,
    };
  return { kind: 'guest', name: 'Guest', username: null, since: null, avatar: null };
}

export function useMe(): Me {
  const a = useAccount((s) => s.account);
  const member = usePlatform((s) => isMember(s));
  const player = usePlatform((s) => s.player);
  return make(a, member, player);
}
export function getMe(): Me {
  const p = usePlatform.getState();
  return make(useAccount.getState().account, isMember(p), p.player);
}
