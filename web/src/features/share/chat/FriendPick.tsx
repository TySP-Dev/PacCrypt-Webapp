import type { ReactNode } from 'react';
import type { PwFriend } from '../../../patchwork/types';
import { nameOf } from './networks';
import { isOnline } from './service';

export const initials = (u: string) =>
  u
    .replace(/[^a-z0-9]/gi, '')
    .slice(0, 2)
    .toUpperCase();
export const hue = (u: string) =>
  `hsl(${[...u].reduce((a, c) => a + c.charCodeAt(0) * 37, 0) % 360} 90% 60%)`;

/** One friend to press: avatar, name and a line about them. */
export function FriendPick({
  friend: f,
  sub,
  cls = '',
  disabled,
  pressed,
  onPick,
}: {
  friend: PwFriend;
  sub: ReactNode;
  cls?: string;
  disabled?: boolean;
  pressed?: boolean;
  onPick: () => void;
}) {
  const name = nameOf(f.username);
  return (
    <button
      className="pick"
      data-friend={f.username}
      disabled={disabled}
      aria-pressed={pressed}
      onClick={onPick}
    >
      <span className="avatar sm c" style={{ ['--av' as string]: hue(name) }}>
        {initials(name)}
        <em className={isOnline(f) ? 'on' : ''} />
      </span>
      <span className="who">
        <span>@{name}</span>
        <small className={cls}>{sub}</small>
      </span>
    </button>
  );
}
