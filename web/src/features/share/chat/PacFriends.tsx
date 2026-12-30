/** Friends on PacCrypt's own chat: asking, answering, removing and blocking. */
import { useState } from 'react';
import { HoldButton } from '../../../components/HoldButton';
import { api } from '../../../net/api';
import { useAct } from '../../profile/useAct';
import { nameOf } from './networks';
import { useChat } from './service';

const at = (name: string) => `/chat/friends/${encodeURIComponent(name)}`;
const ask = (username: string) => api<{ state: string }>('POST', '/chat/friends', { username });

/** The server tells both sides when something changed, so nothing here updates the list itself. */
export function AddFriend() {
  const asks = useChat((s) => s.asks);
  const [name, setName] = useState('');
  const { busy, act } = useAct();
  const who = name.trim().replace(/^@/, '');
  const add = () =>
    act(async () => {
      if (!who) throw new Error('Enter a PacCrypt username first.');
      await ask(who);
      setName('');
    }, `Friend request sent to @${who}.`);
  return (
    <div id="pacFriends">
      <label className="label" htmlFor="friendName">
        Add a friend by PacCrypt username
      </label>
      <div className="row">
        <input
          className="field"
          id="friendName"
          value={name}
          maxLength={33}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void add();
          }}
        />
        <button className="btn sm" id="friendAdd" disabled={busy} onClick={() => void add()}>
          Add
        </button>
      </div>
      {asks.map((a) => (
        <div className="row wrap between ask" key={a.username} data-ask={a.username}>
          <span className="small">
            <b>@{a.username}</b>{' '}
            {a.state === 'incoming'
              ? 'wants to be friends'
              : a.state === 'asked'
                ? 'was asked'
                : 'is blocked'}
          </span>
          <span className="row">
            {a.state === 'incoming' && (
              <>
                <button
                  className="btn sm"
                  data-accept-friend
                  aria-label={`Accept @${a.username}`}
                  onClick={() => void act(() => ask(a.username))}
                >
                  Accept
                </button>
                <button
                  className="btn sm ghost"
                  aria-label={`Block @${a.username}`}
                  onClick={() => void act(() => api('POST', '/chat/block', { username: a.username }))}
                >
                  Block
                </button>
              </>
            )}
            <button
              className="btn sm ghost"
              aria-label={`${END[a.state]} @${a.username}`}
              onClick={() => void act(() => api('DELETE', at(a.username)))}
            >
              {END[a.state]}
            </button>
          </span>
        </div>
      ))}
    </div>
  );
}
const END = { incoming: 'Decline', asked: 'Cancel', blocked: 'Unblock' };

export function EndFriendship({ peer }: { peer: string }) {
  const { act } = useAct();
  const name = nameOf(peer);
  return (
    <>
      <HoldButton
        className="btn ghost"
        id="unfriend"
        label={`Remove @${name}`}
        onHeld={() => void act(() => api('DELETE', at(name)), `@${name} was removed.`)}
      >
        Remove friend
      </HoldButton>
      <HoldButton
        className="btn ghost"
        id="blockFriend"
        label={`Block @${name}`}
        onHeld={() =>
          void act(
            () => api('POST', '/chat/block', { username: name }),
            `@${name} can't write to you any more.`,
          )
        }
      >
        Block
      </HoldButton>
    </>
  );
}
