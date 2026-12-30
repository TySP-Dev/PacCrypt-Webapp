import { useEffect, useMemo, useRef, useState } from 'react';
import { PixelText } from '../../theme/PixelText';
import { Avatar } from '../../app/TopBar';
import { setField, useProfile } from '../../account/profile';
import { useMe } from '../../account/who';
import { SetRow } from '../../components/SetRow';
import { Face, Pix } from '../../components/Pix';
import { FACES } from '../../components/pix-art';
import { useNav } from '../../state/nav';
import { useSections } from '../settings/sections';

function ProfileHead() {
  const f = useProfile((s) => s.fields);
  const me = useMe();
  const [nick, setNick] = useState<string>(typeof f.nickname === 'string' ? f.nickname : '');
  const remote = typeof f.nickname === 'string' ? f.nickname : '';
  const editing = useRef(false);
  // Take a change synced from another device unless the user is typing here.
  useEffect(() => {
    if (!editing.current) setNick(remote);
  }, [remote]);
  const saveNick = () => {
    editing.current = false;
    if (nick.trim() !== remote) void setField('nickname', nick.trim().slice(0, 40));
  };
  return (
    <div className="glass profilehead">
      <Avatar size="xl" />
      <div className="grow" style={{ minWidth: 200 }}>
        <span className="label">Nickname</span>
        <input
          className="field"
          id="nickInput"
          value={nick}
          maxLength={40}
          placeholder={me.name}
          aria-label="Nickname"
          onChange={(e) => {
            editing.current = true;
            setNick(e.target.value);
          }}
          onBlur={saveNick}
          onKeyDown={(e) => e.key === 'Enter' && saveNick()}
        />
        <div className="emojis" role="radiogroup" aria-label="Avatar">
          <button
            className={!f.avatarEmoji ? 'on' : ''}
            role="radio"
            aria-checked={!f.avatarEmoji}
            onClick={() => void setField('avatarEmoji', null)}
            aria-label={me.avatar ? 'Patchwork avatar' : 'Initials'}
            data-tip={me.avatar ? 'Your Patchwork avatar' : 'Your initials'}
          >
            {me.avatar ? 'PW' : 'Aa'}
          </button>
          {Object.entries(FACES).map(([e, face]) => (
            <button
              key={e}
              className={f.avatarEmoji === e ? 'on' : ''}
              role="radio"
              aria-checked={f.avatarEmoji === e}
              onClick={() => void setField('avatarEmoji', e)}
              aria-label={face.name}
              data-tip={face.name}
            >
              <Face id={e} />
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

const LOG_KINDS = ['all', 'unlock', 'security', 'vault', 'share', 'backup'] as const;

function ActivityLog() {
  const history = useProfile((s) => s.items.history);
  const on = useProfile((s) => !!s.fields.historyOn);
  const [kind, setKind] = useState<(typeof LOG_KINDS)[number]>('all');
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const rows = useMemo(
    () =>
      history.filter(
        (h) =>
          (kind === 'all' || h.kind === kind) &&
          (!q ||
            String(h.text ?? '')
              .toLowerCase()
              .includes(q.toLowerCase())),
      ),
    [history, kind, q],
  );
  return (
    <div className="glass card" id="logcard">
      <div className="hdr">
        <h3>Private activity log</h3>
        <span className="pill vio">
          <Pix id="lock" /> only you
        </span>
      </div>
      <div data-rui="LogsExplorer">
        <div className="logtools">
          <div className="seg" role="radiogroup" aria-label="Filter by kind">
            {LOG_KINDS.map((k) => (
              <button
                key={k}
                role="radio"
                aria-checked={kind === k}
                className={kind === k ? 'on' : ''}
                onClick={() => setKind(k)}
              >
                {k[0]!.toUpperCase() + k.slice(1)}
              </button>
            ))}
          </div>
          <div className="search">
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Filter log"
              aria-label="Filter log"
            />
          </div>
        </div>
        <ul className="logs" id="logList">
          {rows.length === 0 && (
            <li className="empty">
              {on ? 'No entries match' : 'History is off. Turn it on in Settings → Privacy.'}
            </li>
          )}
          {rows.map((h) => (
            <li
              key={h.id}
              tabIndex={0}
              className={open === h.id ? 'open' : ''}
              onClick={() => setOpen(open === h.id ? null : h.id)}
              onKeyDown={(e) => e.key === 'Enter' && setOpen(open === h.id ? null : h.id)}
            >
              <span className="lt">
                {new Date(Number(h.at ?? h.updatedAt)).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                })}
              </span>
              <span className={`lv ${String(h.kind)}`}>{String(h.kind).toUpperCase()}</span>
              <span className="lm">{String(h.text ?? '')}</span>
              <pre>
                {JSON.stringify(
                  { kind: h.kind, device: h.device, at: new Date(Number(h.at ?? h.updatedAt)).toISOString() },
                  null,
                  2,
                )}
              </pre>
            </li>
          ))}
        </ul>
        <div className="tiny dim" style={{ marginTop: 8 }}>
          Encrypted · keeps your last 500 actions · never message text, passwords or file names
        </div>
      </div>
    </div>
  );
}

/** The way into each part of the settings page. */
function SettingsCard() {
  const go = useNav((n) => n.go);
  return (
    <div className="glass card" id="settingsCard">
      <div className="hdr">
        <h3>Settings</h3>
      </div>
      {useSections().map((x) => (
        <SetRow key={x.id} icon={x.icon} title={x.text} sub={x.sub}>
          <button
            className="btn sm"
            data-section={x.id}
            aria-label={`Open ${x.text} settings`}
            onClick={() => go('settings', null, x.id)}
          >
            Open
          </button>
        </SetRow>
      ))}
    </div>
  );
}

export default function MeTab() {
  return (
    <section className="sec on" id="s-me">
      <div className="sechead">
        <h2>
          <PixelText text="ME" px={5} />
        </h2>
        <p>Your vault is encrypted on this device. Nobody else can read any of it, including us.</p>
      </div>
      <ProfileHead />
      <SettingsCard />
      <ActivityLog />
    </section>
  );
}
