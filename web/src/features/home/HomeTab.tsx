import { isMember, usePlatform } from '../../patchwork/store';
import { useState } from 'react';
import { useNav, type Tab } from '../../state/nav';
import { setField, useProfile } from '../../account/profile';
import { clearDraft, type Draft } from '../../account/drafts';
import { deviceId, deviceName } from '../../account/device';
import { ago } from '../../app/download';
import { Avatar } from '../../app/TopBar';
import { Pix } from '../../components/Pix';
import type { IconName } from '../../components/Pix';

function greeting(d = new Date()) {
  const h = d.getHours();
  return h < 5 ? 'Up late,' : h < 12 ? 'Good morning,' : h < 18 ? 'Good afternoon,' : 'Good evening,';
}

interface Tool {
  id: string;
  label: string;
  icon: IconName;
  color: string;
  tab: Tab;
  focus?: string | null;
  pane?: string;
}

/** Everything that can be pinned on Home. */
export const PIN_TOOLS: Tool[] = [
  {
    id: 'codes',
    label: 'Codes',
    icon: 'clock',
    color: 'var(--yellow)',
    tab: 'vault',
    focus: null,
    pane: 'codes',
  },
  { id: 'encrypt', label: 'Encrypt', icon: 'lock', color: 'var(--cyan)', tab: 'tools', focus: 't-text' },
  { id: 'share', label: 'Share', icon: 'share', color: 'var(--magenta)', tab: 'share' },
  {
    id: 'passwords',
    label: 'Passwords',
    icon: 'spark',
    color: 'var(--green)',
    tab: 'tools',
    focus: 't-pass',
  },
  {
    id: 'quickcode',
    label: '2FA code',
    icon: 'digits',
    color: 'var(--cyan)',
    tab: 'tools',
    focus: 't-code',
  },
  { id: 'files', label: 'Files', icon: 'files', color: 'var(--cyan)', tab: 'tools', focus: 't-files' },
  {
    id: 'logins',
    label: 'Logins',
    icon: 'key',
    color: 'var(--yellow)',
    tab: 'vault',
    focus: null,
    pane: 'logins',
  },
  {
    id: 'notes',
    label: 'Notes',
    icon: 'note',
    color: 'var(--magenta)',
    tab: 'vault',
    focus: null,
    pane: 'notes',
  },
  { id: 'arcade', label: 'Arcade', icon: 'stick', color: 'var(--yellow)', tab: 'tools', focus: 't-arcade' },
];

const KIND_ICON: Record<string, IconName> = {
  unlock: 'unlock',
  security: 'shield',
  backup: 'disk',
  vault: 'vault',
  share: 'share',
  encrypt: 'lock',
};

function Pinned() {
  const go = useNav((s) => s.go);
  const pinned = useProfile((s) => s.fields.pinned);
  const unlocked = useProfile((s) => s.phase === 'unlocked');
  const [edit, setEdit] = useState(false);
  const ids = Array.isArray(pinned)
    ? pinned.filter((p): p is string => typeof p === 'string')
    : ['codes', 'encrypt', 'share', 'passwords'];
  const tools = ids.map((id) => PIN_TOOLS.find((t) => t.id === id)).filter((t): t is Tool => !!t);
  const toggle = (id: string) =>
    void setField('pinned', ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id].slice(0, 8));
  const left = (i: number) => {
    if (i === 0) return;
    const n = [...ids];
    [n[i - 1], n[i]] = [n[i]!, n[i - 1]!];
    void setField('pinned', n);
  };
  return (
    <div className="glass card" style={{ marginTop: 16 }} id="pinnedCard">
      <div className="hdr">
        <h3>Pinned</h3>
        {unlocked && (
          <button className="pill" onClick={() => setEdit(!edit)} aria-pressed={edit}>
            {edit ? 'Done' : 'Edit'}
          </button>
        )}
      </div>
      <div className="pinned">
        {tools.map((t, i) => (
          <button
            key={t.id}
            className="tile"
            style={{ '--c': t.color } as React.CSSProperties}
            onClick={() => (edit ? left(i) : go(t.tab, t.focus ?? null, t.pane))}
            data-tip={edit ? 'Move left' : undefined}
          >
            <span className="ti">
              <Pix id={t.icon} size={24} />
            </span>
            {t.label}
          </button>
        ))}
      </div>
      {edit && (
        <div
          className="row wrap"
          style={{ gap: 6, marginTop: 10 }}
          role="group"
          aria-label="Choose pinned tools"
        >
          {PIN_TOOLS.map((t) => (
            <button
              key={t.id}
              className={`pill${ids.includes(t.id) ? ' ok' : ''}`}
              aria-pressed={ids.includes(t.id)}
              onClick={() => toggle(t.id)}
            >
              <Pix id={t.icon} /> {t.label}
            </button>
          ))}
          <span className="tiny dim">Tap a pinned tile to move it left.</span>
        </div>
      )}
    </div>
  );
}

function Drafts() {
  const go = useNav((s) => s.go);
  const raw = useProfile((s) => s.fields.drafts);
  const drafts = Object.entries((raw ?? {}) as Record<string, Draft>).sort((a, b) => b[1].at - a[1].at);
  if (!drafts.length) return null;
  return (
    <div className="glass card" id="draftsCard">
      <div className="hdr">
        <h3>Continue where you left off</h3>
        <span className="pill vio">
          <Pix id="lock" /> drafts
        </span>
      </div>
      {drafts.map(([k, d]) => (
        <div className="sub draft" key={k}>
          <div className="ic">
            <Pix id="mail" size={24} />
          </div>
          <div className="grow">
            <b>{d.title}</b>
            <div className="dim small">
              “{d.text.slice(0, 60)}
              {d.text.length > 60 ? '…' : ''}” · from {d.device}, {ago(d.at)}
            </div>
          </div>
          <button className="btn sm" onClick={() => go(d.tab as Tab, d.focus ?? null)}>
            Resume
          </button>
          <button
            className="btn sm ghost"
            aria-label={`Discard draft: ${d.title}`}
            onClick={() => clearDraft(k)}
          >
            <Pix id="cross" />
          </button>
        </div>
      ))}
    </div>
  );
}

function Recent() {
  const go = useNav((s) => s.go);
  const history = useProfile((s) => s.items.history);
  const on = useProfile((s) => !!s.fields.historyOn);
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Recent activity</h3>
        <span className={`pill ${on ? 'ok' : ''}`} data-tip="Stored encrypted. Only you can read it">
          <Pix id="dot" /> Private history · {on ? 'on' : 'off'}
        </span>
      </div>
      {history.length ? (
        <ul className="acts">
          {history.slice(0, 5).map((h) => (
            <li key={h.id}>
              <span className="e">
                <Pix id={KIND_ICON[String(h.kind)] ?? 'dot'} size={24} />
              </span>
              <span>{String(h.text ?? '')}</span>
              <span className="t">{ago(Number(h.at ?? h.updatedAt))}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="tiny dim">
          {on
            ? 'Nothing yet.'
            : 'History is off. Turn it on in Me → Privacy to see what you did, on any device.'}
        </p>
      )}
      <div className="row between wrap" style={{ marginTop: 8 }}>
        <span className="tiny dim">
          Only you can read this. It never holds message text, passwords or file names.
        </span>
        <button className="linkish" onClick={() => go('me', 'logcard')}>
          Full log →
        </button>
      </div>
    </div>
  );
}

function Devices() {
  const devices = useProfile((s) => s.devices);
  const backend = useProfile((s) => s.backend);
  const me = deviceId();
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Your devices</h3>
        {backend === 'cloud' ? (
          <span className="pill ok">in sync</span>
        ) : (
          <span className="pill warn">this browser only</span>
        )}
      </div>
      <div className="devs">
        {!devices.some((d) => d.id === me) && (
          <div className="dev">
            <div className="g">
              <Pix id="laptop" size={24} />
            </div>
            <b>{deviceName()}</b>
            <span>this device · now</span>
          </div>
        )}
        {devices.map((d) => (
          <div className="dev" key={d.id}>
            <div className="g">
              <Pix id={/iPhone|Android/.test(d.name) ? 'phone' : 'laptop'} size={24} />
            </div>
            <b>{d.name}</b>
            <span>{d.id === me ? 'this device · PIN on' : `PIN on · ${ago(d.lastUnlock || d.added)}`}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function HomeTab() {
  const go = useNav((s) => s.go);
  const platform = usePlatform();
  const member = isMember(platform);
  const f = useProfile((s) => s.fields);
  const name =
    (typeof f.nickname === 'string' && f.nickname) ||
    (member ? (platform.player.displayName ?? platform.player.username) : 'Guest');
  return (
    <section className="sec on" id="s-home">
      {!member && (
        <div className="upgrade" style={{ display: 'block' }}>
          <h3>You're in guest mode</h3>
          <div className="small" style={{ marginBottom: 12 }}>
            {platform.mode === 'local'
              ? 'Your profile works, but it only lives in this browser. Open PacCrypt on Patchwork to keep it encrypted in your private saves and use it on every device.'
              : 'Your profile works, but it only lives in this browser. Sign in to keep it encrypted in your private Patchwork saves; your guest data comes with you.'}
          </div>
          {platform.mode !== 'local' && <SignInButton />}
        </div>
      )}
      {f.recoveryConfirmed === false && (
        <div className="upgrade" style={{ display: 'block' }}>
          <h3>Save your recovery code</h3>
          <div className="small" style={{ marginBottom: 12 }}>
            Without it, a forgotten passphrase means losing your data.
          </div>
          <button className="btn sm y" onClick={() => go('me', 'securityCard')}>
            Make a new code
          </button>
        </div>
      )}
      <div className="glass hello">
        <Avatar size="lg" />
        <div className="grow">
          <div className="dim small">{greeting()}</div>
          <h2>
            <span className="nick" id="helloName">
              {name}
            </span>
          </h2>
          <div className="dim small" style={{ marginTop: 4 }}>
            Everything here was decrypted on this device just now.
          </div>
        </div>
      </div>
      <Pinned />
      <Drafts />
      <Recent />
      <Devices />
    </section>
  );
}

export function SignInButton() {
  return (
    <button
      className="btn sm y"
      onClick={() => {
        void window.Patchwork?.player.signIn().catch(() => undefined);
      }}
    >
      Sign in to Patchwork
    </button>
  );
}
