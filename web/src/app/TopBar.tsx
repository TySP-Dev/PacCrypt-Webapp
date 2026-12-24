import { lockNow, useProfile } from '../account/profile';
import { isMember, usePlatform } from '../patchwork/store';
import { useNav } from '../state/nav';
import { Brand } from './Mascot';
import { CloudSyncing, GradientBadge } from '../components/rui/effects';
import { Icon } from './Sprite';
import { reportBug } from './support';
import { Face } from '../components/Pix';
import { FACES } from '../components/pix-art';
import { useSync } from '../state/sync';
import { version } from '../../package.json';

/** The release version, e.g. "v1.0.0 beta". */
const VERSION = `v${version.replace('-', ' ')}`;

const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

export function TopBar() {
  const setPalette = useNav((s) => s.setPalette);
  const platform = usePlatform();
  const sync = useSync();
  const member = isMember(platform);
  const name = platform.player.username;
  return (
    <>
      <header className="top">
        <div className="brand">
          <Brand />
          <div className="row" style={{ gap: 6 }}>
            <GradientBadge className="ver">{VERSION}</GradientBadge>
            <span className="tiny dim tag">End-to-end encrypted</span>
          </div>
        </div>
        <button
          className="ibtn"
          id="cmdBtn"
          data-tip={`Command palette (${isMac ? 'Cmd' : 'Ctrl'} K)`}
          aria-label="Open command palette"
          onClick={() => setPalette(true)}
        >
          <Icon id="cmd" />
        </button>
        <button
          className="ibtn"
          id="bugBtn"
          data-tip="Report a bug"
          aria-label="Report a bug"
          onClick={() => void reportBug()}
        >
          <Icon id="bug" />
        </button>
        <button
          className="ibtn"
          id="lockBtn"
          data-tip="Lock now (or press Esc three times)"
          aria-label="Lock now"
          onClick={() => void lockNow()}
        >
          <Icon id="lock" />
        </button>
      </header>
      <div className="pwstrip" tabIndex={0} role="region" aria-label="Patchwork status">
        <span className="chip" id="playerChip">
          <Avatar size="sm" />
          {member ? <span>@{name}</span> : <span>Guest</span>}
          {member && <span className="pwlogo">PW</span>}
        </span>
        <CloudSyncing text={sync.label} state={member ? sync.state : 'local'} />
      </div>
    </>
  );
}

export function Avatar({ size, className }: { size?: 'sm' | 'lg' | 'xl'; className?: string }) {
  const player = usePlatform((s) => s.player);
  const signedIn = usePlatform((s) => isMember(s));
  const emoji = useProfile((s) => s.fields.avatarEmoji);
  const initials = signedIn
    ? (player.displayName ?? player.username ?? '?')
        .split(/\s+/)
        .map((w) => w[0])
        .join('')
        .slice(0, 2)
        .toUpperCase()
    : 'G';
  return (
    <span className={`avatar ${size ?? ''} me ${className ?? ''}`} data-av aria-hidden="true">
      {typeof emoji === 'string' && emoji in FACES ? (
        <Face id={emoji} />
      ) : signedIn && player.avatar ? (
        <img src={player.avatar} alt="" width="100%" height="100%" style={{ borderRadius: '50%' }} />
      ) : (
        initials
      )}
    </span>
  );
}
