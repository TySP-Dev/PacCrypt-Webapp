import { isMember, usePlatform } from '../../patchwork/store';
import { useNav } from '../../state/nav';
import { Avatar } from '../../app/TopBar';

function greeting(d = new Date()) {
  const h = d.getHours();
  return h < 5 ? 'Up late,' : h < 12 ? 'Good morning,' : h < 18 ? 'Good afternoon,' : 'Good evening,';
}

export default function HomeTab() {
  const go = useNav((s) => s.go);
  const platform = usePlatform();
  const member = isMember(platform);
  const name = member ? (platform.player.displayName ?? platform.player.username) : 'Guest';
  return (
    <section className="sec on" id="s-home">
      {!member && (
        <div className="upgrade" style={{ display: 'block' }}>
          <h3>You're using PacCrypt on this device only</h3>
          <div className="small" style={{ marginBottom: 12 }}>
            {platform.mode === 'local'
              ? 'PacCrypt is running outside Patchwork, so nothing syncs. Open it on Patchwork to keep an encrypted profile in your private saves.'
              : 'Sign in to Patchwork to keep your encrypted profile in your private saves and use it on every device.'}
          </div>
          {platform.mode !== 'local' && <SignInButton />}
        </div>
      )}
      <div className="glass hello">
        <Avatar size="lg" />
        <div className="grow">
          <div className="dim small">{greeting()}</div>
          <h2>
            <span className="nick">{name}</span> <span style={{ textShadow: 'none' }}>👾</span>
          </h2>
          <div className="dim small" style={{ marginTop: 4 }}>
            Everything here is decrypted on this device only.
          </div>
        </div>
      </div>
      <div className="glass card" style={{ marginTop: 16 }}>
        <div className="hdr">
          <h3>Pinned</h3>
        </div>
        <div className="pinned">
          <button
            className="tile"
            style={{ '--c': 'var(--yellow)' } as React.CSSProperties}
            onClick={() => go('vault', null, 'codes')}
          >
            <span className="ti">⏱</span>Codes
          </button>
          <button
            className="tile"
            style={{ '--c': 'var(--cyan)' } as React.CSSProperties}
            onClick={() => go('tools', 't-text')}
          >
            <span className="ti">🔐</span>Encrypt
          </button>
          <button
            className="tile"
            style={{ '--c': 'var(--magenta)' } as React.CSSProperties}
            onClick={() => go('share')}
          >
            <span className="ti">💬</span>Share
          </button>
          <button
            className="tile"
            style={{ '--c': 'var(--green)' } as React.CSSProperties}
            onClick={() => go('tools', 't-pass')}
          >
            <span className="ti">✨</span>Passwords
          </button>
        </div>
      </div>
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
