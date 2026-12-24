import { lockNow, useProfile } from '../account/profile';
import { totpItems } from '../features/vault/codes';
import { CodeRow } from '../features/vault/Authenticator';
import { isMember, usePlatform } from '../patchwork/store';
import { useNav } from '../state/nav';
import { Avatar } from './TopBar';

export function LeftSide() {
  const go = useNav((s) => s.go);
  const vault = useProfile((s) => s.items.vault);
  const codes = totpItems(vault).slice(0, 6);
  return (
    <aside className="side" aria-label="Shortcuts">
      <div className="glass card y">
        <div className="hdr">
          <h3 style={{ color: 'var(--yellow)' }}>Quick codes</h3>
          <button className="pill" onClick={() => go('vault', null, 'codes')}>
            Vault →
          </button>
        </div>
        {codes.length ? (
          <div id="quick">
            {codes.map((it) => (
              <CodeRow key={it.id} it={it} mini />
            ))}
          </div>
        ) : (
          <p className="tiny dim">Authenticator codes show here once you add them.</p>
        )}
      </div>
    </aside>
  );
}

export function RightSide() {
  const platform = usePlatform();
  const member = isMember(platform);
  const nick = useProfile((s) => s.fields.nickname);
  return (
    <aside className="side" aria-label="Profile and status">
      <div className="glass card y" style={{ textAlign: 'center' }}>
        <Avatar size="lg" className="center" />
        <h3 className="nick" style={{ color: 'var(--yellow)', letterSpacing: '.08em', marginTop: 10 }}>
          {(typeof nick === 'string' && nick) ||
            (member ? (platform.player.displayName ?? platform.player.username) : 'Guest')}
        </h3>
        <div className="small dim" style={{ marginTop: 4 }}>
          {member
            ? `@${platform.player.username} · member since ${platform.player.memberSince}`
            : 'Guest · this device only'}
        </div>
        <div className="row wrap" style={{ justifyContent: 'center', marginTop: 12, gap: 8 }}>
          <span className="pill ok">🔓 Unlocked</span>
          <button className="pill" onClick={() => void lockNow()}>
            Lock now
          </button>
        </div>
      </div>
    </aside>
  );
}
