import type { ReactNode } from 'react';
import { useMe } from '../account/who';
import { useProfile } from '../account/profile';
import { PixelText } from '../theme/PixelText';
import { Avatar } from './TopBar';
import { Icon } from './Sprite';

/** The lock screen frame from mock 7. The unlock form itself is passed in as children. */
export function LockScreen({ children, title }: { children: ReactNode; title?: ReactNode }) {
  const me = useMe();
  const start = useProfile((s) => s.phase === 'start');
  return (
    <div className="lock" id="lock">
      <div className="lockcard glass">
        <div className="locklogo" data-rui="ShinyText">
          <PixelText text="PACCRYPT" px={4} color="url(#shine)" label={false} />
          <span className="sr">PacCrypt</span>
        </div>
        <div className="orbwrap" data-rui="GlowingOrb">
          <div className="orbpulse" aria-hidden="true">
            <div className="orb" />
            <div className="orb2" />
          </div>
          {start ? (
            <span className="avatar xl me" aria-hidden="true">
              <Icon id="logo" />
            </span>
          ) : (
            <Avatar size="xl" />
          )}
        </div>
        <h1>
          {title ?? (
            <>
              WELCOME BACK,{' '}
              <span className="nick" style={{ color: 'var(--yellow)' }}>
                {me.name}
              </span>
            </>
          )}
        </h1>
        <div className="who">
          {start
            ? 'Encrypt, share and store. Only you hold the keys.'
            : me.kind === 'guest'
              ? 'Guest profile · stored on this device only'
              : `@${me.username} · ${me.kind === 'account' ? 'PacCrypt' : 'Patchwork'} member since ${me.since}`}
        </div>
        {children}
        <div className="lockfoot">
          {me.kind === 'patchwork' && (
            <span className="chip np">
              <span className="pwlogo">PW</span>
              <span>Connected to Patchwork</span>
            </span>
          )}
          <span className="chip np">
            <Icon id="shield" small style={{ color: 'var(--green)' }} /> Nothing leaves this device
            unencrypted
          </span>
          <a className="linkish" href="./accessibility">
            Accessibility
          </a>
        </div>
      </div>
    </div>
  );
}
