import type { ReactNode } from 'react';
import { isMember, usePlatform } from '../patchwork/store';
import { PixelText } from '../theme/PixelText';
import { Avatar } from './TopBar';
import { Icon } from './Sprite';

/** The lock screen frame from mock 7. The unlock form itself is passed in as children. */
export function LockScreen({ children, title }: { children: ReactNode; title?: ReactNode }) {
  const platform = usePlatform();
  const member = isMember(platform);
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
          <Avatar size="xl" />
        </div>
        <h1>
          {title ?? (
            <>
              WELCOME BACK,{' '}
              <span className="nick" style={{ color: 'var(--yellow)' }}>
                {member ? (platform.player.displayName ?? platform.player.username) : 'Guest'}
              </span>
            </>
          )}
        </h1>
        <div className="who">
          {member
            ? `@${platform.player.username} · Patchwork member since ${platform.player.memberSince}`
            : 'Guest profile · stored on this device only'}
        </div>
        {children}
        <div className="lockfoot">
          <span className="chip np">
            <span className="pwlogo">PW</span>
            <span>
              {platform.mode === 'local'
                ? 'Not in Patchwork'
                : member
                  ? 'Signed in to Patchwork'
                  : 'Signed out'}
            </span>
          </span>
          <span className="chip np">
            <Icon id="shield" small style={{ color: 'var(--green)' }} /> Nothing leaves this device
            unencrypted
          </span>
        </div>
      </div>
    </div>
  );
}
