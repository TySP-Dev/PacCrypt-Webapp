import { useEffect, useState } from 'react';
import { bootPatchwork } from '../patchwork/boot';
import { isMember, usePlatform } from '../patchwork/store';
import { useSession } from '../state/session';
import { useSettings } from '../state/settings';
import { Sprite } from './Sprite';
import { Shell } from './Shell';
import { LockScreen } from './LockScreen';
import { ShinyButton } from '../components/rui/effects';
import '../theme/arcade.css';
import '../theme/app.css';

/** Keeps the body classes the Arcade Pocket CSS keys off (locked, guest) in step with state. */
function useBodyClasses() {
  const locked = useSession((s) => s.locked);
  const guest = usePlatform((s) => !isMember(s));
  const accent = useSettings((s) => s.settings.accent);
  useEffect(() => {
    document.body.classList.toggle('locked', locked);
    document.body.classList.toggle('guest', guest);
  }, [locked, guest]);
  useEffect(() => {
    if (/^#[0-9a-f]{6}$/i.test(accent)) document.documentElement.style.setProperty('--accent', accent);
  }, [accent]);
}

export function App() {
  const [booted, setBooted] = useState(false);
  const locked = useSession((s) => s.locked);
  useBodyClasses();

  useEffect(() => {
    void bootPatchwork((prev, next) => {
      // A different account (or sign-out) must never see the previous account's data.
      if (prev.username !== next.username) useSession.getState().lock('Account changed, so PacCrypt locked.');
    }).then(() => {
      setBooted(true);
      useSession.getState().unlock();
    });
  }, []);

  if (!booted) {
    return (
      <div className="boot" role="status">
        <Sprite />
        Starting PacCrypt…
      </div>
    );
  }
  return (
    <>
      <Sprite />
      <div className="bgfx" aria-hidden="true">
        <i />
        <i />
        <i />
        <i />
      </div>
      {locked ? (
        <LockScreen>
          <div className="view on">
            <p className="dim small">{useSession.getState().lockReason ?? 'PacCrypt is locked.'}</p>
            <ShinyButton
              className="block"
              icon="lock"
              onClick={() => useSession.getState().unlock()}
              style={{ marginTop: 12 }}
            >
              Resume
            </ShinyButton>
          </div>
        </LockScreen>
      ) : (
        <Shell />
      )}
    </>
  );
}
