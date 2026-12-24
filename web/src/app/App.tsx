import { useEffect, useState } from 'react';
import { bootPatchwork } from '../patchwork/boot';
import { isMember, isPickupMode, usePlatform } from '../patchwork/store';
import { onShareFragment, takeShareFragment } from '../features/share/fragment';
import { PickupScreen } from '../features/share/PickupScreen';
import { useSession } from '../state/session';
import { useSettings } from '../state/settings';
import { detectProfile, hardLock, useProfile } from '../account/profile';
import { startAutoLock } from '../account/autolock';
import { CreateView, OfflineView, RecoveryShow, UnlockViews } from '../account/LockFlow';
import { Tips } from '../components/Tips';
import { Sprite } from './Sprite';
import { Shell } from './Shell';
import { LockScreen } from './LockScreen';
import '../theme/arcade.css';
import '../theme/app.css';

/** Keeps the body classes the Arcade Pocket CSS keys off (locked, guest) in step with state. */
function useBodyClasses(showLock: boolean) {
  const guest = usePlatform((s) => !isMember(s));
  const accent = useSettings((s) => s.settings.accent);
  useEffect(() => {
    document.body.classList.toggle('locked', showLock);
    document.body.classList.toggle('guest', guest);
  }, [showLock, guest]);
  useEffect(() => {
    if (/^#[0-9a-f]{6}$/i.test(accent)) document.documentElement.style.setProperty('--accent', accent);
  }, [accent]);
}

export function App() {
  const [booted, setBooted] = useState(false);
  // The recovery code is shown once after a profile is created, then the app opens.
  const recovery = useProfile((s) => s.pendingRecovery);
  const setRecovery = (c: string | null) => useProfile.setState({ pendingRecovery: c });
  const locked = useSession((s) => s.locked);
  const reason = useSession((s) => s.lockReason);
  const phase = useProfile((s) => s.phase);
  const showLock = locked || phase !== 'unlocked' || recovery !== null;
  const pickupMode = usePlatform((s) => isPickupMode(s));
  // A #ps1. link opens the share first, whatever the mode (it was already removed from the URL).
  const [fragment, setFragment] = useState<string | null>(() => takeShareFragment());
  useBodyClasses(showLock);
  // A link opened while PacCrypt is already running only changes the hash.
  useEffect(() => onShareFragment(() => setFragment(takeShareFragment())), []);

  useEffect(() => {
    const stopAuto = startAutoLock();
    void bootPatchwork((prev, next) => {
      // A different account (or sign-out) must never see, or write over, the previous account's data.
      if (prev.username !== next.username) {
        hardLock('Account changed, so PacCrypt locked.');
        setRecovery(null);
        void detectProfile();
      }
    })
      .then(() => (isPickupMode(usePlatform.getState()) ? undefined : detectProfile()))
      .catch(() => useProfile.setState({ phase: 'offline' }))
      .finally(() => setBooted(true));
    return stopAuto;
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
      <Tips />
      <div className="bgfx" aria-hidden="true">
        <i />
        <i />
        <i />
        <i />
      </div>
      {pickupMode ? (
        <PickupScreen key={fragment} fragment={fragment} />
      ) : fragment ? (
        <PickupScreen key={fragment} fragment={fragment} onContinue={() => setFragment(null)} />
      ) : showLock ? (
        <LockScreen
          title={
            phase === 'new'
              ? 'CREATE YOUR PROFILE'
              : phase === 'offline'
                ? "CAN'T REACH PATCHWORK"
                : recovery
                  ? 'SAVE YOUR RECOVERY CODE'
                  : undefined
          }
        >
          {recovery ? (
            <RecoveryShow code={recovery} onDone={() => setRecovery(null)} />
          ) : phase === 'new' ? (
            <>
              {reason && (
                <p className="dim small" id="lockReason" role="status" style={{ marginBottom: 10 }}>
                  {reason}
                </p>
              )}
              <CreateView />
            </>
          ) : phase === 'locked' ? (
            <UnlockViews reason={reason} />
          ) : phase === 'checking' ? (
            <p className="dim small" role="status">
              Checking for your profile…
            </p>
          ) : phase === 'offline' ? (
            <OfflineView />
          ) : (
            <p className="dim small">{reason}</p>
          )}
        </LockScreen>
      ) : (
        <Shell />
      )}
    </>
  );
}
