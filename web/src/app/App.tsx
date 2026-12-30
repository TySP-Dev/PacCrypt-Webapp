import { useEffect, useState } from 'react';
import { onPatchworkPlayer, startPatchwork } from '../patchwork/boot';
import { getUse, loadAccount, loadConfig, useAccount } from '../account/native';
import { StartScreen, START_TITLE } from '../account/StartScreen';
import { showStart, useStart } from '../account/start';
import { SureDialog } from '../account/Sure';
import { useMe } from '../account/who';
import { onShareFragment, takeShareFragment } from '../features/share/fragment';
import { NoEmail } from '../features/share/NoEmail';
import { PickupScreen } from '../features/share/PickupScreen';
import { useSession } from '../state/session';
import { useSettings } from '../state/settings';
import { detectProfile, hardLock, toStart, useProfile } from '../account/profile';
import { isMember, usePlatform } from '../patchwork/store';
import { startAutoLock } from '../account/autolock';
import { CreateView, OfflineView, RecoveryShow, UnlockViews } from '../account/LockFlow';
import { Tips } from '../components/Tips';
import { Sprite } from './Sprite';
import { Shell } from './Shell';
import { LockScreen } from './LockScreen';
import { LockWarning } from './LockWarning';
import '../theme/arcade.css';
import '../theme/app.css';

/** Keeps the body classes the Arcade Pocket CSS keys off (locked, guest) in step with state. */
function useBodyClasses(showLock: boolean) {
  const guest = useMe().kind === 'guest';
  const accent = useSettings((s) => s.settings.accent);
  useEffect(() => {
    document.body.classList.toggle('locked', showLock);
    document.body.classList.toggle('guest', guest);
  }, [showLock, guest]);
  useEffect(() => {
    if (/^#[0-9a-f]{6}$/i.test(accent)) document.documentElement.style.setProperty('--accent', accent);
  }, [accent]);
}

/** Loads settings, then whatever this browser was last used with. */
async function boot() {
  const config = await loadConfig();
  useSettings.getState().apply(config?.settings);
  const use = getUse();
  if (use === 'account' && !(await loadAccount())) showStart('in');
  if (use === 'patchwork') {
    if (!(await startPatchwork(config?.patchworkApp)))
      return void toStart(
        "Patchwork can't be reached right now. Your vault is safe there; try again in a moment.",
      );
    if (!isMember(usePlatform.getState()))
      return void toStart('Connect to Patchwork again to open your vault.');
  }
  await detectProfile();
  // Scores, achievements and Patchwork friends for a linked account. The vault doesn't need them.
  if (use === 'account' && useAccount.getState().account?.patchwork)
    void startPatchwork(config?.patchworkApp);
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
  const startView = useStart((s) => s.view);
  const use = useProfile((s) => s.use);
  // A #ps1. link opens the share first, whatever the mode (it was already removed from the URL).
  const [fragment, setFragment] = useState<string | null>(() => takeShareFragment());
  useBodyClasses(showLock);
  // A link opened while PacCrypt is already running only changes the hash.
  useEffect(() => onShareFragment(() => setFragment(takeShareFragment())), []);

  useEffect(() => {
    const stopAuto = startAutoLock();
    onPatchworkPlayer((prev, next) => {
      // A PacCrypt account's vault doesn't depend on who is signed in to Patchwork.
      if (useProfile.getState().use !== 'patchwork') return;
      // A different player (or a sign-out) must never see, or write over, the previous one's data.
      if (prev.username !== next.username) {
        hardLock('Account changed, so PacCrypt locked.');
        setRecovery(null);
        void detectProfile();
      }
    });
    void boot()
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
      <SureDialog />
      <div className="bgfx" aria-hidden="true" />
      {fragment?.startsWith('noemail.') ? (
        <NoEmail token={fragment.slice('noemail.'.length)} onContinue={() => setFragment(null)} />
      ) : fragment ? (
        <PickupScreen key={fragment} fragment={fragment} onContinue={() => setFragment(null)} />
      ) : phase === 'start' && startView === 'pickup' ? (
        <PickupScreen fragment={null} onContinue={() => showStart('choose')} />
      ) : showLock ? (
        <LockScreen
          title={
            phase === 'start'
              ? START_TITLE[startView]
              : phase === 'new'
                ? 'CREATE YOUR PROFILE'
                : phase === 'offline'
                  ? use === 'account'
                    ? "CAN'T REACH THE SERVER"
                    : "CAN'T REACH PATCHWORK"
                  : recovery
                    ? 'SAVE YOUR RECOVERY CODE'
                    : undefined
          }
        >
          {recovery ? (
            <RecoveryShow code={recovery} onDone={() => setRecovery(null)} />
          ) : phase === 'start' ? (
            <StartScreen />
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
        <>
          <Shell />
          <LockWarning />
        </>
      )}
    </>
  );
}
