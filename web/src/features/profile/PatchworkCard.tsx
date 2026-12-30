/** Linking a PacCrypt account and a Patchwork account, and moving a vault kept in Patchwork. */
import { useEffect, useRef, useState } from 'react';
import { HoldButton } from '../../components/HoldButton';
import { SetRow } from '../../components/SetRow';
import { api } from '../../net/api';
import { describeError } from '../../crypto/rpc';
import { refreshAccount, useAccount } from '../../account/native';
import { Deriving, PassField, take } from '../../account/LockFlow';
import {
  bringIn,
  clearMoved,
  deleteOldCopy,
  findSource,
  finishMove,
  oldCopyExists,
  openSource,
  type Source,
} from '../../account/move';
import { sure } from '../../account/Sure';
import { openStart } from '../../account/start';
import { useProfile } from '../../account/profile';
import { startPatchwork } from '../../patchwork/boot';
import { sdk } from '../../patchwork/pw';
import { isMember, usePlatform } from '../../patchwork/store';
import { useAct } from './useAct';

interface Code {
  userCode: string;
  url: string;
}

/** Shown while Patchwork waits for the player to say yes. */
function Waiting({ code, onEnd }: { code: Code; onEnd: (ok: boolean, message?: string) => void }) {
  const end = useRef(onEnd);
  useEffect(() => {
    end.current = onEnd;
  });
  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const ask = async () => {
      try {
        const r = await api<{ linked?: unknown }>('GET', '/account/patchwork');
        if (stop) return;
        if (r.linked) return end.current(true);
      } catch (e) {
        if (!stop) end.current(false, describeError(e));
        return;
      }
      timer = setTimeout(() => void ask(), 2100);
    };
    void ask();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, []);
  return (
    <div className="sub inline" role="status" id="linkWait">
      <p className="small">Open Patchwork, check that it shows this code, and connect:</p>
      <p className="bigcode" id="linkCode">
        {code.userCode}
      </p>
      <div className="row">
        <a className="btn pri sm" href={code.url} target="_blank" rel="noopener noreferrer">
          Open Patchwork
        </a>
        <button className="btn ghost sm" onClick={() => end.current(false)}>
          Cancel
        </button>
      </div>
    </div>
  );
}

/** A vault still in Patchwork's saves can be moved in. */
function Move({ src, onDone }: { src: Source; onDone: () => void }) {
  const pass = useRef<HTMLInputElement | null>(null);
  const { busy, act } = useAct();
  const go = () =>
    act(async () => {
      await openSource(src, take(pass));
      await bringIn();
      await finishMove(src);
      onDone();
    }, 'Your Patchwork vault was moved into this account and checked.');
  return (
    <div className="sub inline" id="moveBox">
      <p className="small">
        <b>Your Patchwork saves hold a PacCrypt vault.</b> Enter its passphrase to add everything in it to
        this account. The copy there stays until you delete it.
      </p>
      <PassField
        inputRef={pass}
        id="movePass"
        label="Patchwork vault passphrase"
        autoComplete="off"
        onEnter={() => void go()}
      />
      {busy ? (
        <Deriving />
      ) : (
        <button className="btn pri sm" id="moveGo" style={{ marginTop: 10 }} onClick={() => void go()}>
          Move it here
        </button>
      )}
    </div>
  );
}

function Linked() {
  const linked = useAccount((s) => s.account!.patchwork);
  const app = useAccount((s) => s.config?.patchworkApp);
  const here = usePlatform((s) => (isMember(s) ? s.player.username : undefined));
  const { busy, act } = useAct();
  const [code, setCode] = useState<Code | null>(null);
  const [src, setSrc] = useState<Source | null>(null);
  const [old, setOld] = useState(false);

  const look = async () => {
    const s = await findSource();
    setSrc(s?.kind === 'patchwork' ? s : null);
    setOld(await oldCopyExists());
  };
  // Only this account's own Patchwork player: never offer someone else's saves.
  const mine = !!linked && here?.toLowerCase() === linked.username.toLowerCase();
  useEffect(() => {
    if (mine) look().catch(() => undefined);
  }, [mine]);

  const link = () => act(async () => setCode(await sure(() => api<Code>('POST', '/account/patchwork'))));
  const connect = () =>
    act(async () => {
      if (!(await startPatchwork(app))) throw new Error("Patchwork can't be reached from here.");
      if (!isMember(usePlatform.getState())) await sdk()?.player.signIn();
    });
  const unlink = () =>
    act(async () => {
      await sure(() => api('DELETE', '/account/patchwork'));
      if (mine) await clearMoved().catch(() => undefined);
      await refreshAccount();
    }, 'Unlinked. Your vault stays in this account.');

  return (
    <>
      <SetRow
        icon="link"
        title={linked ? `Linked to @${linked.username}` : 'Link a Patchwork account'}
        sub={
          linked
            ? 'You can start signing in with it. Your master password is still needed'
            : 'For Patchwork friends, high scores and achievements. Your vault stays here'
        }
      >
        {linked ? (
          <HoldButton
            className="btn sm ghost"
            id="unlink"
            label="Unlink Patchwork"
            onHeld={() => void unlink()}
          >
            Unlink
          </HoldButton>
        ) : (
          <button className="btn sm" id="linkPw" disabled={busy || !!code} onClick={() => void link()}>
            Link
          </button>
        )}
      </SetRow>
      {code && (
        <Waiting
          code={code}
          onEnd={(ok, message) => {
            setCode(null);
            void act(
              async () => {
                if (message) throw new Error(message);
                if (!ok) return;
                await refreshAccount();
                await startPatchwork(app);
              },
              ok ? 'Your accounts are linked.' : undefined,
            );
          }}
        />
      )}
      {linked && (
        <SetRow
          icon="globe"
          title="Patchwork in this browser"
          sub={
            mine
              ? `Connected as @${here}`
              : here
                ? `Connected as @${here}, which isn't the account you linked`
                : 'Not connected here. Connect to use its chat, scores and achievements'
          }
        >
          {!here && (
            <button className="btn sm" id="connectPw" disabled={busy} onClick={() => void connect()}>
              Connect
            </button>
          )}
        </SetRow>
      )}
      {mine && src && (
        <Move
          src={src}
          onDone={() => {
            setSrc(null);
            setOld(true);
          }}
        />
      )}
      {mine && old && (
        <SetRow
          icon="box"
          title="Old vault in Patchwork"
          sub="Everything in it was moved here. It isn't kept up to date any more"
        >
          <HoldButton
            className="btn sm danger"
            id="deleteOld"
            ms={2500}
            onHeld={() =>
              void act(async () => {
                await deleteOldCopy();
                setOld(false);
              }, 'The old copy was deleted from Patchwork.')
            }
          >
            Hold to delete
          </HoldButton>
        </SetRow>
      )}
    </>
  );
}

export function PatchworkCard() {
  const use = useProfile((s) => s.use);
  return (
    <div className="glass card m" id="patchworkCard">
      <div className="hdr">
        <h3 style={{ color: 'var(--magenta)' }}>
          {use === 'account' ? 'Patchwork Labs' : 'PacCrypt account'}
        </h3>
      </div>
      {use === 'account' ? (
        <Linked />
      ) : (
        <SetRow
          icon="link"
          title="Create or connect a PacCrypt account"
          sub="One vault on every device, the browser extension and the app. Everything here can come along"
        >
          <button className="btn sm" id="goAccount" onClick={() => void openStart('up')}>
            Create
          </button>
          <button className="btn sm ghost" onClick={() => void openStart('in')}>
            Sign in
          </button>
        </SetRow>
      )}
    </div>
  );
}
