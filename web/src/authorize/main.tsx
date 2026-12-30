/**
 * Where official integrations send people to say yes: /authorize?client_id&redirect_uri&
 * code_challenge&state. The integration gets PacShare access only and never sees the password.
 */
import { StrictMode, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Sprite } from '../app/Sprite';
import { ShinyButton } from '../components/rui/effects';
import { describeError } from '../crypto/rpc';
import { api } from '../net/api';
import { loadAccount, useAccount } from '../account/native';
import { PageFrame, PageSignIn } from '../account/PageSignIn';
import '../theme/arcade.css';
import '../theme/app.css';

const q = new URLSearchParams(location.search);
const ask = {
  clientId: q.get('client_id') ?? '',
  redirectUri: q.get('redirect_uri') ?? '',
  codeChallenge: q.get('code_challenge') ?? '',
  state: q.get('state') ?? '',
};

function Authorize() {
  const account = useAccount((s) => s.account);
  const [app, setApp] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const p = new URLSearchParams({ clientId: ask.clientId, redirectUri: ask.redirectUri });
    Promise.all([api<{ name: string }>('GET', `/oauth/app?${p}`), loadAccount().catch(() => null)]).then(
      ([r]) => setApp(r.name),
      (e: unknown) => setErr(describeError(e)),
    );
  }, []);
  const yes = () => {
    setBusy(true);
    setErr(null);
    api<{ redirect: string }>('POST', '/oauth/approve', ask).then(
      (r) => location.assign(r.redirect),
      (e: unknown) => {
        setErr(describeError(e));
        setBusy(false);
      },
    );
  };
  // Only to an address the server has just confirmed belongs to this app.
  const no = () => {
    const to = new URL(ask.redirectUri);
    to.searchParams.set('error', 'access_denied');
    to.searchParams.set('state', ask.state);
    location.assign(to);
  };
  if (!app)
    return (
      <PageFrame title={err ? "This link doesn't work" : 'One moment'}>
        <p className="small" role={err ? 'alert' : 'status'}>
          {err ?? 'Checking the app…'}
        </p>
        {err && (
          <a className="btn sm" href="./">
            Go to PacCrypt
          </a>
        )}
      </PageFrame>
    );
  return (
    <PageFrame title={`Connect ${app}?`}>
      {!account ? (
        <PageSignIn>
          <p className="small">
            Sign in to PacCrypt to let <b>{app}</b> send PacShares for you. Your password stays on this
            device: {app} never sees it.
          </p>
        </PageSignIn>
      ) : (
        <div id="approve">
          <p className="small">
            <b>{app}</b> wants to use your account <b>@{account.username}</b>. It will be able to:
          </p>
          <ul className="small">
            <li>send PacShares in your name</li>
            <li>list and end the PacShares in your account</li>
          </ul>
          <p className="small">
            It can&apos;t open your vault, read your chats or change your account. You can end this any time
            in Settings, under Account.
          </p>
          <p className="tiny dim">You go back to {new URL(ask.redirectUri).host} afterwards.</p>
          <div className="row" style={{ marginTop: 12 }}>
            <ShinyButton icon="shield" id="approveYes" disabled={busy} onClick={yes}>
              Allow
            </ShinyButton>
            <button className="btn ghost" id="approveNo" onClick={no}>
              Don&apos;t allow
            </button>
          </div>
          {err && (
            <p className="status error small" role="alert">
              {err}
            </p>
          )}
        </div>
      )}
    </PageFrame>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Sprite />
    <div className="bgfx" aria-hidden="true" />
    <Authorize />
  </StrictMode>,
);
