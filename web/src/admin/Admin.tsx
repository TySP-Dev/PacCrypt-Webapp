/** The admin page's frame: who may come in, and its sections. */
import { useEffect, useState } from 'react';
import { Sprite } from '../app/Sprite';
import { AppBrand } from '../app/TopBar';
import { SmsToasts } from '../components/rui/effects';
import { Tabs } from '../components/Tabs';
import { Tips } from '../components/Tips';
import { describeError } from '../crypto/rpc';
import { api } from '../net/api';
import { PixelText } from '../theme/PixelText';
import { loadAccount, loadConfig, setAccount, useAccount } from '../account/native';
import { PageFrame, PageSignIn } from '../account/PageSignIn';
import { SureDialog } from '../account/Sure';
import { useToasts } from '../state/toasts';
import { Apps } from './Apps';
import { Audit, Keys, Overview, Shares, Users } from './lists';
import { Settings } from './Settings';

const TABS = [
  { id: 'overview', text: 'Overview' },
  { id: 'keys', text: 'API keys' },
  { id: 'users', text: 'Users' },
  { id: 'shares', text: 'PacShares' },
  { id: 'settings', text: 'Settings' },
  { id: 'apps', text: 'Official apps' },
  { id: 'audit', text: 'Audit log' },
] as const;
export type Section = (typeof TABS)[number]['id'];

const fromHash = (): Section => TABS.find((t) => `#${t.id}` === location.hash)?.id ?? 'overview';

function Inside() {
  const me = useAccount((s) => s.account)!;
  const [tab, setTab] = useState<Section>(fromHash);
  const go = (t: Section) => {
    history.replaceState(null, '', `#${t}`);
    setTab(t);
  };
  const [err, setErr] = useState<string | null>(null);
  const out = () =>
    api('POST', '/auth/logout').then(
      () => setAccount(null),
      (e: unknown) => setErr(describeError(e)),
    );
  const Panel = {
    overview: () => <Overview go={go} />,
    keys: Keys,
    users: Users,
    shares: Shares,
    settings: Settings,
    apps: Apps,
    audit: Audit,
  }[tab];
  return (
    <div className="shell admin" id="admin">
      <header className="top">
        <AppBrand />
        <span className="chip np">
          <span>@{me.username}</span>
        </span>
        <button className="btn sm ghost" id="adminOut" onClick={() => void out()}>
          Sign out
        </button>
      </header>
      <main id="main">
        <h1 className="sechead">
          <PixelText text="ADMIN" px={5} />
        </h1>
        {err && (
          <p className="status error small" role="alert">
            {err}
          </p>
        )}
        <Tabs id="adm" label="Admin sections" tabs={[...TABS]} value={tab} onChange={go}>
          <Panel />
        </Tabs>
      </main>
    </div>
  );
}

export function Admin() {
  const me = useAccount((s) => s.account);
  const [ready, setReady] = useState(false);
  const toasts = useToasts((s) => s.toasts);
  useEffect(() => {
    void Promise.all([loadConfig(), loadAccount().catch(() => null)]).then(() => setReady(true));
  }, []);
  return (
    <>
      <Sprite />
      <Tips />
      <div className="bgfx" aria-hidden="true" />
      {!ready ? (
        <PageFrame title="PacCrypt admin">
          <p role="status">Loading…</p>
        </PageFrame>
      ) : !me ? (
        <PageFrame title="PacCrypt admin">
          <PageSignIn />
        </PageFrame>
      ) : !me.admin ? (
        <PageFrame title="This page is for admins">
          <p className="small" id="notAdmin">
            @{me.username} isn&apos;t an admin here. Whoever runs this server can change that with{' '}
            <code>paccrypt-server admin grant {me.username}</code>.
          </p>
          <a className="btn sm" href="./">
            Go to PacCrypt
          </a>
        </PageFrame>
      ) : !me.twoFactor ? (
        <PageFrame title="Turn on two-factor sign-in first">
          <p className="small" id="needs2fa">
            Admin accounts need it. Open PacCrypt, go to Settings, set up two-factor sign-in under Account,
            then come back.
          </p>
          <a className="btn sm" href="./">
            Go to PacCrypt
          </a>
        </PageFrame>
      ) : (
        <Inside />
      )}
      <SureDialog />
      <SmsToasts toasts={toasts} />
    </>
  );
}
