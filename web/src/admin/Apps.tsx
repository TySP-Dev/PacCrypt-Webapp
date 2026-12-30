/** Official apps: which clients may sign in with an account instead of using an API key. */
import { useState } from 'react';
import { HoldButton } from '../components/HoldButton';
import { api } from '../net/api';
import { sure } from '../account/Sure';
import { useAct } from '../features/profile/useAct';
import { Card } from './lists';
import { useList } from './useList';

interface App {
  clientId: string;
  name: string;
  kind: 'client' | 'integration';
  origins: string[];
  redirectUris: string[];
}
const EMPTY: App = { clientId: '', name: '', kind: 'client', origins: [], redirectUris: [] };
const KIND = {
  client: 'App or extension: signs in directly, full account',
  integration: 'Integration: sends people to the approval page, PacShare only',
};
const lines = (s: string) => s.split(/\s+/).filter(Boolean);

export function Apps() {
  const { data, err, load } = useList<{ apps: App[] }>('/admin/apps');
  const [edit, setEdit] = useState<App | null>(null);
  const [origins, setOrigins] = useState('');
  const [uris, setUris] = useState('');
  const { busy, act } = useAct();
  const open = (a: App) => {
    setEdit(a);
    setOrigins(a.origins.join('\n'));
    setUris(a.redirectUris.join('\n'));
  };
  const save = () =>
    act(async () => {
      await sure(() =>
        api('POST', '/admin/apps', { ...edit, origins: lines(origins), redirectUris: lines(uris) }),
      );
      setEdit(null);
      await load();
    }, 'Saved.');
  return (
    <Card
      title="Official apps"
      extra={
        <button className="btn sm" id="appNew" onClick={() => open(EMPTY)}>
          Add an app
        </button>
      }
    >
      <p className="small dim">
        Only add apps you make yourself. An app with full access handles the person&apos;s master password. An
        id can&apos;t prove that an app is genuine, so publish your apps only through official stores.
      </p>
      {err && (
        <p className="status error small" role="alert">
          {err}
        </p>
      )}
      {edit && (
        <div className="sub reqcard" id="appForm">
          <div className="setgrid">
            <div className="setfield">
              <label className="label" htmlFor="appId">
                Id
              </label>
              <input
                className="field"
                id="appId"
                value={edit.clientId}
                maxLength={40}
                autoComplete="off"
                aria-describedby="appIdHint"
                onChange={(e) => setEdit({ ...edit, clientId: e.target.value })}
              />
              <span className="tiny dim" id="appIdHint">
                Lowercase letters, digits and dashes, such as paccrypt-extension
              </span>
            </div>
            <div className="setfield">
              <label className="label" htmlFor="appName">
                Name people see
              </label>
              <input
                className="field"
                id="appName"
                value={edit.name}
                maxLength={60}
                autoComplete="off"
                onChange={(e) => setEdit({ ...edit, name: e.target.value })}
              />
            </div>
            <div className="setfield">
              <label className="label" htmlFor="appKind">
                Kind
              </label>
              <select
                className="field"
                id="appKind"
                value={edit.kind}
                onChange={(e) => setEdit({ ...edit, kind: e.target.value as App['kind'] })}
              >
                {Object.entries(KIND).map(([id, text]) => (
                  <option key={id} value={id}>
                    {text}
                  </option>
                ))}
              </select>
            </div>
            <div className="setfield">
              <label className="label" htmlFor="appOrigins">
                Addresses it runs at, one per line
              </label>
              <textarea
                className="field"
                id="appOrigins"
                rows={2}
                value={origins}
                spellCheck={false}
                aria-describedby="appOriginsHint"
                onChange={(e) => setOrigins(e.target.value)}
              />
              <span className="tiny dim" id="appOriginsHint">
                An exact https address, or chrome-extension:// and its id. A native app needs none
              </span>
            </div>
            {edit.kind === 'integration' && (
              <div className="setfield">
                <label className="label" htmlFor="appUris">
                  Return addresses, one per line
                </label>
                <textarea
                  className="field"
                  id="appUris"
                  rows={2}
                  value={uris}
                  spellCheck={false}
                  onChange={(e) => setUris(e.target.value)}
                />
              </div>
            )}
          </div>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn pri sm" id="appSave" disabled={busy} onClick={() => void save()}>
              Save
            </button>
            <button className="btn ghost sm" onClick={() => setEdit(null)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      <ul className="plain" id="appList">
        {data?.apps.map((a) => (
          <li key={a.clientId} className="sub reqcard row between wrap">
            <div>
              <b>{a.name}</b> <span className="pill">{a.clientId}</span>
              <div className="tiny dim">
                {KIND[a.kind]}
                {a.origins.length > 0 && ` · ${a.origins.join(', ')}`}
              </div>
            </div>
            <div className="row">
              <button className="btn sm" onClick={() => open(a)}>
                Edit<span className="sr"> {a.name}</span>
              </button>
              <HoldButton
                className="btn sm danger"
                label={`Remove ${a.name}`}
                onHeld={() =>
                  void act(async () => {
                    await sure(() => api('DELETE', `/admin/apps/${a.clientId}`));
                    await load();
                  }, 'Removed, and everyone using it was signed out of it.')
                }
              >
                Remove
              </HoldButton>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}
