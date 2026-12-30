/** Limits, sign-ups, email and app defaults. The server checks every value again. */
import { useEffect, useState, type ReactNode } from 'react';
import { api } from '../net/api';
import { describeError } from '../crypto/rpc';
import { sure } from '../account/Sure';
import { useAct } from '../features/profile/useAct';
import { Card } from './lists';

type Values = Record<string, unknown> & {
  smtp: Record<string, unknown> & { hasPassword: boolean };
  app: Record<string, unknown>;
};
type Group = 'smtp' | 'app' | null;

export function Settings() {
  const [v, setV] = useState<Values | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [pass, setPass] = useState('');
  const [to, setTo] = useState('');
  const { busy, act } = useAct();
  useEffect(() => {
    api<Values>('GET', '/admin/settings').then(setV, (e: unknown) => setErr(describeError(e)));
  }, []);
  if (!v)
    return err ? (
      <p className="status error small" role="alert">
        {err}
      </p>
    ) : null;

  const get = (g: Group, k: string) => (g ? v[g][k] : v[k]);
  const set = (g: Group, k: string, x: unknown) =>
    setV(g ? { ...v, [g]: { ...v[g], [k]: x } } : { ...v, [k]: x });

  const num = (g: Group, k: string, label: string, hint?: string) => (
    <div className="setfield">
      <label className="label" htmlFor={`s-${k}`}>
        {label}
      </label>
      <input
        className="field"
        id={`s-${k}`}
        type="number"
        min={0}
        value={Number.isFinite(get(g, k)) ? String(get(g, k)) : ''}
        aria-describedby={hint ? `h-${k}` : undefined}
        onChange={(e) => set(g, k, e.target.valueAsNumber)}
      />
      {hint && (
        <span className="tiny dim" id={`h-${k}`}>
          {hint}
        </span>
      )}
    </div>
  );
  const text = (g: Group, k: string, label: string, hint?: string) => (
    <div className="setfield">
      <label className="label" htmlFor={`s-${k}`}>
        {label}
      </label>
      <input
        className="field"
        id={`s-${k}`}
        value={String(get(g, k) ?? '')}
        maxLength={300}
        autoComplete="off"
        spellCheck={false}
        aria-describedby={hint ? `h-${k}` : undefined}
        onChange={(e) => set(g, k, e.target.value)}
      />
      {hint && (
        <span className="tiny dim" id={`h-${k}`}>
          {hint}
        </span>
      )}
    </div>
  );
  const flag = (g: Group, k: string, label: string) => (
    <label className="scope">
      <input
        type="checkbox"
        id={`s-${k}`}
        checked={!!get(g, k)}
        onChange={(e) => set(g, k, e.target.checked)}
      />
      <span>{label}</span>
    </label>
  );
  const pick = (g: Group, k: string, label: string, options: [string, string][]) => (
    <div className="setfield">
      <label className="label" htmlFor={`s-${k}`}>
        {label}
      </label>
      <select
        className="field"
        id={`s-${k}`}
        value={String(get(g, k) ?? '')}
        onChange={(e) => set(g, k, e.target.value)}
      >
        {options.map(([id, name]) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
      </select>
    </div>
  );
  const grid = (children: ReactNode) => <div className="setgrid">{children}</div>;

  const save = () =>
    act(async () => {
      const { hasPassword: _, ...smtp } = v.smtp;
      const saved = await sure(() =>
        api<Values>('PUT', '/admin/settings', {
          settings: { ...v, smtp: { ...smtp, port: Number(smtp.port) || 0 } },
          smtpPassword: pass || undefined,
        }),
      );
      setPass('');
      setV(saved);
    }, 'Settings saved. They apply now.');

  return (
    <div id="settingsForm">
      <Card title="Accounts and API">
        {flag(null, 'signups', 'Anyone can create an account')}
        {flag(null, 'apiRequests', 'Users can ask for API keys')}
        {grid(
          <>
            {num(null, 'vaultSlotMb', 'Vault section size (MB)', 'Each part of a vault: logins, notes, …')}
            {num(null, 'apiKeyDays', 'API keys work for (days)')}
            {num(null, 'apiPerMinute', 'API calls per minute, per key')}
            {num(null, 'apiFileMb', 'Largest file through the API (MB)')}
            {text(null, 'support', 'Support link', 'https:// or mailto:. Shown for bug reports')}
          </>,
        )}
      </Card>
      <Card title="PacShare">
        {grid(
          <>
            {num(null, 'shareMaxMb', 'Largest share (MB)')}
            {num(null, 'shareQuotaMb', 'Storage per user (MB)')}
            {num(null, 'shareDefaultHours', 'Default expiry (hours)')}
            {num(null, 'shareMaxHours', 'Longest expiry (hours)')}
            {num(null, 'shareMaxDownloads', 'Most downloads per share', '0 means no limit')}
            {num(null, 'shareEmailsPerDay', 'Share emails per user, per day')}
          </>,
        )}
        {flag(null, 'shareEmail', 'Users can email share links')}
      </Card>
      <Card
        title="Email (SMTP)"
        extra={<span className={`pill ${v.smtp.host ? 'ok' : ''}`}>{v.smtp.host ? 'on' : 'off'}</span>}
      >
        <p className="tiny dim">
          Used for share links and security notices. Leave the server empty to turn email off.
        </p>
        {grid(
          <>
            {text('smtp', 'host', 'Server')}
            {num('smtp', 'port', 'Port', '465 for TLS, 587 for STARTTLS')}
            {pick('smtp', 'security', 'Security', [
              ['', 'Choose…'],
              ['tls', 'TLS'],
              ['starttls', 'STARTTLS'],
              ['none', 'None (testing only)'],
            ])}
            {text('smtp', 'from', 'From address')}
            {text('smtp', 'username', 'Username')}
            <div className="setfield">
              <label className="label" htmlFor="s-smtpPass">
                Password
              </label>
              <input
                className="field"
                id="s-smtpPass"
                type="password"
                value={pass}
                autoComplete="new-password"
                aria-describedby="h-smtpPass"
                onChange={(e) => setPass(e.target.value)}
              />
              <span className="tiny dim" id="h-smtpPass">
                {v.smtp.hasPassword ? 'Saved, encrypted. Fill in only to change it' : 'Stored encrypted'}
              </span>
            </div>
          </>,
        )}
        <div className="setfield" style={{ marginTop: 12 }}>
          <label className="label" htmlFor="testTo">
            Send a test to (save first)
          </label>
          <div className="row">
            <input
              className="field grow"
              id="testTo"
              type="email"
              value={to}
              autoComplete="email"
              onChange={(e) => setTo(e.target.value)}
            />
            <button
              className="btn sm"
              id="testSend"
              disabled={busy || !to}
              onClick={() =>
                void act(() => api('POST', '/admin/test-mail', { to }, 60_000), 'The test email was sent.')
              }
            >
              Send
            </button>
          </div>
        </div>
      </Card>
      <Card title="App defaults">
        {grid(
          <>
            {pick('app', 'defaultAlgorithm', 'Encryption', [
              ['aes_gcm', 'AES-256-GCM'],
              ['xchacha', 'XChaCha20-Poly1305'],
              ['aes_cbc', 'AES-256-CBC'],
            ])}
            {num('app', 'passwordDefaultLength', 'Password length')}
            {num('app', 'autoLockMinutesDefault', 'Auto-lock (minutes)')}
            {num('app', 'chatMaxChunks', 'Longest chat message (parts)')}
            {num('app', 'liveTransferMaxMB', 'Live transfer size (MB)')}
          </>,
        )}
        {flag('app', 'historyDefaultOn', 'Private activity history starts on')}
        {flag('app', 'chatShareEnabled', 'Encrypted chat')}
        {flag('app', 'enablePacman', 'Arcade')}
      </Card>
      <div className="row savebar">
        <button className="btn pri" id="saveSettings" disabled={busy} onClick={() => void save()}>
          {busy ? 'Saving…' : 'Save settings'}
        </button>
      </div>
    </div>
  );
}
