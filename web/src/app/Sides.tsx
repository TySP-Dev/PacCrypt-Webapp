import type { ReactNode } from 'react';
import { lockNow, useProfile } from '../account/profile';
import { deviceId, deviceName } from '../account/device';
import { totpItems } from '../features/vault/codes';
import { MAX_QUICK, starred } from '../features/vault/favourites';
import { CodeRow } from '../features/vault/Authenticator';
import { nameOf } from '../features/share/chat/networks';
import { presenceText, useChat } from '../features/share/chat/service';
import { statusOf, useShares } from '../features/share/active';
import { initials as initialsOf } from '../features/share/chat/FriendPick';
import { useMe } from '../account/who';
import { useNav } from '../state/nav';
import { ago, fmtBytes } from './download';
import { useSync } from '../state/sync';
import { CloudSyncing } from '../components/rui/effects';
import { useWide } from './useWide';
import { Avatar } from './TopBar';
import { Icon } from './Sprite';
import { Pix } from '../components/Pix';
import type { IconName } from '../components/Pix';

/** One line in a side panel. It is a button when it leads somewhere. */
function Row({
  icon,
  initials,
  color,
  title,
  sub,
  onClick,
}: {
  icon?: IconName;
  /** Letters to show in place of an icon. */
  initials?: string;
  color: string;
  title: string;
  sub: string;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className="ic" aria-hidden="true" style={{ background: color }}>
        {icon ? <Pix id={icon} size={24} /> : initials}
      </span>
      <span className="grow">
        <span className="n">{title}</span>
        <span className="u">{sub}</span>
      </span>
    </>
  );
  return onClick ? (
    <button className="mini" onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className="mini">{body}</div>
  );
}

/** What a side card shows before it has anything in it. */
function Nothing({
  children,
  action,
  onAction,
}: {
  children: ReactNode;
  action: string;
  onAction: () => void;
}) {
  return (
    <>
      <p className="small dim" style={{ margin: '0 0 12px' }}>
        {children}
      </p>
      <button className="btn sm block" onClick={onAction}>
        {action}
      </button>
    </>
  );
}

function QuickCodes() {
  const go = useNav((s) => s.go);
  const codes = totpItems(useProfile((s) => s.items.vault));
  const stars = starred(
    useProfile((s) => s.fields),
    codes,
  );
  const show = stars.length ? stars : codes.slice(0, MAX_QUICK);
  const open = () => go('vault', null, 'codes');
  return (
    <div className="glass card y">
      <div className="hdr">
        <h3 style={{ color: 'var(--yellow)' }}>Quick codes</h3>
        <button className="pill" onClick={open}>
          {codes.length > show.length ? `All ${codes.length} →` : 'Vault →'}
        </button>
      </div>
      {codes.length ? (
        <div id="quick">
          {show.map((it) => (
            <CodeRow key={it.id} it={it} mini />
          ))}
        </div>
      ) : (
        <Nothing action="+ Add a code" onAction={open}>
          Sign-in codes for your other accounts, one tap from anywhere.
        </Nothing>
      )}
    </div>
  );
}

function Contacts() {
  const go = useNav((s) => s.go);
  const contacts = useProfile((s) => s.items.contacts);
  const friends = useChat((s) => s.friends);
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Contacts</h3>
        <button className="pill" onClick={() => go('share', 'chatShare')}>
          Chat →
        </button>
      </div>
      {contacts.length ? (
        contacts.slice(0, 3).map((c) => {
          const friend = friends.find((f) => f.username === c.username);
          const at = friend && presenceText(friend);
          return (
            <Row
              key={c.id}
              initials={initialsOf(nameOf(String(c.username)))}
              color="var(--cyan)"
              title={`@${nameOf(String(c.username))}`}
              sub={`${c.pending ? 'Key changed, check it' : c.verified ? 'Verified' : 'Not verified yet'}${at ? ` · ${at}` : ''}`}
              onClick={() => go('share', 'chatShare')}
            />
          );
        })
      ) : (
        <Nothing action="Open Chat Share" onAction={() => go('share', 'chatShare')}>
          Friends you exchange keys with show up here.
        </Nothing>
      )}
    </div>
  );
}

function RecentNotes() {
  const go = useNav((s) => s.go);
  const notes = useProfile((s) => s.items.notes);
  const open = () => go('vault', null, 'notes');
  return (
    <div className="glass card m">
      <div className="hdr">
        <h3 style={{ color: 'var(--magenta)' }}>Notes</h3>
        <button className="pill" onClick={open}>
          All →
        </button>
      </div>
      {notes.length ? (
        [...notes]
          .sort((a, b) => b.updatedAt - a.updatedAt)
          .slice(0, 3)
          .map((n) => (
            <Row
              key={n.id}
              icon="note"
              color="var(--magenta)"
              title={String(n.title || 'Untitled')}
              sub={`edited ${ago(n.updatedAt)}`}
              onClick={open}
            />
          ))
      ) : (
        <Nothing action="+ Write a note" onAction={open}>
          Private notes that only you can read.
        </Nothing>
      )}
    </div>
  );
}

function QuickTools() {
  const go = useNav((s) => s.go);
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Quick tools</h3>
      </div>
      <Row
        icon="lock"
        color="var(--cyan)"
        title="Encrypt text"
        sub="Lock a message with a password"
        onClick={() => go('tools', 't-text')}
      />
      <Row
        icon="spark"
        color="var(--green)"
        title="Make a password"
        sub="Strong, random and ready to save"
        onClick={() => go('tools', 't-pass')}
      />
      <Row
        icon="share"
        color="var(--yellow)"
        title="Share a file"
        sub="By link or file, with anyone"
        onClick={() => go('share', 'pacshare')}
      />
    </div>
  );
}

export function LeftSide() {
  return (
    <aside className="side" aria-label="Shortcuts">
      <QuickCodes />
      <QuickTools />
      <RecentNotes />
      <Contacts />
    </aside>
  );
}

function ProfileCard() {
  const me = useMe();
  const member = me.kind !== 'guest';
  const nick = useProfile((s) => s.fields.nickname);
  const sync = useSync();
  const wide = useWide();
  return (
    <div className="glass card y" id="profileCard" style={{ textAlign: 'center' }}>
      <button
        className="ibtn padlock"
        id={wide ? 'lockBtn' : undefined}
        aria-label="Lock now"
        data-tip="Lock now (or press Esc three times)"
        onClick={() => void lockNow()}
      >
        <Icon id="unlock" />
        <Icon id="lock" />
      </button>
      <Avatar size="lg" className="center" />
      <h3 className="nick" style={{ color: 'var(--yellow)', letterSpacing: '.08em', marginTop: 10 }}>
        {(typeof nick === 'string' && nick) || me.name}
      </h3>
      <div className="small dim who" style={{ marginTop: 4 }}>
        {member ? (
          <>
            <span>@{me.username}</span>
            <span>Member since {me.since}</span>
          </>
        ) : (
          'Not signed in'
        )}
      </div>
      {wide && (
        <div className="row" style={{ justifyContent: 'center', marginTop: 12 }}>
          <CloudSyncing text={sync.label} state={member ? sync.state : 'local'} />
        </div>
      )}
    </div>
  );
}

/** What is set up to protect the profile, and what still needs doing. */
function Protection() {
  const go = useNav((s) => s.go);
  const f = useProfile((s) => s.fields);
  const quick = useProfile((s) => s.quick);
  const backupAt = Number(f.lastBackup ?? 0);
  const steps = [
    {
      done: !!f.recoveryConfirmed,
      title: 'Recovery code',
      yes: 'Saved',
      no: 'Not confirmed yet',
      to: 'securityCard',
    },
    {
      done: backupAt > 0,
      title: 'Backup file',
      yes: `Last made ${ago(backupAt)}`,
      no: 'None made yet',
      to: 'backupCard',
    },
    {
      done: quick,
      title: 'PIN unlock',
      yes: 'On for this device',
      no: 'Optional, off here',
      to: 'securityCard',
    },
  ];
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Protection</h3>
        <span className="dim">
          {steps.filter((s) => s.done).length} of {steps.length}
        </span>
      </div>
      {steps.map((s) => (
        <Row
          key={s.title}
          icon={s.done ? 'check' : 'bang'}
          color={s.done ? 'var(--green)' : 'var(--orange)'}
          title={s.title}
          sub={s.done ? s.yes : s.no}
          onClick={() => go('settings', s.to, s.to === 'backupCard' ? 'data' : 'security')}
        />
      ))}
    </div>
  );
}

function Shares() {
  const go = useNav((s) => s.go);
  const waiting = useShares().active.filter((i) => statusOf(i) === 'waiting');
  if (!waiting.length) return null;
  return (
    <div className="glass card m">
      <div className="hdr">
        <h3 style={{ color: 'var(--magenta)' }}>Shares waiting</h3>
        <button className="pill" onClick={() => go('share', 'shares')}>
          Open →
        </button>
      </div>
      {waiting.slice(0, 3).map((s) => (
        <Row
          key={s.id}
          icon="share"
          color="var(--yellow)"
          title={String(s.label || s.shareId)}
          sub="Release code ready to hand out"
          onClick={() => go('share', 'shares')}
        />
      ))}
    </div>
  );
}

function SavedOn() {
  const cloud = useProfile((s) => s.backend === 'cloud');
  const use = useProfile((s) => s.use);
  const devices = useProfile((s) => s.devices);
  const bytes = useProfile((s) => s.slotBytes);
  const total = Object.values(bytes).reduce((a, b) => a + b, 0);
  const others = devices.filter((d) => d.id !== deviceId());
  return (
    <div className="glass card">
      <div className="hdr">
        <h3>Saved to</h3>
        <span className={`pill ${cloud ? 'ok' : 'warn'}`}>
          {!cloud ? 'this browser' : use === 'account' ? 'PacCrypt' : 'Patchwork'}
        </span>
      </div>
      <Row icon="laptop" color="var(--cyan)" title={deviceName()} sub="this device · now" />
      {others.slice(0, 2).map((d) => (
        <Row
          key={d.id}
          icon="phone"
          color="var(--green)"
          title={d.name}
          sub={`last used ${ago(d.lastUnlock || d.added)}`}
        />
      ))}
      <div className="row between small dim" style={{ marginTop: 12 }}>
        <span>Encrypted data</span>
        <span>{fmtBytes(total)}</span>
      </div>
    </div>
  );
}

export function RightSide() {
  return (
    <aside className="side" aria-label="Profile and status">
      <ProfileCard />
      <Shares />
      <Protection />
      <SavedOn />
    </aside>
  );
}
