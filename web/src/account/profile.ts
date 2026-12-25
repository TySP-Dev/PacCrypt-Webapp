/**
 * The encrypted profile service (PLAN §5): create, unlock, edit, sync and lock.
 * Keys and decrypted documents live in WASM; this module moves ciphertext between WASM and
 * storage, and keeps redacted views for React.
 */
import { create } from 'zustand';
import { crypto, warmCrypto } from '../crypto/client';
import { CryptoError } from '../crypto/rpc';
import type { DeviceRecord } from '../crypto/types';
import { describePwError, PwError, toPwError } from '../patchwork/pw';
import { isMember, usePlatform } from '../patchwork/store';
import { useSession } from '../state/session';
import { useSettings } from '../state/settings';
import { useSync } from '../state/sync';
import { keepSame } from './same';
import { toast } from '../state/toasts';
import { unlock as unlockAchievement } from '../app/rewards';
import { CloudBackend, LocalBackend, guestId, hasGuestProfile, wipeGuest, type Backend } from './storage';
import {
  deviceId,
  deviceName,
  failQuick,
  forgetQuick,
  getQuick,
  openQuickSecret,
  resetQuickTries,
  saveQuick,
} from './device';
import { idbClear } from './idb';

export const DATA_SLOTS = ['profile', 'vault', 'notes', 'contacts', 'history', 'inbox'] as const;
export type DataSlot = (typeof DATA_SLOTS)[number];

/** `offline`: Patchwork didn't answer, so we can't tell whether this account has a profile. */
export type Phase = 'checking' | 'offline' | 'new' | 'locked' | 'unlocked';

export interface ProfileFields {
  nickname?: string;
  avatarEmoji?: string;
  accent?: string;
  reducedMotion?: boolean;
  autoLockMinutes?: number;
  historyOn?: boolean;
  pinned?: string[];
  defaultAlgorithm?: string;
  recoveryConfirmed?: boolean;
  drafts?: Record<string, { text: string; at: number }>;
  [k: string]: unknown;
}

export interface Item {
  id: string;
  updatedAt: number;
  created?: number;
  [k: string]: unknown;
}

interface ProfileState {
  phase: Phase;
  backend: 'cloud' | 'local' | null;
  owner: string | null;
  quick: boolean;
  canManageKeys: boolean;
  devices: DeviceRecord[];
  created: number;
  fields: ProfileFields;
  items: Record<Exclude<DataSlot, 'profile'>, Item[]>;
  slotBytes: Record<string, number>;
  /** A guest profile exists in this browser and can be moved into the account. */
  guestWaiting: boolean;
  /** Shown once on the lock screen right after creating a profile, then cleared. */
  pendingRecovery: string | null;
  set(p: Partial<ProfileState>): void;
}

const emptyItems = () => ({ vault: [], notes: [], contacts: [], history: [], inbox: [] });

export const useProfile = create<ProfileState>((set) => ({
  phase: 'checking',
  backend: null,
  owner: null,
  quick: false,
  canManageKeys: false,
  devices: [],
  created: 0,
  fields: {},
  items: emptyItems(),
  slotBytes: {},
  guestWaiting: false,
  pendingRecovery: null,
  set: (p) => set(p),
}));

// ---------------------------------------------------------------- context

let backend: Backend | null = null;
let keyringJson: string | null = null;
let binding = { username: '', memberSince: '' };
/** updatedAt of each slot as we last saw or wrote it. */
let known: Record<string, string> = {};
let keyringDirty = false;

const now = () => Date.now();
const mem = () => useSettings.getState().settings.argon2MemoryMiB;

function contextFor(): { backend: Backend; binding: typeof binding } {
  const p = usePlatform.getState();
  if (isMember(p) && p.player.username && p.player.memberSince) {
    return {
      backend: new CloudBackend(p.player.username),
      binding: { username: p.player.username, memberSince: p.player.memberSince },
    };
  }
  return { backend: new LocalBackend(), binding: { username: 'guest', memberSince: guestId() } };
}

async function loadKeyring(b: Backend): Promise<string | null> {
  try {
    return await b.load('keyring');
  } catch (e) {
    const err = toPwError(e);
    if (
      b instanceof CloudBackend &&
      ['unavailable', 'timeout', 'error', 'busy', 'rate_limited'].includes(err.code)
    ) {
      const cached = await b.cached('keyring');
      if (cached) {
        toast("Patchwork can't be reached, so PacCrypt is using this device's encrypted copy.", {
          kind: 'warn',
        });
        return cached;
      }
    }
    throw err;
  }
}

/** Codes that mean this account has no cloud saves here at all, so a local profile is right. */
const NO_SAVES = ['not_verified', 'not_signed_in', 'refused'];

/** Boot: is there a profile for this account (or guest) yet? */
export async function detectProfile(): Promise<Phase> {
  const ctx = contextFor();
  backend = ctx.backend;
  binding = ctx.binding;
  known = {};
  let phase: Phase;
  try {
    keyringJson = await loadKeyring(backend);
    phase = keyringJson ? 'locked' : 'new';
  } catch (e) {
    const err = toPwError(e);
    // A passing failure must never look like "no profile yet": creating one would replace the
    // account's real keyring and make everything saved under it unreadable.
    if (backend.kind === 'cloud' && !NO_SAVES.includes(err.code)) {
      useProfile.setState({ phase: 'offline', backend: 'cloud', owner: backend.owner, quick: false });
      return 'offline';
    }
    // not_verified: the account can't use saves yet. Treat as a guest until they confirm.
    if (err.code === 'not_verified') toast(describePwError('not_verified'), { kind: 'warn' });
    backend = new LocalBackend();
    binding = { username: 'guest', memberSince: guestId() };
    keyringJson = await backend.load('keyring');
    phase = keyringJson ? 'locked' : 'new';
  }
  if (phase === 'locked') warm = listing(backend);
  warmCrypto();
  const quick = phase === 'locked' && !!(await getQuick(backend.owner));
  useProfile.setState({
    phase,
    backend: backend.kind,
    owner: backend.owner,
    quick,
    guestWaiting: backend.kind === 'cloud' && phase === 'new' && hasGuestProfile(),
    fields: {},
    items: emptyItems(),
  });
  useSync
    .getState()
    .set(
      backend.kind === 'cloud'
        ? { state: 'synced', label: 'Locked' }
        : { state: 'local', label: 'This device only' },
    );
  return phase;
}

// ---------------------------------------------------------------- views

/** Items saved together (an import) go by name. */
const newestFirst = (a: Item, b: Item) =>
  (b.updatedAt ?? 0) - (a.updatedAt ?? 0) ||
  String(a.name ?? a.issuer ?? '').localeCompare(String(b.name ?? b.issuer ?? ''));

function show(slot: DataSlot, v: unknown) {
  if (slot === 'profile') return useProfile.setState({ fields: v as ProfileFields });
  useProfile.setState((s) => {
    const list = keepSame(s.items[slot], (v as Item[]).sort(newestFirst));
    return list === s.items[slot] ? s : { items: { ...s.items, [slot]: list } };
  });
}

async function refresh(slot: DataSlot) {
  show(slot, await crypto.profileView(slot));
}

async function refreshStatus() {
  const s = await crypto.profileStatus();
  useProfile.setState({ canManageKeys: s.canManageKeys, devices: s.devices ?? [], created: s.created });
}

async function refreshAll() {
  await Promise.all([...DATA_SLOTS.map(refresh), refreshStatus()]);
}

// ---------------------------------------------------------------- unlock / create

type Listing = Awaited<ReturnType<Backend['list']>> | null;
const listing = (b: Backend): Promise<Listing> => b.list().catch(() => null);

/** The first fetch of the encrypted saves, begun while the lock screen is still showing. */
let warm: Promise<unknown> = Promise.resolve();

/** Fetches the saves while the passphrase is checked. They stay encrypted until loadAll(). */
const fetchAhead = (b: Backend): Promise<Listing> => warm.then(() => listing(b));

/** `prepare` runs once the slots are loaded and before the views are built. */
async function afterUnlock(prepare?: () => Promise<void>, ahead?: Promise<Listing>) {
  useProfile.setState({ phase: 'unlocked' });
  await loadAll(ahead);
  await prepare?.();
  await refreshAll();
  applyProfileLook();
  useSession.getState().unlock();
  startSync();
}

/** Slots that failed to open on this device: never sealed, never edited. */
const blocked = new Set<string>();

/** Loads every data slot, falling back to the offline cache for members. */
async function loadAll(ahead?: Promise<Listing>) {
  const b = backend!;
  const list = await (ahead ?? listing(b));
  const bytes: Record<string, number> = {};
  for (const slot of DATA_SLOTS) {
    let env: string | null;
    const info = list?.saves.find((x) => x.slot === slot);
    try {
      env = list
        ? info
          ? await b.load(slot)
          : null
        : b instanceof CloudBackend
          ? await b.cached(slot)
          : await b.load(slot);
    } catch {
      env = b instanceof CloudBackend ? await b.cached(slot) : null;
    }
    if (info) {
      known[slot] = info.updatedAt;
      bytes[slot] = info.bytes;
    }
    try {
      await crypto.profileLoad(slot, env);
      blocked.delete(slot);
    } catch (e) {
      // Never start it empty: the next edit would seal that over the stored copy. It stays
      // read-only (and is retried on every sync) until it opens.
      blocked.add(slot);
      toast(
        `Your ${slot} data couldn't be opened (${e instanceof Error ? e.message : 'error'}). It's read-only here and was left untouched.`,
        { kind: 'error' },
      );
    }
  }
  const kr = list?.saves.find((x) => x.slot === 'keyring');
  if (kr) {
    known.keyring = kr.updatedAt;
    bytes.keyring = kr.bytes;
  }
  useProfile.setState({ slotBytes: bytes });
}

export async function createProfile(passphrase: string): Promise<string> {
  // Keep the backend detectProfile() chose: an unverified member is on this device only.
  if (!backend) ({ backend, binding } = contextFor());
  if (await backend.load('keyring')) {
    await detectProfile();
    throw new CryptoError('invalid', 'You already have a profile. Unlock it with your passphrase.');
  }
  const r = await crypto.profileCreate(
    binding.username,
    binding.memberSince,
    passphrase,
    mem(),
    deviceId(),
    now(),
  );
  keyringJson = r.keyring;
  known.keyring = (await backend.save('keyring', keyringJson)).updatedAt;
  useProfile.setState({ backend: backend.kind, owner: backend.owner, guestWaiting: false });
  useProfile.setState({ pendingRecovery: r.recoveryCode });
  // Defaults go in after the (empty) slots load, or loading would reset them.
  await afterUnlock(async () => {
    const s = useSettings.getState().settings;
    await crypto.profileSetField('autoLockMinutes', s.autoLockMinutesDefault, now());
    await crypto.profileSetField('historyOn', s.historyDefaultOn, now());
    await crypto.profileSetField('pinned', ['codes', 'encrypt', 'share', 'passwords'], now());
    // Guest → account: documents carried out of the guest profile (they never left WASM).
    await crypto.profileTakeCarry();
  });
  await flush();
  void unlockAchievement('vault-created');
  return r.recoveryCode;
}

/** Guest → account, step 1: unlock the guest profile and keep its documents in WASM. */
export async function carryGuest(guestPassphrase: string): Promise<void> {
  const g = new LocalBackend();
  const kr = await g.load('keyring');
  if (!kr) throw new CryptoError('invalid', 'no guest profile on this device');
  await crypto.profileUnlock(kr, 'guest', guestId(), guestPassphrase, deviceId());
  const saved = backend;
  backend = g;
  await loadAll();
  backend = saved;
  await crypto.profileCarryOut();
}

export async function unlockWithPassphrase(passphrase: string) {
  if (!keyringJson) throw new CryptoError('invalid', 'no profile yet');
  const ahead = fetchAhead(backend!);
  await crypto.profileUnlock(keyringJson, binding.username, binding.memberSince, passphrase, deviceId());
  await afterUnlock(undefined, ahead);
  logActivity('unlock', 'Unlocked with passphrase');
}

export async function unlockWithPin(pin: string): Promise<void> {
  const owner = backend!.owner;
  const rec = await getQuick(owner);
  if (!rec || !keyringJson) {
    useProfile.setState({ quick: false });
    throw new CryptoError('locked', 'Quick unlock is off on this device. Use your passphrase.');
  }
  const ahead = fetchAhead(backend!);
  const secret = await openQuickSecret(rec);
  try {
    await crypto.profileUnlockDevice(
      keyringJson,
      binding.username,
      binding.memberSince,
      rec.wrap,
      secret,
      pin,
      deviceId(),
      now(),
    );
  } catch (e) {
    secret.fill(0);
    if (e instanceof CryptoError && e.code === 'bad_password') {
      const left = await failQuick(owner);
      if (left === 0) useProfile.setState({ quick: false });
      throw new CryptoError(
        'bad_password',
        left
          ? `Wrong PIN. ${left} ${left === 1 ? 'try' : 'tries'} left.`
          : 'Too many wrong PINs. Quick unlock was turned off; use your passphrase.',
      );
    }
    if (e instanceof CryptoError && e.code === 'locked') {
      await forgetQuick(owner);
      useProfile.setState({ quick: false });
    }
    throw e;
  }
  secret.fill(0);
  await resetQuickTries(owner);
  keyringDirty = true;
  await afterUnlock(undefined, ahead);
  logActivity('unlock', 'Unlocked with PIN');
}

export async function recoverProfile(code: string, newPassphrase: string) {
  if (!keyringJson) throw new CryptoError('invalid', 'no profile yet');
  const r = await crypto.profileUnlockRecovery(
    keyringJson,
    binding.username,
    binding.memberSince,
    code,
    newPassphrase,
    mem(),
    deviceId(),
    now(),
  );
  keyringJson = r.keyring;
  keyringDirty = true;
  await forgetQuick(backend!.owner);
  // The used code is spent: everything was re-keyed and a new code is shown once.
  useProfile.setState({ quick: false, pendingRecovery: r.recoveryCode });
  await afterUnlock();
  await setField('recoveryConfirmed', false);
  await flush();
  logActivity('security', 'Passphrase reset with the recovery code');
}

// ---------------------------------------------------------------- lock

/** Saves pending changes, then locks (wipes keys and documents from memory). */
export async function lockNow(reason = 'Locked. Keys were wiped from memory.') {
  let lost = false;
  if (useProfile.getState().phase === 'unlocked') {
    await Promise.race([flushAll().catch(() => undefined), new Promise((r) => setTimeout(r, 3000))]);
    lost = await hasUnsaved().catch(() => false);
  }
  hardLock(lost ? `${reason} Your last changes couldn't be saved.` : reason);
}

/** Locks at once without writing (account switched: never write with the old keys). */
export function hardLock(reason: string) {
  stopSync();
  blocked.clear();
  unsaved.clear();
  useProfile.setState({
    phase: keyringJson ? 'locked' : useProfile.getState().phase,
    fields: {},
    items: emptyItems(),
  });
  useSession.getState().lock(reason);
  // The old worker is gone, keys and all. This one is empty, ready for the next unlock.
  warmCrypto();
  document.documentElement.classList.remove('reduce-motion');
}

// ---------------------------------------------------------------- edits

let flushTimer: ReturnType<typeof setTimeout> | null = null;
const writeTimes: number[] = [];
const WRITES_PER_MIN = 25;

/** Slots sealed for a save that hasn't been confirmed. Sealing marks a slot clean in WASM, so
 *  without this a failed save would never be retried. */
const unsaved = new Set<string>();

async function hasUnsaved(): Promise<boolean> {
  if (keyringDirty || unsaved.size) return true;
  return (await crypto.profileDirty()).some((slot) => !blocked.has(slot));
}

function showSaving() {
  useSync
    .getState()
    .set({ state: 'syncing', label: backend?.kind === 'cloud' ? 'Saving…' : 'Saving on this device…' });
}

/** `quiet` keeps the status as it is ("Not saved yet") while a retry waits. */
function scheduleFlush(ms = 2500, quiet = false) {
  if (flushTimer) clearTimeout(flushTimer);
  if (!quiet) showSaving();
  flushTimer = setTimeout(() => void flush(), ms);
}

function takeWriteToken(): boolean {
  const t = now();
  while (writeTimes.length && t - writeTimes[0]! > 60_000) writeTimes.shift();
  if (writeTimes.length >= WRITES_PER_MIN) return false;
  writeTimes.push(t);
  return true;
}

let flushing: Promise<void> | null = null;
let warnedUnsaved = false;

/** Seals and writes every dirty slot (and the keyring if it changed). */
export function flush(): Promise<void> {
  if (flushing) return flushing;
  flushing = doFlush().finally(() => (flushing = null));
  return flushing;
}

/** `flush` joins a save that is already running, so an edit made since then needs a second pass. */
async function flushAll() {
  await flush();
  if (await hasUnsaved()) await flush();
}

async function doFlush() {
  if (flushTimer) clearTimeout(flushTimer);
  flushTimer = null;
  if (useProfile.getState().phase !== 'unlocked' || !backend) return;
  try {
    // Pull first, so we never overwrite another device's newer changes. If Patchwork can't be
    // reached, stop here and try again later.
    await pull().catch((e: unknown) => {
      if (e instanceof PwError) throw e;
    });
    if (useProfile.getState().phase !== 'unlocked') return;
    const slots = new Set([...(await crypto.profileDirty()), ...unsaved]);
    const jobs: [string, () => Promise<string>][] = [];
    if (keyringDirty) jobs.push(['keyring', () => crypto.profileKeyring()]);
    for (const slot of slots)
      if (!blocked.has(slot)) jobs.push([slot, () => crypto.profileSeal(slot, now())]);
    if (jobs.length) showSaving();
    for (const [slot, make] of jobs) {
      if (!takeWriteToken()) {
        scheduleFlush(15_000);
        return;
      }
      if (slot !== 'keyring') unsaved.add(slot);
      const json = await make();
      const info = await backend.save(slot, json);
      unsaved.delete(slot);
      known[slot] = info.updatedAt;
      useProfile.setState((s) => ({ slotBytes: { ...s.slotBytes, [slot]: info.bytes } }));
      if (slot === 'keyring') {
        keyringJson = json;
        keyringDirty = false;
      }
    }
    warnedUnsaved = false;
    // Something was edited while this ran: it isn't saved yet.
    if (await hasUnsaved()) return scheduleFlush();
    useSync.getState().set({
      state: backend.kind === 'cloud' ? 'synced' : 'local',
      label: backend.kind === 'cloud' ? 'Synced' : 'Saved on this device',
      lastSync: now(),
    });
  } catch (e) {
    // Locked while saving: the documents are gone, so there is nothing to retry.
    if (useProfile.getState().phase !== 'unlocked') return unsaved.clear();
    const err = e instanceof PwError ? e : toPwError(e);
    useSync
      .getState()
      .set({ state: 'error', label: err.code === 'too_large' ? 'Save is full' : 'Not saved yet' });
    if (err.code === 'too_large') toast(describePwError('too_large'), { kind: 'error' });
    else if (err.code === 'not_verified') toast(describePwError('not_verified'), { kind: 'warn' });
    else {
      // Waiting won't fix these, so say it out loud once instead of only on the sync chip.
      if (['too_many_slots', 'refused', 'invalid', 'not_signed_in'].includes(err.code) && !warnedUnsaved) {
        warnedUnsaved = true;
        toast(
          `Your last changes are NOT saved. ${describePwError(err.code)} Keep this page open and export a backup in Me.`,
          { kind: 'error' },
        );
      }
      scheduleFlush(20_000, true);
    }
  }
}

/** Runs a change made inside WASM, then refreshes the view and schedules a save. */
export async function mutate<T>(slot: DataSlot, fn: () => Promise<T>): Promise<T> {
  if (blocked.has(slot))
    throw new CryptoError(
      'locked',
      `Your ${slot} data couldn't be opened on this device, so it can't be changed here.`,
    );
  const { state, label } = useSync.getState();
  showSaving();
  const r = await fn().catch((e: unknown) => {
    useSync.getState().set({ state, label });
    throw e;
  });
  scheduleFlush();
  await refresh(slot);
  return r;
}

export const putItem = (slot: Exclude<DataSlot, 'profile'>, item: Record<string, unknown>) =>
  mutate(slot, () => crypto.profilePut(slot, item, now()));
/** Saves the import WASM is holding. Returns false if it isn't written to storage yet. */
export async function saveImport(): Promise<boolean> {
  const room = await backend!.list().then(
    (l) => l.slotBytes,
    () => 0,
  );
  // 1 MB is Patchwork's default save size.
  await mutate('vault', () => crypto.vaultImportSave(room || 1024 * 1024, now()));
  await flushAll();
  return !(await hasUnsaved());
}
export const deleteItem = (slot: Exclude<DataSlot, 'profile'>, id: string) =>
  mutate(slot, () => crypto.profileDelete(slot, id, now()));
export const setField = (key: string, value: unknown) =>
  mutate('profile', () => crypto.profileSetField(key, value, now())).then(() =>
    key === 'accent' || key === 'reducedMotion' ? applyProfileLook() : undefined,
  );
export const reveal = (slot: Exclude<DataSlot, 'profile'>, id: string, field: string) =>
  crypto.profileReveal(slot, id, field);

/** Opt-in private history. Never plaintext, passwords or file names (PLAN §5.4). */
export function logActivity(kind: string, text: string) {
  const p = useProfile.getState();
  if (p.phase !== 'unlocked' || !p.fields.historyOn) return;
  void putItem('history', { kind, text, at: now(), device: deviceName() }).catch(() => undefined);
}

function applyProfileLook() {
  const f = useProfile.getState().fields;
  document.documentElement.classList.toggle('reduce-motion', !!f.reducedMotion);
  if (typeof f.accent === 'string' && /^#[0-9a-f]{6}$/i.test(f.accent))
    document.documentElement.style.setProperty('--accent', f.accent);
}

// ---------------------------------------------------------------- sync

let pollTimer: ReturnType<typeof setInterval> | null = null;
const onFocus = () => void pull().catch(() => undefined);

function startSync() {
  stopSync();
  if (backend?.kind !== 'cloud') {
    useSync.getState().set({ state: 'local', label: 'This device only' });
    return;
  }
  useSync.getState().set({ state: 'synced', label: 'Synced', lastSync: now() });
  pollTimer = setInterval(() => void pull().catch(() => undefined), 60_000);
  window.addEventListener('focus', onFocus);
}

function stopSync() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
  if (flushTimer) clearTimeout(flushTimer);
  flushTimer = null;
  window.removeEventListener('focus', onFocus);
}

/** Checks for changes from other devices and merges them (PLAN §5.5). */
export async function pull(): Promise<boolean> {
  if (!backend || backend.kind !== 'cloud' || useProfile.getState().phase !== 'unlocked') return false;
  const list = await backend.list();
  let changed = false;
  for (const info of list.saves) {
    if (known[info.slot] === info.updatedAt) continue;
    const json = await backend.load(info.slot);
    known[info.slot] = info.updatedAt;
    if (!json) continue;
    if (info.slot === 'keyring') {
      if (!(await crypto.profileAdoptKeyring(json))) {
        hardLock('Your keys were changed on another device. Unlock again with your passphrase.');
        keyringJson = json;
        await forgetQuick(backend.owner);
        useProfile.setState({ quick: false });
        return true;
      }
      keyringJson = json;
      await refreshStatus();
    } else if (blocked.has(info.slot)) {
      // Another device may have re-sealed it under keys we hold now.
      try {
        await crypto.profileLoad(info.slot, json);
        blocked.delete(info.slot);
        await refresh(info.slot as DataSlot);
        changed = true;
      } catch {
        /* still unreadable here */
      }
    } else if ((DATA_SLOTS as readonly string[]).includes(info.slot)) {
      if (await crypto.profileMerge(info.slot, json)) {
        await refresh(info.slot as DataSlot);
        changed = true;
      }
    }
  }
  // Only a finished save may say "Synced" while something is waiting to be written.
  if (await hasUnsaved()) {
    // Patchwork just answered, so don't sit out a long retry delay.
    if (!flushing && (!flushTimer || useSync.getState().state === 'error')) scheduleFlush(500);
  } else if (!flushing) useSync.getState().set({ state: 'synced', label: 'Synced', lastSync: now() });
  return changed;
}

// ---------------------------------------------------------------- security

/** Re-keys everything (PLAN §5): earlier keyrings, codes and devices stop working. */
async function afterRekey(r: { keyring: string; recoveryCode: string }) {
  keyringJson = r.keyring;
  keyringDirty = true;
  await forgetQuick(backend!.owner);
  useProfile.setState({ quick: false, pendingRecovery: r.recoveryCode });
  await setField('recoveryConfirmed', false);
  await refreshStatus();
  await flush();
}

export async function changePassphrase(next: string) {
  await afterRekey(await crypto.profileSetPassphrase(next, mem(), now()));
  logActivity('security', 'Passphrase changed and keys renewed');
}

export async function newRecoveryCode() {
  await afterRekey(await crypto.profileNewRecovery(now()));
  logActivity('security', 'New recovery code; keys renewed');
}

export async function confirmRecovery() {
  await setField('recoveryConfirmed', true);
  void unlockAchievement('profile-secured');
}

export async function enableQuickUnlock(pin: string, days = 30) {
  const r = await crypto.profileEnrollDevice(deviceName(), pin, mem(), now(), days);
  await saveQuick(backend!.owner, r.secret, r.wrap, now() + days * 86_400_000);
  keyringJson = r.keyring;
  keyringDirty = true;
  useProfile.setState({ quick: true });
  await refreshStatus();
  await flush();
  logActivity('security', 'Quick unlock turned on for this device');
}

export async function disableQuickUnlock() {
  await forgetQuick(backend!.owner);
  keyringJson = await crypto.profileForgetDevice(deviceId(), now());
  keyringDirty = true;
  useProfile.setState({ quick: false });
  await refreshStatus();
  await flush();
}

/** Re-keys everything: every other device, old keyring copy and old code is shut out. */
export async function revokeOtherDevices() {
  await afterRekey(await crypto.profileRotate(now()));
  logActivity('security', 'Revoked all devices; keys renewed');
}

// ---------------------------------------------------------------- backup and privacy

export async function exportBackup(password: string): Promise<Blob> {
  const bytes = await crypto.profileBackupExport(password, mem(), now());
  void unlockAchievement('backup-made');
  void setField('lastBackup', now()).catch(() => undefined);
  logActivity('backup', 'Exported an encrypted backup');
  return new Blob([bytes as BlobPart], { type: 'application/octet-stream' });
}

export async function importBackup(file: Blob, password: string) {
  const r = await crypto.profileBackupImport(new Uint8Array(await file.arrayBuffer()), password);
  for (const s of r.changed) await refresh(s as DataSlot);
  scheduleFlush(500);
  logActivity('backup', 'Restored a backup');
  return r;
}

/** Forgets this device: quick unlock and cached ciphertext. The account's saves stay. */
export async function wipeThisDevice() {
  const owner = backend?.owner ?? '';
  await forgetQuick(owner);
  await idbClear(`cache:${owner}:`);
  if (backend?.kind === 'local') wipeGuest();
  hardLock('This device was wiped.');
  await detectProfile();
}

/** Deletes every PacCrypt save slot for this account. There is no undo. */
export async function deleteAllData() {
  const b = backend!;
  stopSync();
  // The keyring goes first: once it's gone, nothing left behind can be opened.
  for (const slot of ['keyring', ...DATA_SLOTS, 'staging']) {
    try {
      await b.remove(slot);
    } catch (e) {
      startSync();
      const code = toPwError(e).code;
      if (code === 'not_found') continue;
      throw new CryptoError(
        'error',
        slot === 'keyring'
          ? `Your data was not deleted. ${describePwError(code)}`
          : `Some of your data couldn't be deleted. ${describePwError(code)} Hold the button again to finish.`,
      );
    }
  }
  await forgetQuick(b.owner);
  await idbClear(`cache:${b.owner}:`);
  keyringJson = null;
  hardLock('All PacCrypt data for this account was deleted.');
  await detectProfile();
}

export function profileBinding() {
  return binding;
}
