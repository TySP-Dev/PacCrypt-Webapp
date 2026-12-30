/**
 * Every method the UI can call in the crypto worker. Runs inside the worker only.
 * Each handler gets a Ctx first; the client hides it. Return display data only:
 * strings, small records, output Blobs and opaque key handles (numbers).
 */
import * as wasm from './pkg/paccrypt_wasm';
import type { Ctx } from './ctx';
import { decryptFile, encryptFile } from './files';
import type {
  AlgId,
  Decrypted,
  PasswordOptions,
  ProfileStatus,
  QrMatrix,
  RsaInfo,
  Strength,
  TotpCode,
  TotpShown,
  ImportFound,
  ChatContent,
  ChatIdentity,
  ChatOpened,
  SharedItem,
  TimedCode,
  PublicIdentity,
} from './types';
import { shareHandlers } from './share';

/** A full re-key (PLAN §5): the new keyring and the new recovery code to show once. */
export interface Rekeyed {
  keyring: string;
  recoveryCode: string;
  /** For PacCrypt's own server only: proofs of the master password and the recovery code. */
  authKey: string;
  recoveryAuth: string;
}

export const handlers = {
  hello: (_: Ctx, name: string) => wasm.hello(name),
  version: (_: Ctx) => wasm.version(),

  encryptText: (_: Ctx, alg: AlgId, plaintext: string, password: string, iterations: number) =>
    wasm.encrypt_text(alg, plaintext, password, iterations),
  decryptText: (_: Ctx, alg: AlgId | 'auto', ciphertext: string, password: string, iterations: number) =>
    wasm.decrypt_text(alg, ciphertext, password, iterations) as Decrypted,

  rsaGenerate: (_: Ctx, bits = 4096) => wasm.rsa_generate(bits),
  rsaImport: (_: Ctx, pem: string) => wasm.rsa_import(pem),
  rsaInfo: (_: Ctx, handle: number) => wasm.rsa_info(handle) as RsaInfo,
  rsaPrivatePem: (_: Ctx, handle: number) => wasm.rsa_private_pem(handle),
  rsaEncryptText: (_: Ctx, handle: number, plaintext: string, inner: AlgId) =>
    wasm.rsa_encrypt_text(handle, plaintext, inner),
  rsaDecryptText: (_: Ctx, handle: number, ciphertext: string) =>
    wasm.rsa_decrypt_text(handle, ciphertext) as Decrypted,
  keyDrop: (_: Ctx, handle: number) => wasm.key_drop(handle),
  keysClear: (_: Ctx) => wasm.keys_clear(),
  handleCount: (_: Ctx) => wasm.handle_count(),

  passwordGenerate: (_: Ctx, o: PasswordOptions) => wasm.password_generate(o),
  passwordEntropy: (_: Ctx, o: PasswordOptions) => wasm.password_entropy(o),
  passwordStrength: (_: Ctx, pw: string) => wasm.password_strength(pw) as Strength,

  encryptFile,
  decryptFile,

  // ---- encrypted profile (PLAN §5). The profile lives in WASM; JS gets envelopes and redacted views.
  profileCreate: (_: Ctx, u: string, since: string, pass: string, mib: number, dev: string, now: number) =>
    wasm.profile_create(u, since, pass, mib, dev, now) as Rekeyed,
  profileUnlock: (_: Ctx, keyring: string, u: string, since: string, pass: string, dev: string) =>
    wasm.profile_unlock(keyring, u, since, pass, dev),
  profileUnlockRecovery: (
    _: Ctx,
    keyring: string,
    u: string,
    since: string,
    code: string,
    newPass: string,
    mib: number,
    dev: string,
    now: number,
  ) => wasm.profile_unlock_recovery(keyring, u, since, code, newPass, mib, dev, now) as Rekeyed,
  profileUnlockDevice: (
    _: Ctx,
    keyring: string,
    u: string,
    since: string,
    wrap: string,
    secret: Uint8Array,
    pin: string,
    dev: string,
    now: number,
  ) => {
    try {
      return wasm.profile_unlock_device(keyring, u, since, wrap, secret, pin, dev, now);
    } finally {
      secret.fill(0);
    }
  },
  accountSignIn: (_: Ctx, pass: string, kdf: string) => wasm.account_sign_in(pass, kdf),
  accountUnlock: (_: Ctx, keyring: string, u: string, since: string, dev: string) =>
    wasm.account_unlock(keyring, u, since, dev),
  accountCurrentAuth: (_: Ctx) => wasm.account_current_auth() ?? null,
  accountProve: (_: Ctx, pass: string, kdf: string) => wasm.account_prove(pass, kdf),
  accountRecoveryAuth: (_: Ctx, code: string) => wasm.account_recovery_auth(code),
  profileLock: (_: Ctx) => wasm.profile_lock(),
  profileStatus: (_: Ctx) => wasm.profile_status() as ProfileStatus,
  profileKeyring: (_: Ctx) => wasm.profile_keyring(),
  profileAdoptKeyring: (_: Ctx, keyring: string) => wasm.profile_adopt_keyring(keyring),
  profileLoad: (_: Ctx, slot: string, env: string | null) => wasm.profile_load(slot, env ?? undefined),
  profileMerge: (_: Ctx, slot: string, env: string) => wasm.profile_merge(slot, env),
  profileSeal: (_: Ctx, slot: string, now: number) => wasm.profile_seal(slot, now),
  profileDirty: (_: Ctx) => wasm.profile_dirty() as string[],
  profileView: (_: Ctx, slot: string) => wasm.profile_view(slot) as unknown,
  profilePut: (_: Ctx, slot: string, item: Record<string, unknown>, now: number) =>
    wasm.profile_put(slot, item, now),
  profileDelete: (_: Ctx, slot: string, id: string, now: number) => wasm.profile_delete(slot, id, now),
  profileDropEnded: (_: Ctx, now: number) => wasm.profile_drop_ended(now),
  profileSetField: (_: Ctx, key: string, value: unknown, now: number) =>
    wasm.profile_set_field(key, value, now),
  profileReveal: (_: Ctx, slot: string, id: string, field: string) => wasm.profile_reveal(slot, id, field),
  profileSetPassphrase: (_: Ctx, pass: string, mib: number, now: number) =>
    wasm.profile_set_passphrase(pass, mib, now) as Rekeyed,
  profileNewRecovery: (_: Ctx, now: number) => wasm.profile_new_recovery(now) as Rekeyed,
  profileRotate: (_: Ctx, now: number) => wasm.profile_rotate(now) as Rekeyed,
  profileEnrollDevice: (_: Ctx, name: string, pin: string, mib: number, now: number, days: number) =>
    wasm.profile_enroll_device(name, pin, mib, now, days) as {
      secret: string;
      wrap: string;
      keyring: string;
    },
  profileForgetDevice: (_: Ctx, id: string, now: number) => wasm.profile_forget_device(id, now),
  profileBackupExport: (_: Ctx, pass: string, mib: number, now: number) =>
    wasm.profile_backup_export(pass, mib, now),
  profileBackupImport: (_: Ctx, data: Uint8Array, pass: string) =>
    wasm.profile_backup_import(data, pass) as { changed: string[]; from: string; created: number },
  profileCarryFrom: (
    _: Ctx,
    keyring: string,
    u: string,
    since: string,
    pass: string,
    slots: Record<string, string>,
  ) => wasm.profile_carry_from(keyring, u, since, pass, slots),
  profileTakeCarry: (_: Ctx) => wasm.profile_take_carry() as string[],

  // ---- vault (secrets stay in WASM; codes are computed there)
  vaultTotpAdd: (_: Ctx, input: string, label: string, issuer: string, now: number) =>
    wasm.vault_totp_add(input, label, issuer, now),
  vaultTotpNew: (_: Ctx, label: string, issuer: string, now: number) =>
    wasm.vault_totp_new(label, issuer, now) as TotpShown,
  vaultTotpShow: (_: Ctx, id: string) => wasm.vault_totp_show(id) as TotpShown,
  vaultTotpCodes: (_: Ctx, nowMs: number) => wasm.vault_totp_codes(nowMs) as TotpCode[],
  totpOpen: (_: Ctx, input: string) => wasm.totp_open(input) as { handle: number; name: string },
  totpCode: (_: Ctx, handle: number, nowMs: number) => wasm.totp_code(handle, nowMs) as TotpCode,
  vaultRsaSave: (_: Ctx, handle: number, name: string, now: number) => wasm.vault_rsa_save(handle, name, now),
  vaultRsaOpen: (_: Ctx, id: string) => wasm.vault_rsa_open(id),
  vaultImportRead: async (_: Ctx, file: Blob) =>
    wasm.vault_import_read(new Uint8Array(await file.arrayBuffer())) as ImportFound,
  vaultImportSave: (_: Ctx, maxBytes: number, now: number) => wasm.vault_import_save(maxBytes, now),
  vaultImportCancel: (_: Ctx) => wasm.vault_import_cancel(),
  vaultWifiQr: (_: Ctx, id: string) => wasm.vault_wifi_qr(id) as QrMatrix,

  // ---- a vault entry someone shared, behind a handle
  itemPassword: (_: Ctx, handle: number) => wasm.item_password(handle),
  itemWifiQr: (_: Ctx, handle: number) => wasm.item_wifi_qr(handle) as QrMatrix,
  itemCode: (_: Ctx, handle: number, nowMs: number) => wasm.item_code(handle, nowMs) as TimedCode,
  itemCodeDrop: (_: Ctx, handle: number) => wasm.item_code_drop(handle),
  itemSave: (_: Ctx, handle: number, now: number) => wasm.item_save(handle, now),
  qrMatrix: (_: Ctx, text: string) => wasm.qr_matrix(text) as QrMatrix,

  ...shareHandlers,

  // ---- Secure Chat Share (identity keys stay in WASM)
  chatIdentity: (_: Ctx, username: string, now: number) => wasm.chat_identity(username, now) as ChatIdentity,
  chatParseKeycard: (_: Ctx, text: string, from: string) =>
    wasm.chat_parse_keycard(text, from) as PublicIdentity,
  chatSafetyNumber: (_: Ctx, me: string, them: string, their: PublicIdentity) =>
    wasm.chat_safety_number(me, them, their),
  chatSeal: (
    _: Ctx,
    from: string,
    to: string,
    rcpt: PublicIdentity,
    content: ChatContent,
    maxChunks: number,
  ) => wasm.chat_seal(from, to, rcpt, content, maxChunks) as { msgId: string; lines: string[] },
  chatSealItem: (
    _: Ctx,
    from: string,
    to: string,
    rcpt: PublicIdentity,
    id: string,
    codeId: string | null,
    minutes: number,
    maxChunks: number,
    now: number,
  ) =>
    wasm.chat_seal_item(from, to, rcpt, id, codeId, minutes, maxChunks, now) as {
      msgId: string;
      lines: string[];
      kind: 'item' | 'code';
      copy: SharedItem;
    },
  chatSealPackage: (_: Ctx, from: string, to: string, rcpt: PublicIdentity, content: ChatContent) =>
    new Blob([wasm.chat_seal_package(from, to, rcpt, content) as BlobPart]),
  chatOpen: (_: Ctx, from: string, to: string, sender: PublicIdentity, joined: string) =>
    wasm.chat_open(from, to, sender, joined) as ChatOpened,
  chatOpenPackage: async (_: Ctx, from: string, to: string, sender: PublicIdentity, data: Blob) =>
    wasm.chat_open_package(from, to, sender, new Uint8Array(await data.arrayBuffer())) as ChatOpened,
  chatOffer: (
    _: Ctx,
    from: string,
    to: string,
    rcpt: PublicIdentity,
    meta: string,
    name: string,
    maxChunks: number,
    now: number,
  ) =>
    wasm.chat_offer(from, to, rcpt, meta, name, maxChunks, now) as {
      msgId: string;
      lines: string[];
      keyHandle: number;
    },
  xferSeal: (_: Ctx, h: number, transfer: string, i: number, last: boolean, data: Uint8Array) =>
    wasm.xfer_seal(h, transfer, i, last, data),
  xferOpen: (_: Ctx, h: number, transfer: string, i: number, last: boolean, data: Uint8Array) =>
    wasm.xfer_open(h, transfer, i, last, data),
};

export type Handlers = typeof handlers;
