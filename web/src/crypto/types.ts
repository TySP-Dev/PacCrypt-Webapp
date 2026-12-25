/** Display-only types shared by the UI and the crypto worker. No key material in here. */
export type AlgId = 'aes_gcm' | 'aes_cbc' | 'xchacha';
export type TextAlg = AlgId | 'rsa_hybrid';

export const ALGORITHMS: { id: TextAlg; label: string; note: string }[] = [
  { id: 'aes_gcm', label: 'AES-GCM', note: 'Fast, authenticated. The default.' },
  { id: 'xchacha', label: 'XChaCha20', note: 'Authenticated, long random nonces.' },
  { id: 'aes_cbc', label: 'AES-CBC', note: 'The classic, with HMAC-SHA256.' },
  { id: 'rsa_hybrid', label: 'RSA Hybrid', note: 'Public key in, private key out.' },
];

export interface Decrypted {
  algorithm: AlgId;
  text: string;
}

export interface RsaInfo {
  hasPrivate: boolean;
  bits: number;
  fingerprint: string;
  publicPem: string;
}

export interface PasswordOptions {
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  exclude: string;
}

export interface Strength {
  score: 0 | 1 | 2 | 3 | 4;
  bits: number;
  label: string;
  warning: string | null;
}

/** chunked = PCF2 (Argon2id, any size). simple = one piece (AES-CBC, `.encrypted` files). */
export type FileFormat = 'chunked' | 'simple';

export interface FileEncryptOptions {
  password: string;
  algorithm: AlgId;
  iterations: number;
  memoryMiB: number;
}

export interface FileResult {
  blob: Blob;
  name: string;
  format: FileFormat;
  algorithm: AlgId;
}

export interface DeviceRecord {
  id: string;
  name: string;
  added: number;
  lastUnlock: number;
}

export interface ProfileStatus {
  unlocked: boolean;
  canManageKeys: boolean;
  username: string | null;
  keyringRev: number;
  dkId: string | null;
  devices: DeviceRecord[] | null;
  created: number;
}

/** A field the core keeps secret; reveal it with profileReveal. */
export interface SecretMarker {
  $secret: true;
}

export interface QrMatrix {
  size: number;
  /** Row-major '1' (dark) / '0' (light). */
  bits: string;
}

export interface TotpCode {
  id: string;
  code: string;
  next: string;
  remaining: number;
  period: number;
}

/** What an export of another app holds. Names only: the passwords and secrets stay in WASM. */
export interface ImportFound {
  logins: { name: string; user: string }[];
  codes: { name: string; user: string }[];
  duplicates: number;
  other: number;
  failed: string[];
  shortened: string[];
}

export interface TotpShown {
  id: string;
  secret: string;
  qr: QrMatrix;
}

/** A vault entry someone shared, without its password or codes. Text from outside: show it as text. */
export type SharedView =
  | {
      type: 'login';
      name: string;
      username: string;
      url: string;
      note: string;
      password: boolean;
      /** 2FA codes that came with it, until `end` */
      code?: { name: string; label: string; end: number };
    }
  | {
      type: 'wifi';
      name: string;
      security: string;
      hidden: boolean;
      note: string;
      password: boolean;
    }
  /** `end` is when the codes stop, in ms since the epoch */
  | { type: 'code'; name: string; label: string; end: number };

/** The entry itself stays in WASM, behind the handle. */
export interface SharedItem {
  handle: number;
  view: SharedView;
}

export type TimedCode =
  | { state: 'early' | 'over' }
  | {
      state: 'live';
      code: string;
      next: string;
      remaining: number;
      period: number;
      /** seconds until the codes stop */
      left: number;
    };

/** `item` is a login or a Wi-Fi network, `code` is authenticator codes for a while. */
export type ShareKind = 'text' | 'file' | 'files' | 'item' | 'code';

export interface ShareCreateOptions {
  kind: ShareKind;
  name: string;
  mime: string;
  note: string;
  sender: string;
  label: string;
  pickupPassword: string;
  encryptionPassword: string;
  release: boolean;
  totp: boolean;
  /** ms since the epoch, 0 = never */
  expires: number;
  alg: 'xchacha' | 'aes_gcm';
  /** also keep both passwords, as an entry under Logins */
  savePasswords: boolean;
}

/** One of several files in an opened share. */
export interface SharedFile {
  name: string;
  blob: Blob;
}

export interface ShareCreated {
  shareId: string;
  itemId: string;
  /** `ps1.…` when small enough for a link, else '' */
  fragment: string;
  size: number;
  blob: Blob;
  /** the entry under Logins that holds the passwords, or '' */
  savedId: string;
}

export interface ShareMeta {
  handle: number;
  shareId: string;
  kind: ShareKind;
  name: string;
  mime: string;
  size: number;
  note: string;
  sender: string;
  created: number;
  expires: number;
  release: boolean;
  totp: boolean;
}

export interface PublicIdentity {
  xPub: string;
  edPub: string;
  created: number;
}

export interface ChatIdentity extends PublicIdentity {
  /** `PCKEY1.…` key card to post in chat */
  card: string;
}

export interface ChatContent {
  /** `offer-end` cancels or declines a live transfer; it is never shown as a message. */
  kind: 'text' | 'file' | 'offer' | 'offer-end' | 'item' | 'code';
  text: string;
  name: string;
  mime: string;
  /** file bytes, base64url */
  data: string;
  sent: number;
}

export interface ChatOpened extends ChatContent {
  /** The key of an `offer`, or the entry of an `item` or a `code`. */
  keyHandle: number | null;
  item?: SharedView | null;
}
