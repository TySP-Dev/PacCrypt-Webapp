-- Everything a user stores is ciphertext made on their device. Tokens, keys and codes are kept
-- only as hashes. Text that the server itself must read back (2FA secrets, the SMTP password)
-- is encrypted with PACCRYPT_SECRET.

CREATE TABLE settings (
  id   int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  data jsonb NOT NULL DEFAULT '{}'
);
INSERT INTO settings DEFAULT VALUES;

CREATE TABLE accounts (
  id             text PRIMARY KEY,
  username       text NOT NULL UNIQUE,
  display_name   text NOT NULL,
  created_on     text NOT NULL,              -- part of the key binding, never changes
  created_at     timestamptz NOT NULL DEFAULT now(),
  kdf            jsonb NOT NULL,
  auth_salt      bytea NOT NULL,
  auth_hash      bytea NOT NULL,
  recovery_hash  bytea NOT NULL,
  email          text,
  totp_secret    bytea,                      -- encrypted
  totp_pending   bytea,                      -- encrypted, until the first code is confirmed
  totp_last_step bigint NOT NULL DEFAULT 0,  -- a code works once
  role           text NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  suspended      boolean NOT NULL DEFAULT false,
  last_seen      timestamptz
);

CREATE TABLE backup_codes (
  account_id text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  hash       bytea NOT NULL,
  PRIMARY KEY (account_id, hash)
);

CREATE TABLE email_codes (
  account_id text PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
  email      text NOT NULL,
  hash       bytea NOT NULL,
  tries      int NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL
);

CREATE TABLE official_apps (
  client_id     text PRIMARY KEY,
  name          text NOT NULL,
  -- 'client' signs in with the master password on the device (extension, app).
  -- 'integration' uses the approval page and only gets PacShare.
  kind          text NOT NULL CHECK (kind IN ('client', 'integration')),
  origins       text[] NOT NULL DEFAULT '{}',
  redirect_uris text[] NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
  id            text PRIMARY KEY,
  account_id    text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  kind          text NOT NULL CHECK (kind IN ('web', 'app', 'integration')),
  client_id     text REFERENCES official_apps ON DELETE CASCADE,
  name          text NOT NULL,
  token_hash    bytea NOT NULL UNIQUE,
  token_expires timestamptz NOT NULL,
  refresh_hash  bytea UNIQUE,
  refresh_prev  bytea,                       -- presenting a used refresh token ends the session
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used     timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  confirmed_at  timestamptz                  -- master password proved again, for risky actions
);
CREATE INDEX ON sessions (account_id);

CREATE TABLE oauth_codes (
  hash         bytea PRIMARY KEY,
  account_id   text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  client_id    text NOT NULL REFERENCES official_apps ON DELETE CASCADE,
  redirect_uri text NOT NULL,
  challenge    text NOT NULL,
  expires_at   timestamptz NOT NULL
);

CREATE TABLE slots (
  account_id text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  slot       text NOT NULL,
  rev        bigint NOT NULL DEFAULT 1,
  data       text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, slot)
);

CREATE TABLE patchwork_links (
  account_id   text PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
  username     text NOT NULL UNIQUE,
  member_since text NOT NULL,
  linked_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id           text PRIMARY KEY,
  account_id   text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  name         text NOT NULL,
  reason       text NOT NULL,
  scopes       text[] NOT NULL,
  status       text NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending', 'approved', 'active', 'denied', 'revoked')),
  note         text NOT NULL DEFAULT '',     -- the admin's answer
  hash         bytea,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz,
  expires_at   timestamptz,
  last_used    timestamptz,
  uses         bigint NOT NULL DEFAULT 0
);
CREATE INDEX ON api_keys (account_id);

CREATE TABLE shares (
  id            text PRIMARY KEY,
  account_id    text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  bytes         bigint NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  max_downloads int,
  downloads     int NOT NULL DEFAULT 0
);
CREATE INDEX ON shares (account_id);
CREATE INDEX ON shares (expires_at);

-- Counts only. Recipients' addresses are never stored.
CREATE TABLE email_sends (
  account_id text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  day        date NOT NULL,
  n          int NOT NULL,
  PRIMARY KEY (account_id, day)
);
CREATE TABLE email_blocked (hash bytea PRIMARY KEY);

CREATE TABLE friends (
  a          text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  b          text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  -- 'asked': a asked b. 'friends': both. 'blocked': a blocked b.
  state      text NOT NULL CHECK (state IN ('asked', 'friends', 'blocked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (a, b),
  CHECK (a <> b)
);
CREATE INDEX ON friends (b);

CREATE TABLE messages (
  id   bigserial PRIMARY KEY,
  lo   text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  hi   text NOT NULL REFERENCES accounts ON DELETE CASCADE,
  from_lo boolean NOT NULL,
  line text NOT NULL CHECK (line LIKE 'PCMSG1.%' OR line LIKE 'PCKEY1.%'),
  at   timestamptz NOT NULL DEFAULT now(),
  CHECK (lo < hi)
);
CREATE INDEX ON messages (lo, hi, id DESC);

CREATE TABLE audit (
  id      bigserial PRIMARY KEY,
  at      timestamptz NOT NULL DEFAULT now(),
  actor   text NOT NULL,
  action  text NOT NULL,
  subject text NOT NULL DEFAULT ''
);
