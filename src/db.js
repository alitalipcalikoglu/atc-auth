import { Database as CoreDatabase } from '@atc-web/atc-service-core/db';

/** SQLite connection with schema migrations applied on open. */
export class Database extends CoreDatabase {
  static MIGRATIONS = [
    `
    CREATE TABLE users (
      id                  TEXT PRIMARY KEY,
      email               TEXT NOT NULL UNIQUE,
      name                TEXT,
      password_hash       TEXT NOT NULL,
      status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
      email_verified_at   INTEGER,
      failed_logins       INTEGER NOT NULL DEFAULT 0,
      locked_until        INTEGER,
      password_changed_at INTEGER NOT NULL,
      created_at          INTEGER NOT NULL,
      updated_at          INTEGER NOT NULL
    );

    CREATE TABLE sessions (
      id                  TEXT PRIMARY KEY,
      user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash          TEXT NOT NULL UNIQUE,
      previous_token_hash TEXT UNIQUE,
      created_at          INTEGER NOT NULL,
      last_used_at        INTEGER NOT NULL,
      expires_at          INTEGER NOT NULL,
      revoked_at          INTEGER,
      ip                  TEXT,
      user_agent          TEXT
    );
    CREATE INDEX sessions_user ON sessions (user_id, created_at DESC);
    CREATE INDEX sessions_expiry ON sessions (expires_at);

    CREATE TABLE action_tokens (
      token_hash  TEXT PRIMARY KEY,
      user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      purpose     TEXT NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
      expires_at  INTEGER NOT NULL,
      used_at     INTEGER,
      created_at  INTEGER NOT NULL
    );
    CREATE INDEX action_tokens_user ON action_tokens (user_id, purpose);
    CREATE INDEX action_tokens_expiry ON action_tokens (expires_at);

    CREATE TABLE events (
      id       INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id  TEXT,
      type     TEXT NOT NULL,
      ip       TEXT,
      meta     TEXT,
      at       INTEGER NOT NULL
    );
    CREATE INDEX events_user ON events (user_id, at DESC);
    CREATE INDEX events_at ON events (at);
    `,
    `
    -- Transactional outbox (Stage 4): EventStore.record() inserts a row here in the same SQLite
    -- transaction as the security event it describes and whatever business mutation caused it, so
    -- the event can never be forwarded to the audit service before that transaction commits, and
    -- never exists here at all if it rolls back. "id" is a stable UUID generated once at insert and
    -- reused on every delivery attempt — audit's UNIQUE(source, client_id) makes a resend (e.g.
    -- after a crash between a successful send and "sent_at" being set) a safe no-op there, not a
    -- second record. See AuditClient's outbox mode (@atc-web/atc-service-core/audit).
    CREATE TABLE outbox (
      id       TEXT PRIMARY KEY,
      at       INTEGER NOT NULL,
      payload  TEXT NOT NULL,
      sent_at  INTEGER
    );
    CREATE INDEX outbox_pending ON outbox (at) WHERE sent_at IS NULL;
    CREATE INDEX outbox_sent ON outbox (sent_at) WHERE sent_at IS NOT NULL;
    `,
    `
    -- Email change (a token carries the new address), lockouts per account AND client address with
    -- exponential backoff, sign-in devices for the "new sign-in" notice.
    CREATE TABLE action_tokens_v2 (
      token_hash  TEXT PRIMARY KEY,
      user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      purpose     TEXT NOT NULL CHECK (purpose IN ('verify_email', 'reset_password', 'change_email')),
      payload     TEXT,
      expires_at  INTEGER NOT NULL,
      used_at     INTEGER,
      created_at  INTEGER NOT NULL
    );
    INSERT INTO action_tokens_v2 (token_hash, user_id, purpose, expires_at, used_at, created_at)
      SELECT token_hash, user_id, purpose, expires_at, used_at, created_at FROM action_tokens;
    DROP TABLE action_tokens;
    ALTER TABLE action_tokens_v2 RENAME TO action_tokens;
    CREATE INDEX action_tokens_user ON action_tokens (user_id, purpose);
    CREATE INDEX action_tokens_expiry ON action_tokens (expires_at);

    CREATE TABLE login_failures (
      user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ip           TEXT NOT NULL,
      failures     INTEGER NOT NULL DEFAULT 0,
      lockouts     INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      last_at      INTEGER NOT NULL,
      PRIMARY KEY (user_id, ip)
    );
    CREATE INDEX login_failures_last ON login_failures (last_at);

    CREATE TABLE known_devices (
      user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      device    TEXT NOT NULL,
      first_at  INTEGER NOT NULL,
      last_at   INTEGER NOT NULL,
      PRIMARY KEY (user_id, device)
    );
    `,
    `
    -- End-user MFA (TOTP + one-time recovery codes, a short-lived challenge between the password
    -- and the code at sign-in) and the password history that blocks reusing recent passwords.
    CREATE TABLE user_mfa (
      user_id     TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      secret      TEXT NOT NULL,
      enabled_at  INTEGER,
      last_step   INTEGER,
      created_at  INTEGER NOT NULL
    );
    CREATE TABLE mfa_recovery_codes (
      user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash  TEXT NOT NULL,
      used_at    INTEGER,
      PRIMARY KEY (user_id, code_hash)
    );
    CREATE TABLE mfa_challenges (
      token_hash  TEXT PRIMARY KEY,
      user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at  INTEGER NOT NULL,
      attempts    INTEGER NOT NULL DEFAULT 0,
      created_at  INTEGER NOT NULL
    );
    CREATE INDEX mfa_challenges_expiry ON mfa_challenges (expires_at);
    CREATE TABLE password_history (
      user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      hash     TEXT NOT NULL,
      at       INTEGER NOT NULL
    );
    CREATE INDEX password_history_user ON password_history (user_id, at DESC);
        `,
    `
    -- Administration and stronger sign-in (v1.37): a forced password change, an unlock that is
    -- audited, name/e-mail search, "remember this device" after MFA, and passkeys (WebAuthn).
    ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;

    -- Search: a trigram FTS5 index over name and e-mail, kept in step by triggers. Case-insensitive
    -- prefix and substring queries of three characters or more hit the index; shorter queries are
    -- refused by the API. Deletes find the old row through its own e-mail trigrams so an UNINDEXED
    -- user_id never costs a scan.
    CREATE VIRTUAL TABLE users_fts USING fts5(user_id UNINDEXED, text, tokenize = 'trigram');
    INSERT INTO users_fts (user_id, text) SELECT id, COALESCE(name, '') || ' ' || email FROM users;
    CREATE TRIGGER users_fts_insert AFTER INSERT ON users BEGIN
      INSERT INTO users_fts (user_id, text) VALUES (new.id, COALESCE(new.name, '') || ' ' || new.email);
    END;
    CREATE TRIGGER users_fts_update AFTER UPDATE OF name, email ON users BEGIN
      DELETE FROM users_fts WHERE users_fts MATCH '"' || REPLACE(old.email, '"', '""') || '"' AND user_id = old.id;
      INSERT INTO users_fts (user_id, text) VALUES (new.id, COALESCE(new.name, '') || ' ' || new.email);
    END;
    CREATE TRIGGER users_fts_delete AFTER DELETE ON users BEGIN
      DELETE FROM users_fts WHERE users_fts MATCH '"' || REPLACE(old.email, '"', '""') || '"' AND user_id = old.id;
    END;

    -- A forced change hands the user a short-lived token at sign-in; the token table's purpose
    -- check is widened for it (the table is rebuilt because SQLite cannot alter a CHECK).
    CREATE TABLE action_tokens_v3 (
      token_hash  TEXT PRIMARY KEY,
      user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      purpose     TEXT NOT NULL CHECK (purpose IN ('verify_email', 'reset_password', 'change_email', 'change_password')),
      payload     TEXT,
      expires_at  INTEGER NOT NULL,
      used_at     INTEGER,
      created_at  INTEGER NOT NULL
    );
    INSERT INTO action_tokens_v3 SELECT token_hash, user_id, purpose, payload, expires_at, used_at, created_at FROM action_tokens;
    DROP TABLE action_tokens;
    ALTER TABLE action_tokens_v3 RENAME TO action_tokens;
    CREATE INDEX action_tokens_user ON action_tokens (user_id, purpose);
    CREATE INDEX action_tokens_expiry ON action_tokens (expires_at);

    -- "Remember this device": a long-lived token (hashed) that lets a browser skip the second factor.
    CREATE TABLE mfa_devices (
      id            TEXT PRIMARY KEY,
      user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash    TEXT NOT NULL UNIQUE,
      ip            TEXT,
      user_agent    TEXT,
      created_at    INTEGER NOT NULL,
      last_used_at  INTEGER NOT NULL,
      expires_at    INTEGER NOT NULL
    );
    CREATE INDEX mfa_devices_user ON mfa_devices (user_id, created_at DESC);
    CREATE INDEX mfa_devices_expiry ON mfa_devices (expires_at);

    -- Passkeys: the credential's COSE key as a JWK, its id, the authenticator's signature counter,
    -- and the one-time challenges handed out for registration and sign-in.
    CREATE TABLE passkeys (
      id             TEXT PRIMARY KEY,
      user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      credential_id  TEXT NOT NULL UNIQUE,
      public_key     TEXT NOT NULL,
      alg            INTEGER NOT NULL,
      sign_count     INTEGER NOT NULL DEFAULT 0,
      transports     TEXT NOT NULL DEFAULT '[]',
      name           TEXT,
      backed_up      INTEGER NOT NULL DEFAULT 0,
      created_at     INTEGER NOT NULL,
      last_used_at   INTEGER
    );
    CREATE INDEX passkeys_user ON passkeys (user_id, created_at DESC);
    CREATE TABLE passkey_challenges (
      challenge_hash  TEXT PRIMARY KEY,
      user_id         TEXT REFERENCES users(id) ON DELETE CASCADE,
      kind            TEXT NOT NULL CHECK (kind IN ('register', 'signin')),
      expires_at      INTEGER NOT NULL,
      created_at      INTEGER NOT NULL
    );
    CREATE INDEX passkey_challenges_expiry ON passkey_challenges (expires_at);
    `,
    `
    -- Link mails asked for by address (password reset, verification resend, address change), stored
    -- before the request is answered and delivered in the background, see MailQueue. No token is kept
    -- here. "user_id" stays empty until a delivery looked the address up.
    CREATE TABLE mail_queue (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      kind        TEXT NOT NULL CHECK (kind IN ('verify_email', 'reset_password', 'change_email')),
      user_id     TEXT REFERENCES users(id) ON DELETE CASCADE,
      email       TEXT NOT NULL,
      ip          TEXT,
      attempts    INTEGER NOT NULL DEFAULT 0,
      next_at     INTEGER NOT NULL,
      expires_at  INTEGER NOT NULL,
      created_at  INTEGER NOT NULL
    );
    CREATE INDEX mail_queue_next ON mail_queue (next_at);
    CREATE INDEX mail_queue_user ON mail_queue (user_id, kind);
    `,
    `
    -- Refresh tokens carry a MAC made with a key of their session, so every earlier one is recognised
    -- without a row of its own (see RefreshToken). "legacy_token_hash" holds the token a session had
    -- before this version, which carries none, and "previous_token_hash" the one before that; both stay
    -- until the session ends and are never set again.
    ALTER TABLE sessions ADD COLUMN family_key TEXT NOT NULL DEFAULT '';
    ALTER TABLE sessions ADD COLUMN legacy_token_hash TEXT;
    CREATE UNIQUE INDEX sessions_legacy_token ON sessions (legacy_token_hash) WHERE legacy_token_hash IS NOT NULL;
    UPDATE sessions SET family_key = lower(hex(randomblob(32))), legacy_token_hash = token_hash;
    `,
    `
    -- Both lists page by these columns; without them each page sorted the whole table or history.
    CREATE INDEX users_created ON users (created_at DESC, id DESC);
    DROP INDEX events_user;
    CREATE INDEX events_user ON events (user_id, id DESC);
    `,
  ];
}
