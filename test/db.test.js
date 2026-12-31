import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { OpaqueToken } from '../src/crypto/opaque-token.js';
import { Database } from '../src/db.js';
import { SessionStore } from '../src/store/session-store.js';

test('Database applies migrations once and enforces foreign keys', () => {
  const db = new Database(':memory:');
  const tables = /** @type {{ name: string }[]} */ (db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'users_fts_%' ORDER BY name").all()).map((r) => r.name);
  assert.deepEqual(tables, ['action_tokens', 'events', 'known_devices', 'login_failures', 'mail_queue', 'mfa_challenges', 'mfa_devices', 'mfa_recovery_codes', 'outbox', 'passkey_challenges', 'passkeys', 'password_history', 'schema_migrations', 'sessions', 'user_mfa', 'users', 'users_fts']);
  assert.equal(/** @type {{ user_version: number }} */ (db.prepare('PRAGMA user_version').get()).user_version, Database.MIGRATIONS.length);
  assert.throws(() => db.prepare("INSERT INTO sessions (id,user_id,token_hash,created_at,last_used_at,expires_at) VALUES ('s','missing','h',0,0,0)").run(), /FOREIGN KEY/);
  db.ping();
  db.close();
});

test('Database.transaction commits on success and rolls back on throw', () => {
  const db = new Database(':memory:');
  const insert = db.prepare("INSERT INTO events (type, at) VALUES (?, 0)");
  db.transaction(() => { insert.run('a'); insert.run('b'); });
  assert.throws(() => db.transaction(() => { insert.run('c'); throw new Error('boom'); }), /boom/);
  assert.equal(/** @type {{ n: number }} */ (db.prepare('SELECT COUNT(*) n FROM events').get()).n, 2);
});

test('Stage 4 migration v1 -> v2: an existing pre-outbox database gains the outbox table on upgrade, with its v1 data intact', () => {
  const dir = mkdtempSync(join(tmpdir(), 'auth-db-v1v2-'));
  const path = join(dir, 'auth.db');
  try {
    class V1Only extends Database {
      static MIGRATIONS = [Database.MIGRATIONS[0]];
    }
    const v1 = new V1Only(path);
    assert.equal(v1.schemaVersion, 1);
    v1.prepare("INSERT INTO users (id,email,password_hash,password_changed_at,created_at,updated_at) VALUES ('u1','a@b.co','h',0,0,0)").run();
    v1.prepare("INSERT INTO events (type, at) VALUES ('pre-upgrade', 0)").run();
    v1.close();

    const v2 = new Database(path); // this checkout's real MIGRATIONS: v1 schema + v2 outbox + v3 guards + v4 MFA + v5 search/passkeys + v6 mail queue + v7 refresh-token families + v8 list indexes
    assert.equal(v2.schemaVersion, Database.MIGRATIONS.length);
    assert.equal(/** @type {any} */ (v2.prepare("SELECT email FROM users WHERE id = 'u1'").get()).email, 'a@b.co', 'v1 data survived the upgrade');
    assert.equal(/** @type {any} */ (v2.prepare("SELECT COUNT(*) n FROM events").get()).n, 1);
    assert.equal(/** @type {any} */ (v2.prepare("SELECT COUNT(*) n FROM outbox").get()).n, 0, 'outbox table exists, empty (no historical events retrofitted into it)');
    v2.prepare("INSERT INTO outbox (id, at, payload) VALUES ('e1', 1, '{}')").run();
    assert.equal(/** @type {any} */ (v2.prepare("SELECT COUNT(*) n FROM outbox").get()).n, 1, 'usable immediately after the upgrade');
    const indexes = /** @type {any[]} */ (v2.prepare("SELECT name, sql FROM sqlite_master WHERE name IN ('users_created', 'events_user') ORDER BY name").all()).map((r) => r.sql);
    assert.deepEqual(indexes, ['CREATE INDEX events_user ON events (user_id, id DESC)', 'CREATE INDEX users_created ON users (created_at DESC, id DESC)']);
    v2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('migration v6 -> v7: a session from before keeps its token, which is still recognised after any number of refreshes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'auth-db-v6v7-'));
  const path = join(dir, 'auth.db');
  try {
    class V6Only extends Database {
      static MIGRATIONS = Database.MIGRATIONS.slice(0, 6);
    }
    const v6 = new V6Only(path);
    v6.prepare("INSERT INTO users (id,email,password_hash,password_changed_at,created_at,updated_at) VALUES ('u1','a@b.co','h',0,0,0)").run();
    const old = [OpaqueToken.generate(), OpaqueToken.generate()];
    const before = [OpaqueToken.generate(), OpaqueToken.generate()];
    old.forEach((t, i) => v6.prepare("INSERT INTO sessions (id,user_id,token_hash,previous_token_hash,created_at,last_used_at,expires_at) VALUES (?,'u1',?,?,0,0,9e15)").run(`ses_${i}`, t.hash, before[i].hash));
    v6.close();

    const db = new Database(path);
    const sessions = new SessionStore(db);
    assert.deepEqual(old.map((t) => sessions.findByToken(t.token)?.current), [true, true]);
    const keys = old.map((_, i) => String(sessions.byId(`ses_${i}`)?.family_key));
    assert.ok(keys.every((k) => /^[0-9a-f]{64}$/.test(k)) && keys[0] !== keys[1], 'each session has its own key');
    for (const check of [0, 1]) {
      assert.deepEqual(before.map((t) => [sessions.findByToken(t.token)?.session.id, sessions.findByToken(t.token)?.current]), [['ses_0', false], ['ses_1', false]], `the token replaced before the upgrade is still a replay (${check})`);
      if (check === 0) sessions.rotate('ses_1');
    }
    const next = sessions.rotate('ses_0');
    sessions.rotate('ses_0');
    for (const token of [old[0].token, next]) assert.deepEqual([sessions.findByToken(token)?.session.id, sessions.findByToken(token)?.current], ['ses_0', false]);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
