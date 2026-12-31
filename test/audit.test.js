import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { AuditEvents } from '../src/domain/audit-events.js';
import { Database } from '../src/db.js';
import { EventStore } from '../src/store/event-store.js';
import { UserStore } from '../src/store/user-store.js';
import { testOutbox } from './helpers.js';

/** @param {Database} db */
function outboxSource(db) {
  const outbox = testOutbox(db);
  return { outbox, events: new EventStore(db, outbox, AuditEvents.fromSecurityEvent) };
}

test('outbox row is inserted in the SAME transaction as the business mutation it describes', () => {
  const db = new Database(':memory:');
  const { events, outbox } = outboxSource(db);
  const users = new UserStore(db);
  db.transaction(() => {
    const u = users.create({ email: 'a@b.co', passwordHash: 'h' }, 1000);
    events.record({ userId: u.id, type: 'user.registered', ip: '1.2.3.4' }, 1000);
  });
  assert.equal(outbox.pending(10).length, 1);
  assert.equal(events.forUser(/** @type {any} */ (users.byEmail('a@b.co')).id, { limit: 10 }).length, 1);
});

test('business transaction rollback -> no outbox row (and no events row either)', () => {
  const db = new Database(':memory:');
  const { events, outbox } = outboxSource(db);
  const users = new UserStore(db);
  assert.throws(() => {
    db.transaction(() => {
      const u = users.create({ email: 'a@b.co', passwordHash: 'h' }, 1000);
      events.record({ userId: u.id, type: 'user.registered', ip: '1.2.3.4' }, 1000);
      throw new Error('simulated failure after the writes, before commit');
    });
  }, /simulated failure/);
  assert.equal(outbox.pending(10).length, 0, 'no outbox row survives the rollback');
  assert.equal(users.byEmail('a@b.co'), undefined, 'no user row either -- same transaction, same fate');
});

test('security events are forwarded as auth.* audit events with outcome, actor and target', () => {
  const db = new Database(':memory:');
  const { events, outbox } = outboxSource(db);
  events.record({ userId: 'u1', type: 'login.failed', ip: '203.0.113.9', meta: { reason: 'bad_password', failures: 2 } }, Date.parse('2026-09-17T10:00:00Z'));
  events.record({ type: 'login.failed', ip: '203.0.113.9', meta: { reason: 'unknown_email' } }, Date.parse('2026-09-17T10:00:00Z'));
  events.record({ userId: 'u1', type: 'login.succeeded', ip: '203.0.113.9', meta: { sessionId: 's1' } }, Date.parse('2026-09-17T10:00:00Z'));
  const rows = outbox.pending(10).map((r) => ({ ...JSON.parse(r.payload), at: new Date(r.at).toISOString() }));
  const [a, b, c] = rows;
  assert.deepEqual([a.action, a.outcome, a.actor, a.target, a.ip, a.meta, a.at], ['atc-auth.login.failed', 'failure', { type: 'user', id: 'u1' }, { type: 'user', id: 'u1' }, '203.0.113.9', { reason: 'bad_password', failures: 2 }, '2026-09-17T10:00:00.000Z']);
  assert.deepEqual([b.actor, b.target, b.outcome], [undefined, undefined, 'failure']);
  assert.deepEqual([c.action, c.outcome], ['atc-auth.login.succeeded', 'success']);
  assert.equal(events.forUser('u1', { limit: 10 }).length, 2, 'local log still written');
});

test('every event type this service records has the right outcome, the failed MFA settings included', () => {
  const sources = ['auth-service.js', 'mail-queue.js'].map((f) => readFileSync(new URL(`../src/domain/${f}`, import.meta.url), 'utf8')).join('\n');
  const types = new Set([...sources.matchAll(/'((?:user|account|login|logout|session|sessions|password|email|mfa|passkey)(?:\.[a-z_]+)?)'/g)].map((m) => m[1]).filter((t) => t.includes('.') || t === 'logout'));
  assert.ok(types.size > 40, `only ${types.size} types found`);
  const failures = [...types].filter((type) => AuditEvents.fromSecurityEvent({ userId: 'u1', type, ip: null, meta: null }, 0).outcome === 'failure');
  assert.deepEqual(failures.sort(), [
    'account.locked', 'email.change_failed', 'login.failed', 'login.mfa_failed',
    'mfa.disable_failed', 'mfa.enable_failed', 'mfa.recovery_codes_failed', 'mfa.setup_failed',
    'passkey.counter_regressed', 'passkey.failed', 'password.change_failed', 'session.reuse_detected',
  ]);
});
