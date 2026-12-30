import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { AuditClient, AuditOutbox } from '@atc-web/atc-service-core/audit';
import { Application } from '../src/application.js';
import { Database } from '../src/db.js';
import { AuditEvents } from '../src/domain/audit-events.js';
import { Maintenance } from '../src/maintenance.js';
import { EventStore } from '../src/store/event-store.js';
import { READ_KEY, silentLog, testConfig, testDb, testKeyPair, testOutbox } from './helpers.js';

const DAY = 86_400_000;
const target = { url: 'http://audit.test', apiKey: 'a'.repeat(40) };

/** An audit service that answers `status` (0 = accepts) and, when it accepts, refuses events whose action is in `bad`. */
class FakeAudit {
  /** @param {string[]} [bad] */
  constructor(bad = []) {
    this.bad = new Set(bad);
    this.status = 0;
    /** Accept this many requests, then answer 401. */
    this.acceptOnly = Infinity;
    this.calls = 0;
    /** @type {any[]} */ this.stored = [];
    this.fetch = /** @type {typeof fetch} */ (async (_url, init) => {
      this.calls++;
      if (this.status) return Response.json({ error: { code: 'UNAUTHORIZED', message: 'no' } }, { status: this.status });
      const { events } = JSON.parse(String(init?.body));
      if (events.some((/** @type {any} */ e) => this.bad.has(e.action))) return Response.json({ error: { code: 'VALIDATION_FAILED', message: 'bad' } }, { status: 400 });
      if (this.acceptOnly-- <= 0) return Response.json({ error: { code: 'UNAUTHORIZED', message: 'no' } }, { status: 401 });
      this.stored.push(...events);
      return Response.json({ accepted: events.length }, { status: 201 });
    });
  }

  actions() { return this.stored.map((e) => e.action.replace('atc-auth.', '')); }
}

/** @param {Database} db @param {FakeAudit} audit */
function wire(db, audit) {
  const outbox = new AuditOutbox(db, { table: 'outbox', retentionMs: 7 * DAY });
  const events = new EventStore(db, outbox, AuditEvents.fromSecurityEvent);
  const forwarder = new AuditClient({ target, outbox, fetch: audit.fetch, sleep: async () => {}, logger: silentLog });
  return { events, forwarder };
}

test('outbox: a refused key or URL (401, 403, 404, redirect) settles no row; the backlog goes out once it is accepted', async () => {
  for (const status of [401, 403, 404, 302]) {
    const audit = new FakeAudit();
    const { events, forwarder } = wire(testDb(), audit);
    events.record({ userId: 'u1', type: 'login.succeeded' }, 1000);
    events.record({ userId: 'u1', type: 'logout' }, 2000);
    audit.status = status;
    await forwarder.flush();
    assert.deepEqual([events.outbox.count(), forwarder.stats.dropped, forwarder.refusal?.status], [2, 0, status]);
    audit.status = 0;
    await forwarder.flush();
    assert.deepEqual([events.outbox.count(), forwarder.refusal, audit.actions()], [0, null, ['login.succeeded', 'logout']]);
  }
});

test('outbox: one invalid event, or one unreadable row, costs only itself', async () => {
  const audit = new FakeAudit(['atc-auth.broken']);
  const db = testDb();
  const { events, forwarder } = wire(db, audit);
  for (const [i, type] of ['a', 'b', 'broken', 'c', 'd'].entries()) events.record({ userId: 'u1', type }, 1000 + i);
  db.prepare("INSERT INTO outbox (id, at, payload) VALUES ('unreadable-row', 1, '{not json')").run();
  await forwarder.flush();
  assert.deepEqual(audit.actions(), ['a', 'b', 'c', 'd']);
  assert.deepEqual([events.outbox.count(), forwarder.stats.dropped, forwarder.stats.sent], [0, 2, 4]);
});

test('outbox: a restart in the middle of a refusal delivers every row exactly once', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'auth-outbox-refusal-'));
  const path = join(dir, 'auth.db');
  try {
    // The key is rotated while a batch is being split: one half went through, then 401.
    const audit = new FakeAudit(['atc-auth.broken']);
    audit.acceptOnly = 1;
    const db1 = new Database(path);
    const first = wire(db1, audit);
    for (const [i, type] of ['a', 'b', 'c', 'd', 'broken'].entries()) first.events.record({ userId: 'u1', type }, 1000 + i);
    await first.forwarder.flush();
    assert.equal(first.forwarder.refusal?.status, 401);
    const delivered = audit.stored.length;
    assert.ok(delivered > 0 && delivered < 4, 'part of the batch was accepted before the refusal');
    assert.equal(first.events.outbox.count(), 5 - delivered);
    assert.deepEqual(await first.forwarder.drain({ timeoutMs: 1000 }), { pending: 5 - delivered, timedOut: false }, 'shutdown does not wait for a refused key');
    await first.forwarder.close();
    db1.close();

    const db2 = new Database(path);
    const second = wire(db2, audit);
    await second.forwarder.flush();
    assert.equal(second.events.outbox.count(), 5 - delivered, 'still refused after the restart: still nothing lost');
    audit.acceptOnly = Infinity;
    await second.forwarder.flush();
    assert.deepEqual(audit.actions().sort(), ['a', 'b', 'c', 'd']);
    assert.deepEqual([second.events.outbox.count(), second.forwarder.stats.dropped], [0, 1]);
    db2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('outbox: events are clamped before they are stored, and one that cannot be serialized does not fail the write it describes', () => {
  const { events } = wire(testDb(), new FakeAudit());
  /** @type {any} */ const huge = { count: 5n };
  assert.throws(() => JSON.stringify(huge));
  const other = testDb();
  const store = new EventStore(other, testOutbox(other), (e, at) => ({ ...AuditEvents.fromSecurityEvent(e, at), meta: huge }));
  store.record({ userId: 'u'.repeat(500), type: 'x'.repeat(500), ip: 'not-an-address' }, 1000);
  const payload = JSON.parse(store.outbox.pending(1)[0].payload);
  assert.deepEqual([payload.action.length, payload.actor.id.length, payload.target.id.length, payload.ip, payload.meta], [120, 128, 128, undefined, { count: '5' }]);
  assert.equal('at' in payload || 'id' in payload, false, 'id and at live in their own columns');
  events.record({ userId: 'u1', type: 'logout', ip: '203.0.113.9' }, 1000);
  assert.deepEqual(JSON.parse(events.outbox.pending(1)[0].payload), { action: 'atc-auth.logout', outcome: 'success', actor: { type: 'user', id: 'u1' }, target: { type: 'user', id: 'u1' }, ip: '203.0.113.9' });
});

test('outbox: without an audit service nothing is queued and old rows follow the event retention; with one, undelivered rows never expire', () => {
  const db = testDb();
  const now = 200 * DAY;
  const on = new EventStore(db, testOutbox(db), AuditEvents.fromSecurityEvent);
  on.record({ userId: 'u1', type: 'login.succeeded' }, now - 100 * DAY);
  on.record({ userId: 'u1', type: 'login.succeeded' }, now - 100 * DAY + 1);
  on.outbox.markSent([on.outbox.pending(1)[0].id]);
  db.prepare('UPDATE outbox SET sent_at = ? WHERE sent_at IS NOT NULL').run(now - 100 * DAY);
  on.record({ userId: 'u1', type: 'login.succeeded' }, now - DAY);
  const rows = () => Number(/** @type {any} */ (db.prepare('SELECT COUNT(*) AS n FROM outbox').get()).n);
  assert.equal(on.outboxDiscardIdle(now), 0);
  assert.equal(rows(), 3);

  const off = new EventStore(db, testOutbox(db), null);
  for (let i = 0; i < 50; i++) off.record({ userId: 'u1', type: 'login.failed', ip: '203.0.113.9' }, now);
  assert.equal(rows(), 3, 'no outbox row without a target');
  assert.equal(off.forUser('u1', { limit: 100 }).length, 53, 'the local security log is complete');
  const none = /** @type {any} */ ({ purge: () => 0 });
  const m = new Maintenance({ sessions: none, tokens: none, events: off, log: silentLog, options: { eventRetentionDays: 90 } });
  assert.equal(m.run(now)?.outbox, 2);
  assert.equal(rows(), 1, 'a recent row waits in case the audit service is configured again');
});

test('application: /metrics shows the refusal and the backlog of the real wiring; without AUDIT_URL the outbox stays empty', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'auth-audit-app-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const key = join(dir, 'jwt.pem');
  writeFileSync(key, testKeyPair().privatePem);
  /** @param {Record<string, string>} env */
  const start = async (env) => {
    const app = new Application(testConfig({ JWT_PRIVATE_KEY_PATH: key, HOST: '127.0.0.1', PORT: '0', ALLOW_EPHEMERAL_PORT: 'true', ...env }));
    await app.start();
    t.after(async () => { app.maintenance?.stop(); await app.app?.close(); await app.audit.close(); app.db.close(); });
    return app;
  };
  /** @param {Application} app */
  const metrics = async (app) => (await /** @type {any} */ (app.app).inject({ url: '/metrics', headers: { authorization: `Bearer ${READ_KEY}` } })).body;

  const on = await start({ AUDIT_URL: target.url, AUDIT_API_KEY: target.apiKey });
  on.audit.fetch = /** @type {any} */ (async () => new Response('', { status: 403 }));
  on.events.record({ userId: 'u1', type: 'login.succeeded' });
  await on.audit.flush();
  const refused = await metrics(on);
  assert.match(refused, /^audit_forward_refused_status 403$/m);
  assert.match(refused, /^audit_forward_pending 1$/m);

  const off = await start({});
  off.events.record({ userId: 'u1', type: 'login.succeeded' });
  assert.equal(off.events.outbox.count(), 0);
  assert.match(await metrics(off), /^audit_forward_pending 0$/m);
});
