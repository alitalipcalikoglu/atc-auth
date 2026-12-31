import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MailQueue } from '../src/domain/mail-queue.js';
import { MailerError } from '../src/domain/mailer.js';
import { MailStore } from '../src/store/mail-store.js';
import { ctx, FakeMailer, GOOD_PASSWORD, silentLog, testAuthService } from './helpers.js';

/** @typedef {Awaited<ReturnType<typeof testAuthService>>} T */

/** Rows written so far on this connection: the work a request did. @param {T} t */
const writes = (t) => /** @type {any} */ (t.db.prepare('SELECT total_changes() AS n').get()).n;
/** @param {T} t @param {'verify'|'reset'|'change'} kind */
const sent = (t, kind) => t.mailer.sent.filter((m) => m.kind === kind).length;

/** The queue of the next process on the same database. @param {T} t @param {FakeMailer} mailer */
const nextProcess = (t, mailer) => new MailQueue({ db: t.db, mails: new MailStore(t.db), users: t.users, tokens: t.tokens, events: t.events, mailer, log: silentLog, options: t.mails.options, now: () => t.clock.now });

test('forgot, resend and address change do the same work for every address before they answer', async () => {
  const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  await t.service.register({ email: 'known@example.com', password: GOOD_PASSWORD }, ctx);
  await t.service.register({ email: 'other@example.com', password: GOOD_PASSWORD }, ctx);
  t.clock.now += 61_000;
  let mails = 0;
  // A mail that never finishes: an answer that waited for it would hang this test.
  t.mailer.sendPasswordReset = t.mailer.sendEmailVerification = t.mailer.sendEmailChange = () => { mails += 1; return new Promise(() => {}); };
  const reads = /** @type {string[]} */ ([]);
  const byEmail = t.users.byEmail.bind(t.users);
  t.users.byEmail = (e) => { reads.push(e); return byEmail(e); };
  for (const ask of [
    (/** @type {string} */ email) => t.service.forgotPassword(email, ctx),
    (/** @type {string} */ email) => t.service.resendVerification(email, ctx),
  ]) {
    const cost = ['known@example.com', 'nobody@example.com'].map((email) => { const before = writes(t); ask(email); return writes(t) - before; });
    assert.equal(cost[0], cost[1]);
    assert.deepEqual([reads, mails], [[], 0], 'the account is not even looked up before the answer');
  }
  t.mails.stop(); // so only the request itself is counted while its hash runs
  const cost = [];
  for (const newEmail of ['free@example.com', 'other@example.com']) {
    reads.length = 0;
    const before = writes(t);
    await t.service.requestEmailChange({ email: 'known@example.com', password: GOOD_PASSWORD, newEmail }, ctx);
    cost.push(writes(t) - before);
    assert.equal(reads.includes(newEmail), false, 'whether the address is taken is found out afterwards');
  }
  assert.equal(cost[0], cost[1]);
});

test('a mail asked for just before the process stops is sent by the next one', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60' });
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  t.clock.now += 61_000;
  t.service.forgotPassword('a@example.com', ctx);
  await t.mails.close(); // stopped before the queue ran
  assert.equal(sent(t, 'reset'), 0);

  // The next process dies after it made the token and before notify answered.
  const dying = new FakeMailer();
  dying.sendPasswordReset = () => new Promise(() => {});
  const second = nextProcess(t, dying);
  second.start();
  await new Promise((resolve) => setImmediate(() => setImmediate(resolve)));
  second.stop();
  assert.equal(t.mails.mails.count(), 1, 'kept until notify accepted it');

  t.clock.now += MailQueue.RETRY_MIN_MS;
  const third = nextProcess(t, t.mailer);
  third.start();
  await third.idle();
  assert.equal(sent(t, 'reset'), 1);
  assert.equal(third.mails.count(), 0);
  await t.service.resetPassword({ token: t.mailer.lastToken('reset'), password: 'another very good password' }, ctx);
  assert.equal(t.events.forUser(/** @type {any} */ (t.users.byEmail('a@example.com')).id, { limit: 50 }).filter((e) => e.type === 'password.reset_requested').length, 1, 'one request, one event');
  await third.close();
});

test('close waits for the mail being sent', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '0' });
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  let finish = () => {};
  const started = new Promise((resolve) => { t.mailer.sendPasswordReset = () => { resolve(undefined); return new Promise((done) => { finish = () => done(undefined); }); }; });
  t.service.forgotPassword('a@example.com', ctx);
  await started;
  let closed = false;
  const closing = t.mails.close().then(() => { closed = true; });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(closed, false);
  finish();
  await closing;
  assert.deepEqual([t.mails.mails.count(), t.mails.stats.sent], [0, 1]);
});

test('a failed mail is retried with backoff and a fresh link; no link is stored; a refused one is dropped', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60' });
  const { user } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  t.clock.now += 61_000;
  t.mailer.fail = new MailerError('notify responded 503', { statusCode: 503 });
  t.service.forgotPassword('a@example.com', ctx);
  await t.mails.idle();
  const row = () => /** @type {any} */ (t.db.prepare('SELECT * FROM mail_queue').get());
  assert.deepEqual([row().attempts, row().next_at - t.clock.now, row().user_id], [1, 5_000, user.id]);
  assert.deepEqual(Object.keys(row()).sort(), ['attempts', 'created_at', 'email', 'expires_at', 'id', 'ip', 'kind', 'next_at', 'user_id'], 'nothing in the row opens an account');
  t.clock.now += 5_000;
  t.mails.wake();
  await t.mails.idle();
  assert.deepEqual([row().attempts, row().next_at - t.clock.now], [2, 10_000]);
  t.mailer.fail = null;
  t.clock.now += 10_000;
  t.mails.wake();
  await t.mails.idle();
  assert.deepEqual([sent(t, 'reset'), t.mails.mails.count()], [1, 0], 'the cooldown does not stop a retry');
  assert.deepEqual(t.mails.stats, { sent: 1, failed: 2, dropped: 0 });

  t.clock.now += 61_000;
  t.mailer.fail = new MailerError('notify responded 422', { statusCode: 422 });
  t.service.forgotPassword('a@example.com', ctx);
  await t.mails.idle();
  assert.deepEqual([t.mails.mails.count(), t.mails.stats.dropped], [0, 1]);
});

test('a mail that cannot be delivered while its link would live is dropped; a newer request replaces an older one', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60', RESET_TOKEN_TTL_MIN: '60' });
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  t.clock.now += 61_000;
  t.mailer.fail = new Error('notify down');
  t.service.forgotPassword('a@example.com', ctx);
  await t.mails.idle();
  t.clock.now += 61_000;
  t.mails.stop();
  t.service.forgotPassword('a@example.com', ctx);
  assert.equal(t.mails.mails.count(), 2);
  t.db.prepare('UPDATE mail_queue SET next_at = ? WHERE attempts = 1').run(t.clock.now + 60_000); // only the new one is due
  t.mails.start();
  await t.mails.idle();
  assert.equal(t.mails.mails.count(), 1);
  t.mailer.fail = null;
  t.clock.now += 3_600_000;
  t.mails.wake();
  await t.mails.idle();
  assert.deepEqual([t.mails.mails.count(), sent(t, 'reset'), t.mails.stats.dropped], [0, 0, 1]);
});

test('mails for a disabled, verified or unknown account and for a taken address are dropped silently', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '0', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  await t.service.requestEmailChange({ email: 'a@example.com', password: GOOD_PASSWORD, newEmail: 'late@example.com' }, ctx);
  await t.service.register({ email: 'late@example.com', password: GOOD_PASSWORD }, ctx); // taken before the queue ran or after, both hold
  t.service.verifyEmail(t.mailer.sent.filter((m) => m.to === 'a@example.com' && m.kind === 'verify').at(-1)?.token ?? '', ctx);
  await t.service.adminPatch(user.id, { status: 'disabled' }, ctx);
  await t.mails.idle();
  t.mailer.sent.length = 0;
  t.service.forgotPassword('a@example.com', ctx);
  t.service.forgotPassword('nobody@example.com', ctx);
  t.service.resendVerification('a@example.com', ctx);
  await t.mails.idle();
  await t.service.adminPatch(user.id, { status: 'active' }, ctx);
  await t.service.requestEmailChange({ email: 'a@example.com', password: GOOD_PASSWORD, newEmail: 'late@example.com' }, ctx);
  await t.mails.idle();
  assert.deepEqual([t.mailer.sent.length, t.mails.mails.count()], [0, 0]);
});

test('a queued mail for an address is not sent to someone who took the account over meanwhile', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '0' });
  const { user } = await t.service.register({ email: 'old@example.com', password: GOOD_PASSWORD }, ctx);
  t.mails.stop();
  t.service.forgotPassword('old@example.com', ctx);
  await t.service.adminPatch(user.id, { email: 'new@example.com' }, ctx);
  t.mails.start();
  await t.mails.idle();
  assert.equal(sent(t, 'reset'), 0);
});

test('a corrected address gets its mail within the cooldown and replaces the link sent to the wrong one', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const ask = async (/** @type {string} */ newEmail) => { await t.service.requestEmailChange({ email: 'a@example.com', password: GOOD_PASSWORD, newEmail }, ctx); await t.mails.idle(); };
  const to = () => t.mailer.sent.filter((m) => m.kind === 'change').map((m) => m.to);
  await ask('typo@example.com');
  const wrong = t.mailer.lastToken('change');
  t.clock.now += 20_000;
  await ask('right@example.com');
  await ask('Right@example.com');
  assert.deepEqual(to(), ['typo@example.com', 'right@example.com'], 'a repeat to the same address is still throttled');
  await assert.rejects(t.service.confirmEmailChange(wrong, ctx), (/** @type {any} */ e) => e.code === 'INVALID_TOKEN');
  await ask('typo@example.com');
  assert.equal(to().length, 3, 'back to the first address: its link was replaced, so it gets a new one');
  await ask('right@example.com');
  assert.equal((await t.service.confirmEmailChange(t.mailer.lastToken('change'), ctx)).email, 'right@example.com');
  assert.equal(t.users.byId(user.id)?.email, 'right@example.com');
});

test('address changes to many addresses wait for the cooldown; only the latest is mailed then', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  for (let i = 1; i <= MailQueue.MAX_CHANGES + 3; i += 1) {
    await t.service.requestEmailChange({ email: 'a@example.com', password: GOOD_PASSWORD, newEmail: `n${i}@example.com` }, ctx);
    await t.mails.idle();
  }
  assert.deepEqual([sent(t, 'change'), t.mails.mails.count()], [MailQueue.MAX_CHANGES, 1]);
  t.clock.now += 60_001;
  t.mails.wake();
  await t.mails.idle();
  assert.deepEqual([sent(t, 'change'), t.mailer.sent.at(-1)?.to, t.mails.mails.count()], [MailQueue.MAX_CHANGES + 1, `n${MailQueue.MAX_CHANGES + 3}@example.com`, 0]);
});

test('address changes: going back to the address whose link is open takes back the one still waiting', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const ask = async (/** @type {string} */ newEmail) => {
    await t.service.requestEmailChange({ email: 'a@example.com', password: GOOD_PASSWORD, newEmail }, ctx);
    await t.mails.idle();
  };
  for (let i = 1; i <= MailQueue.MAX_CHANGES; i += 1) await ask(`n${i}@example.com`);
  await ask('typo@example.com');
  assert.equal(t.mails.mails.count(), 1, 'the sixth address waits');
  await ask(`n${MailQueue.MAX_CHANGES}@example.com`);
  assert.equal(t.mails.mails.count(), 0);
  t.clock.now += 60_001;
  t.mails.wake();
  await t.mails.idle();
  assert.ok(!t.mailer.sent.some((m) => m.to === 'typo@example.com'), 'the withdrawn address is never mailed');
});
