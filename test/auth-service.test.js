import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PasswordHasher } from '../src/crypto/password.js';
import { AuthError } from '../src/domain/errors.js';
import { PasswordPolicy } from '../src/domain/password-policy.js';
import { ctx, GOOD_PASSWORD, testAuthService } from './helpers.js';

/** @param {Promise<unknown>} p @param {string} code */
const rejectsWith = (p, code) => assert.rejects(p, (e) => e instanceof AuthError && e.code === code ? true : (console.error(e), false));
/** @param {() => unknown} fn @param {string} code */
const throwsWith = (fn, code) => assert.throws(fn, (e) => e instanceof AuthError && e.code === code);

test('PasswordPolicy rejects short, common, repetitive and email-derived passwords', () => {
  const p = new PasswordPolicy({ minLength: 10 });
  assert.deepEqual(p.problems(GOOD_PASSWORD, { email: 'ali@example.com' }), []);
  assert.ok(p.problems('short').length);
  assert.ok(p.problems('password1234').some((s) => /common/.test(s)));
  assert.ok(p.problems('P@ssw0rd!!').some((s) => /common/.test(s)));
  assert.ok(p.problems('aaaaaaaaaaaa').some((s) => /repeat/.test(s)));
  assert.ok(p.problems(' padded password ').some((s) => /whitespace/.test(s)));
  assert.ok(p.problems('alitalip2024!', { email: 'alitalip@example.com' }).some((s) => /email/.test(s)));
  assert.ok(p.problems('x'.repeat(300)).some((s) => /at most/.test(s)));
});

test('register → verify email → login issues a token pair and audit events', async () => {
  const t = await testAuthService();
  const { user, verificationEmailSent } = await t.service.register({ email: 'Ali@Example.com', password: GOOD_PASSWORD, name: 'Ali' }, ctx);
  assert.equal(user.email, 'ali@example.com');
  assert.equal(user.email_verified_at, null);
  assert.equal(verificationEmailSent, true);
  assert.equal(t.mailer.sent[0].to, 'ali@example.com');
  assert.match(t.mailer.sent[0].url, /^https:\/\/shop\.test\.local\/verify\?token=/);

  await rejectsWith(t.service.register({ email: 'ali@example.com', password: GOOD_PASSWORD }, ctx), 'EMAIL_TAKEN');
  await rejectsWith(t.service.register({ email: 'b@example.com', password: 'short' }, ctx), 'WEAK_PASSWORD');

  const verified = t.service.verifyEmail(t.mailer.lastToken('verify'), ctx);
  assert.ok(verified.email_verified_at);
  throwsWith(() => t.service.verifyEmail(t.mailer.lastToken('verify'), ctx), 'INVALID_TOKEN');
  const before = t.mailer.sent.length;
  await t.service.resendVerification('ali@example.com', ctx);
  await t.mails.idle(); // silent: already verified
  assert.equal(t.mailer.sent.length, before, 'no mail for an already-verified address');
  await t.service.resendVerification('nobody@example.com', ctx);
  await t.mails.idle(); // silent

  const { tokens, user: loggedIn } = await t.service.login({ email: 'ALI@example.com', password: GOOD_PASSWORD }, ctx);
  assert.equal(loggedIn.id, user.id);
  assert.ok(tokens.accessToken.split('.').length === 3);
  const accessTtl = tokens.accessTokenExpiresAt - t.clock.now;
  assert.ok(accessTtl > 899_000 && accessTtl <= 900_000, `access ttl ${accessTtl}`);
  assert.equal(tokens.refreshTokenExpiresAt - t.clock.now, 30 * 86_400_000);
  const claims = await t.signer.verify(tokens.accessToken);
  assert.equal(claims.sub, user.id);
  assert.equal(claims.sid, tokens.sessionId);
  assert.equal(claims.email_verified, true);

  const types = t.events.forUser(user.id, { limit: 20 }).map((e) => e.type);
  assert.deepEqual(types, ['login.succeeded', 'email.verified', 'user.registered']);
});

test('registration succeeds when the mailer fails and resend is throttled', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60' });
  t.mailer.fail = new Error('notify down');
  const { verificationEmailSent } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  assert.equal(verificationEmailSent, false);
  t.mailer.fail = null;
  await t.service.resendVerification('a@example.com', ctx);
  await t.mails.idle(); // silent: inside the cooldown
  assert.equal(t.mailer.sent.length, 0, 'throttled resend sends nothing');
  t.clock.now += 61_000;
  await t.service.resendVerification('a@example.com', ctx);
  await t.mails.idle();
  assert.equal(t.mailer.sent.length, 1);
  t.service.verifyEmail(t.mailer.lastToken('verify'), ctx);
});

test('an unknown e-mail burns CPU at the configured scrypt cost, not a hardcoded one', async () => {
  const t = await testAuthService({ SCRYPT_LOG_N: '16' });
  /** @type {string[]} */
  const verifiedAgainst = [];
  const realVerify = t.service.hasher.verify.bind(t.service.hasher);
  t.service.hasher.verify = (password, stored) => { verifiedAgainst.push(stored); return realVerify(password, stored); };
  await rejectsWith(t.service.login({ email: 'nobody@example.com', password: 'x' }, ctx), 'INVALID_CREDENTIALS');
  assert.equal(verifiedAgainst.length, 1);
  const parsed = PasswordHasher.parse(verifiedAgainst[0]);
  assert.equal(parsed?.logN, 16, 'the dummy hash used for an unknown account matches the configured SCRYPT_LOG_N, not a fixed logN 14');
});

test('login failures lock the account, disabled accounts and unverified emails are refused', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3', LOGIN_LOCKOUT_MIN: '15' });
  const { user } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  await rejectsWith(t.service.login({ email: 'nobody@example.com', password: 'x' }, ctx), 'INVALID_CREDENTIALS');
  for (let i = 0; i < 3; i++) await rejectsWith(t.service.login({ email: 'a@example.com', password: 'wrong' }, ctx), 'INVALID_CREDENTIALS');
  const locked = await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx).catch((e) => e);
  assert.equal(locked.code, 'ACCOUNT_LOCKED');
  assert.ok(locked.details.retryAfterSec > 0 && locked.details.retryAfterSec <= 900);
  t.clock.now += 15 * 60_000 + 1;
  await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  assert.equal(t.users.byId(user.id)?.failed_logins, 0);

  await t.service.adminPatch(user.id, { status: 'disabled' }, ctx);
  await rejectsWith(t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx), 'ACCOUNT_DISABLED');
  assert.equal(t.sessions.activeForUser(user.id, t.clock.now).length, 0, 'disabling revokes sessions');
  await t.service.adminPatch(user.id, { status: 'active', name: 'Renamed' }, ctx);
  assert.equal(t.users.byId(user.id)?.name, 'Renamed');

  const strict = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'true' });
  await strict.service.register({ email: 'u@example.com', password: GOOD_PASSWORD }, ctx);
  await rejectsWith(strict.service.login({ email: 'u@example.com', password: GOOD_PASSWORD }, ctx), 'EMAIL_NOT_VERIFIED');
  strict.service.verifyEmail(strict.mailer.lastToken('verify'), ctx);
  await strict.service.login({ email: 'u@example.com', password: GOOD_PASSWORD }, ctx);
});

test('refresh rotates tokens, replay revokes the session, logout and introspection work', async () => {
  const t = await testAuthService();
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const first = await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  t.clock.now += 1000;
  const second = await t.service.refresh(first.tokens.refreshToken, ctx);
  assert.equal(second.tokens.sessionId, first.tokens.sessionId);
  assert.notEqual(second.tokens.refreshToken, first.tokens.refreshToken);
  assert.notEqual(second.tokens.accessToken, first.tokens.accessToken);
  assert.deepEqual(await t.service.introspect(second.tokens.accessToken).then((r) => r.active), true);

  await rejectsWith(t.service.refresh(first.tokens.refreshToken, ctx), 'TOKEN_REUSED');
  await rejectsWith(t.service.refresh(second.tokens.refreshToken, ctx), 'INVALID_TOKEN');
  const intro = await t.service.introspect(second.tokens.accessToken);
  assert.deepEqual({ active: intro.active, reason: intro.reason }, { active: false, reason: 'SESSION_REVOKED' });
  assert.ok(t.events.forUser(second.user.id, { limit: 20 }).some((e) => e.type === 'session.reuse_detected'));

  await rejectsWith(t.service.refresh('not-a-token', ctx), 'INVALID_TOKEN');
  assert.equal((await t.service.introspect('garbage')).active, false);

  const third = await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  t.clock.now += 31 * 86_400_000;
  await rejectsWith(t.service.refresh(third.tokens.refreshToken, ctx), 'INVALID_TOKEN');

  const fourth = await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  t.service.logout(fourth.tokens.refreshToken, ctx);
  t.service.logout(fourth.tokens.refreshToken, ctx); // idempotent
  await rejectsWith(t.service.refresh(fourth.tokens.refreshToken, ctx), 'INVALID_TOKEN');
});

test('the replay of any earlier refresh token ends the session, however many refreshes ago it was handed out', async () => {
  const t = await testAuthService();
  const { user } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const login = () => t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const reused = () => t.events.forUser(user.id, { limit: 100 }).filter((e) => e.type === 'session.reuse_detected').length;
  for (const refreshes of [1, 2, 7]) {
    const other = await login();
    const first = (await login()).tokens.refreshToken;
    let last = first;
    for (let i = 0; i < refreshes; i++) last = (await t.service.refresh(last, ctx)).tokens.refreshToken;
    const before = reused();
    await rejectsWith(t.service.refresh(first, ctx), 'TOKEN_REUSED');
    await rejectsWith(t.service.refresh(last, ctx), 'INVALID_TOKEN');
    await rejectsWith(t.service.refresh(first, ctx), 'INVALID_TOKEN');
    assert.equal(reused(), before + 1, 'recorded once');
    await t.service.refresh(other.tokens.refreshToken, ctx); // the user's other session goes on
  }

  // Two refreshes with one token at the same time: one wins, the other is a replay.
  const { tokens } = await login();
  const both = await Promise.allSettled([t.service.refresh(tokens.refreshToken, ctx), t.service.refresh(tokens.refreshToken, ctx)]);
  assert.deepEqual(both.map((r) => (r.status === 'rejected' ? r.reason.code : 'ok')).sort(), ['INVALID_TOKEN', 'TOKEN_REUSED']);

  // Signing out with an old copy of the token ends the session too.
  const out = await login();
  const newer = await t.service.refresh((await t.service.refresh(out.tokens.refreshToken, ctx)).tokens.refreshToken, ctx);
  t.service.logout(out.tokens.refreshToken, ctx);
  await rejectsWith(t.service.refresh(newer.tokens.refreshToken, ctx), 'INVALID_TOKEN');
});

test('a made-up refresh token that names a session neither refreshes nor ends it', async () => {
  const t = await testAuthService();
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const login = () => t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const { tokens } = await login();
  const other = (await login()).tokens;
  const [id, random, mac] = tokens.refreshToken.split('.');
  assert.equal(id, tokens.sessionId);
  assert.ok(tokens.refreshToken.length <= 128, 'fits the request schema');
  const [, , otherMac] = other.refreshToken.split('.');
  const filler = 'A'.repeat(43);
  for (const forged of [id, `${id}.`, `${id}.${random}`, `${id}.${filler}.${mac}`, `${id}.${random}.${filler}`, `${id}.${random}.${otherMac}`, `${other.sessionId}.${random}.${mac}`, `ses_none.${random}.${mac}`, `${tokens.refreshToken}\n`]) {
    await rejectsWith(t.service.refresh(forged, ctx), 'INVALID_TOKEN');
    t.service.logout(forged, ctx);
  }
  await t.service.refresh(tokens.refreshToken, ctx);
  await t.service.refresh(other.refreshToken, ctx);
});

test('forgot/reset password revokes sessions and verifies the mailbox; change password keeps the current session', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '0' });
  const { user } = await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const s1 = await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  await t.service.forgotPassword('nobody@example.com', ctx);
  await t.mails.idle();
  assert.equal(t.mailer.sent.filter((m) => m.kind === 'reset').length, 0);
  await t.service.forgotPassword('a@example.com', ctx);
  await t.mails.idle();
  const resetToken = t.mailer.lastToken('reset');
  await rejectsWith(t.service.resetPassword({ token: resetToken, password: 'short' }, ctx), 'WEAK_PASSWORD');
  const after = await t.service.resetPassword({ token: resetToken, password: 'another very good password' }, ctx);
  assert.ok(after.email_verified_at, 'reset proves mailbox ownership');
  await rejectsWith(t.service.resetPassword({ token: resetToken, password: 'another very good password' }, ctx), 'INVALID_TOKEN');
  await rejectsWith(t.service.refresh(s1.tokens.refreshToken, ctx), 'INVALID_TOKEN');
  await rejectsWith(t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx), 'INVALID_CREDENTIALS');

  const a = await t.service.login({ email: 'a@example.com', password: 'another very good password' }, ctx);
  const b = await t.service.login({ email: 'a@example.com', password: 'another very good password' }, ctx);
  await rejectsWith(t.service.changePassword({ userId: user.id, sessionId: a.tokens.sessionId, currentPassword: 'wrong', newPassword: 'third strong password!' }, ctx), 'INVALID_CREDENTIALS');
  await t.service.changePassword({ userId: user.id, sessionId: a.tokens.sessionId, currentPassword: 'another very good password', newPassword: 'third strong password!' }, ctx);
  await t.service.refresh(a.tokens.refreshToken, ctx);
  await rejectsWith(t.service.refresh(b.tokens.refreshToken, ctx), 'INVALID_TOKEN');

  assert.equal(t.service.listSessions(user.id).length, 1);
  throwsWith(() => t.service.revokeSession(user.id, 'nope', ctx), 'SESSION_NOT_FOUND');
  assert.equal(t.service.revokeAllSessions(user.id, ctx), 1);
  t.service.deleteUser(user.id, ctx);
  throwsWith(() => t.service.listSessions(user.id), 'USER_NOT_FOUND');
});

test('forgot-password inside the cooldown is a silent no-op, not an error', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '60' });
  await t.service.register({ email: 'f@example.com', password: GOOD_PASSWORD }, ctx);
  const before = t.mailer.sent.length;
  await t.service.forgotPassword('f@example.com', ctx);
  await t.mails.idle();
  await t.service.forgotPassword('f@example.com', ctx);
  await t.mails.idle(); // silent: inside the cooldown
  assert.equal(t.mailer.sent.length, before + 1, 'only the first request sends a mail');
});

test('events: user lifecycle is published with ids only, never e-mail addresses', async () => {
  /** @type {[string, any][]} */ const out = [];
  const t = await testAuthService({}, { publish: (/** @type {string} */ type, /** @type {any} */ data) => out.push([type, data]) });
  const { user } = await t.service.register({ email: 'ev@example.com', password: GOOD_PASSWORD }, ctx);
  await t.service.adminPatch(user.id, { name: 'No status change' }, ctx);
  await t.service.adminPatch(user.id, { status: 'disabled' }, ctx);
  await t.service.adminPatch(user.id, { status: 'disabled' }, ctx);
  await t.service.adminPatch(user.id, { status: 'active' }, ctx);
  t.service.deleteUser(user.id, ctx);
  assert.deepEqual(out.map(([type]) => type), ['auth.user.created', 'auth.user.disabled', 'auth.user.enabled', 'auth.user.deleted']);
  assert.ok(out.every(([, d]) => Object.keys(d).join() === 'id' && d.id === user.id));
});

test('a locked account is refused before the password hash is computed', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3' });
  await t.service.register({ email: 'cpu@example.com', password: GOOD_PASSWORD }, ctx);
  for (let i = 0; i < 3; i++) await rejectsWith(t.service.login({ email: 'cpu@example.com', password: 'wrong' }, ctx), 'INVALID_CREDENTIALS');
  const hasher = /** @type {any} */ (t.service).hasher;
  let verifies = 0;
  const original = hasher.verify.bind(hasher);
  hasher.verify = async (/** @type {string} */ p, /** @type {string} */ h) => { verifies += 1; return original(p, h); };
  await rejectsWith(t.service.login({ email: 'cpu@example.com', password: GOOD_PASSWORD }, ctx), 'ACCOUNT_LOCKED');
  assert.equal(verifies, 0);
  hasher.verify = original;
});

test('two registrations racing past the e-mail check: the loser gets EMAIL_TAKEN, not a constraint error', async () => {
  const t = await testAuthService();
  await t.service.register({ email: 'race@example.com', password: GOOD_PASSWORD }, ctx);
  const byEmail = t.users.byEmail.bind(t.users);
  t.users.byEmail = () => undefined; // the pre-check saw nothing; only the UNIQUE index stands
  await rejectsWith(t.service.register({ email: 'race@example.com', password: GOOD_PASSWORD }, ctx), 'EMAIL_TAKEN');
  await rejectsWith(t.service.adminPatch((await t.service.register({ email: 'other@example.com', password: GOOD_PASSWORD }, ctx)).user.id, { email: 'race@example.com' }, ctx), 'EMAIL_TAKEN');
  t.users.byEmail = byEmail;
});

test('a reset link issued before the account was disabled cannot reset its password', async () => {
  const t = await testAuthService({ RESEND_COOLDOWN_SEC: '0' });
  const { user } = await t.service.register({ email: 'off@example.com', password: GOOD_PASSWORD }, ctx);
  await t.service.forgotPassword('off@example.com', ctx);
  await t.mails.idle();
  const token = t.mailer.lastToken('reset');
  await t.service.adminPatch(user.id, { status: 'disabled' }, ctx);
  await rejectsWith(t.service.resetPassword({ token, password: 'another very good password' }, ctx), 'INVALID_TOKEN');
  assert.equal(t.users.byId(user.id)?.email_verified_at, null, 'nothing was changed');
  await t.service.adminPatch(user.id, { status: 'active' }, ctx);
  await rejectsWith(t.service.resetPassword({ token, password: 'another very good password' }, ctx), 'INVALID_TOKEN');
});

test('adminPatch: name, status and e-mail change in one transaction; a taken e-mail changes nothing', async () => {
  const t = await testAuthService();
  const { user } = await t.service.register({ email: 'p1@example.com', password: GOOD_PASSWORD, name: 'Before' }, ctx);
  await t.service.register({ email: 'taken@example.com', password: GOOD_PASSWORD }, ctx);
  await rejectsWith(t.service.adminPatch(user.id, { name: 'After', status: 'disabled', email: 'taken@example.com' }, ctx), 'EMAIL_TAKEN');
  assert.deepEqual([t.users.byId(user.id)?.name, t.users.byId(user.id)?.status], ['Before', 'active']);
  const patched = await t.service.adminPatch(user.id, { name: 'After', status: 'disabled', email: 'p2@example.com' }, ctx);
  assert.deepEqual([patched.name, patched.status, patched.email, patched.email_verified_at], ['After', 'disabled', 'p2@example.com', null]);
  assert.equal(t.mailer.sent.filter((m) => m.kind === 'verify').length, 3, 'the new address gets a verification mail');
});

test('exportUser returns every event, not the first thousand', async () => {
  const t = await testAuthService();
  const { user } = await t.service.register({ email: 'big@example.com', password: GOOD_PASSWORD }, ctx);
  for (let i = 0; i < 1_205; i++) t.events.record({ userId: user.id, type: 'login.failed', ip: '198.51.100.9', meta: { i } }, t.clock.now + i);
  const out = t.service.exportUser(user.id);
  assert.equal(out.events.length, 1_205 + 1);
});
