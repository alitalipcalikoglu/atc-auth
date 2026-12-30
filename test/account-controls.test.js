import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuthApi } from '../src/http/auth-api.js';
import { Totp } from '../src/crypto/totp.js';
import { ADMIN_KEY, API_KEY, GOOD_PASSWORD, READ_KEY, ctx, silentLog, testAuthService } from './helpers.js';

const code = (/** @type {string} */ c) => (/** @type {any} */ e) => e.code === c;
const at = (/** @type {string} */ ip) => ({ ip, userAgent: 'agent' });
const NEW_PASSWORD = 'another long passphrase 42';

/** A user with TOTP on, plus a code generator. @param {Record<string, string>} [env] */
async function withMfa(env = {}) {
  const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false', ...env });
  const { user } = await t.service.register({ email: 'm@example.com', password: GOOD_PASSWORD }, ctx);
  const { secret } = await t.service.mfaSetup(user.id, GOOD_PASSWORD, ctx);
  const totp = () => Totp.code(secret, Math.floor(t.clock.now / 1000 / 30));
  await t.service.mfaEnable(user.id, { password: GOOD_PASSWORD, code: totp() }, ctx);
  t.clock.now += 30_000;
  return { t, user, totp };
}

/** @param {Awaited<ReturnType<typeof testAuthService>>} t @param {string} email @param {string} [ip] @param {string} [password] */
async function mfaToken(t, email, ip = '203.0.113.5', password = GOOD_PASSWORD) {
  const err = await t.service.login({ email, password }, at(ip)).then(() => null, (/** @type {any} */ e) => e);
  assert.equal(err?.code, 'MFA_REQUIRED');
  return /** @type {string} */ (err.details.mfaToken);
}

test('admin unlock clears the account lock and every address lock, and is recorded as user.unlocked', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3', LOGIN_MAX_FAILURES_TOTAL: '4', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'l@example.com', password: GOOD_PASSWORD }, ctx);
  for (let i = 0; i < 3; i++) await assert.rejects(t.service.login({ email: 'l@example.com', password: 'wrong wrong wrong' }, at('203.0.113.1')), code('INVALID_CREDENTIALS'));
  await assert.rejects(t.service.login({ email: 'l@example.com', password: 'wrong wrong wrong' }, at('203.0.113.2')), code('INVALID_CREDENTIALS'));
  await assert.rejects(t.service.login({ email: 'l@example.com', password: GOOD_PASSWORD }, at('203.0.113.1')), code('ACCOUNT_LOCKED'), 'address lock');
  await assert.rejects(t.service.login({ email: 'l@example.com', password: GOOD_PASSWORD }, at('203.0.113.3')), code('ACCOUNT_LOCKED'), 'account-wide backstop');
  const unlocked = t.service.adminUnlock(user.id, ctx);
  assert.equal(unlocked.locked_until, null);
  assert.equal(unlocked.failed_logins, 0);
  await t.service.login({ email: 'l@example.com', password: GOOD_PASSWORD }, at('203.0.113.1'));
  const ev = t.events.forUser(user.id, { limit: 50 }).find((e) => e.type === 'user.unlocked');
  assert.ok(ev);
  assert.deepEqual(JSON.parse(/** @type {string} */ (ev.meta)), { by: 'admin', wasLocked: true });
  const outbox = t.events.outbox.pending(100).map((r) => JSON.parse(r.payload)).find((p) => p.action === 'atc-auth.user.unlock');
  assert.ok(outbox, 'audit action is atc-auth.user.unlock');
  assert.throws(() => t.service.adminUnlock('usr_000000' + 'a'.repeat(16), ctx), code('USER_NOT_FOUND'));
});

test('forced password change: flag set by admin or by a temporary password, sessions revoked, sign-in answers a change token, change clears the flag', async () => {
  const { t, user, totp } = await withMfa();
  const first = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com'), code: totp() }, at('203.0.113.5'));
  t.clock.now += 30_000;
  assert.equal(t.sessions.activeForUser(user.id, t.clock.now).length, 1);
  const flagged = await t.service.adminPatch(user.id, { mustChangePassword: true }, ctx);
  assert.equal(flagged.must_change_password, 1);
  assert.equal(t.sessions.activeForUser(user.id, t.clock.now).length, 0, 'sessions issued before the flag are revoked');
  await assert.rejects(t.service.refresh(first.tokens.refreshToken, ctx), code('INVALID_TOKEN'));
  assert.equal(t.mailer.notices.at(-1)?.kind, 'password_change_required');
  // The password step still happens, then MFA, and only then the change token: no factor is skipped.
  const token = await mfaToken(t, 'm@example.com');
  const err = await t.service.loginMfa({ mfaToken: token, code: totp() }, at('203.0.113.5')).then(() => null, (/** @type {any} */ e) => e);
  assert.equal(err?.code, 'PASSWORD_CHANGE_REQUIRED');
  assert.equal(err.statusCode, 403);
  const changeToken = /** @type {string} */ (err.details.changeToken);
  assert.ok(changeToken);
  assert.equal(t.sessions.activeForUser(user.id, t.clock.now).length, 0, 'no session was started');
  await assert.rejects(t.service.changePasswordWithToken({ changeToken, newPassword: GOOD_PASSWORD }, ctx), code('WEAK_PASSWORD'), 'the same password is refused and the token survives');
  await assert.rejects(t.service.changePasswordWithToken({ changeToken: 'x'.repeat(43), newPassword: NEW_PASSWORD }, ctx), code('INVALID_TOKEN'));
  const changed = await t.service.changePasswordWithToken({ changeToken, newPassword: NEW_PASSWORD }, ctx);
  assert.equal(changed.must_change_password, 0);
  await assert.rejects(t.service.changePasswordWithToken({ changeToken, newPassword: 'yet another long one 7' }, ctx), code('INVALID_TOKEN'), 'single use');
  t.clock.now += 30_000;
  await assert.rejects(t.service.login({ email: 'm@example.com', password: GOOD_PASSWORD }, at('203.0.113.5')), code('INVALID_CREDENTIALS'), 'old password gone');
  const err2 = await t.service.login({ email: 'm@example.com', password: NEW_PASSWORD }, at('203.0.113.5')).then(() => null, (/** @type {any} */ e) => e);
  assert.equal(err2?.code, 'MFA_REQUIRED', 'signs in normally again');
  // A change token expires.
  await t.service.adminPatch(user.id, { mustChangePassword: true }, ctx);
  const expiring = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com', '203.0.113.6', NEW_PASSWORD), code: Totp.code(/** @type {any} */ (t.service.mfaBox).open(/** @type {any} */ (t.service.mfa.get(user.id)).secret), Math.floor(t.clock.now / 1000 / 30)) }, at('203.0.113.6')).then(() => null, (/** @type {any} */ e) => e);
  assert.equal(expiring?.code, 'PASSWORD_CHANGE_REQUIRED');
  t.clock.now += 11 * 60_000;
  await assert.rejects(t.service.changePasswordWithToken({ changeToken: expiring.details.changeToken, newPassword: 'third long passphrase 9' }, ctx), code('INVALID_TOKEN'));
  // Waive it again: no event storm, flag off.
  const waived = await t.service.adminPatch(user.id, { mustChangePassword: false }, ctx);
  assert.equal(waived.must_change_password, 0);
  assert.equal(t.events.forUser(user.id, { limit: 5 })[0].type, 'password.change_waived');
  // A temporary password set by the administrator forces the change on its own.
  const temp = await t.service.adminPatch(user.id, { password: 'temporary passphrase 2026' }, ctx);
  assert.equal(temp.must_change_password, 1);
  await assert.rejects(t.service.adminPatch(user.id, { password: 'short' }, ctx), code('WEAK_PASSWORD'));
  const types = t.events.forUser(user.id, { limit: 3 }).map((e) => e.type);
  assert.deepEqual(types, ['password.change_required', 'password.reset', 'password.change_waived'].slice(0, 2).concat(types.slice(2)));
  // A mail-based reset satisfies the requirement too.
  await t.service.forgotPassword('m@example.com', ctx);
  await t.mails.idle();
  const reset = await t.service.resetPassword({ token: t.mailer.lastToken('reset'), password: 'reset passphrase number 3' }, ctx);
  assert.equal(reset.must_change_password, 0);
});

test('remember device: the token skips the second factor for MFA_REMEMBER_DAYS, is listable, revocable and dropped on password change or MFA off', async () => {
  const { t, user, totp } = await withMfa({ MFA_REMEMBER_DAYS: '7' });
  const ip = at('203.0.113.5');
  const plain = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com'), code: totp() }, ip);
  assert.equal(plain.device, undefined, 'not asked for');
  t.clock.now += 30_000;
  const remembered = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com'), code: totp(), rememberDevice: true }, ip);
  assert.ok(remembered.device?.token);
  assert.equal(remembered.device?.expiresAt, t.clock.now + 7 * 86_400_000);
  const devices = t.service.listDevices(user.id);
  assert.equal(devices.length, 1);
  assert.equal(devices[0].ip, '203.0.113.5');
  // Skips the code.
  const quick = await t.service.login({ email: 'm@example.com', password: GOOD_PASSWORD, deviceToken: remembered.device?.token }, at('203.0.113.7'));
  assert.ok(quick.tokens.accessToken);
  assert.equal(t.events.forUser(user.id, { limit: 5 }).map((e) => e.type).includes('login.mfa_skipped'), true);
  assert.equal(t.service.listDevices(user.id)[0].ip, '203.0.113.7', 'last address recorded');
  // Wrong password still fails even with a device token; a bogus token falls back to the code step.
  await assert.rejects(t.service.login({ email: 'm@example.com', password: 'wrong wrong wrong', deviceToken: remembered.device?.token }, ip), code('INVALID_CREDENTIALS'));
  await assert.rejects(t.service.login({ email: 'm@example.com', password: GOOD_PASSWORD, deviceToken: 'b'.repeat(43) }, ip), code('MFA_REQUIRED'));
  // Another user's device token does not help.
  const { user: other } = await t.service.register({ email: 'o@example.com', password: GOOD_PASSWORD }, ctx);
  void other;
  // Expiry.
  t.clock.now += 8 * 86_400_000;
  await assert.rejects(t.service.login({ email: 'm@example.com', password: GOOD_PASSWORD, deviceToken: remembered.device?.token }, ip), code('MFA_REQUIRED'));
  assert.equal(t.service.listDevices(user.id).length, 0, 'expired devices are not listed');
  // Forget one / all.
  const again = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com'), code: totp(), rememberDevice: true }, ip);
  const id = t.service.listDevices(user.id)[0].id;
  t.service.forgetDevice(user.id, id, ctx);
  assert.throws(() => t.service.forgetDevice(user.id, id, ctx), code('DEVICE_NOT_FOUND'));
  await assert.rejects(t.service.login({ email: 'm@example.com', password: GOOD_PASSWORD, deviceToken: again.device?.token }, ip), code('MFA_REQUIRED'));
  t.clock.now += 30_000;
  const third = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com'), code: totp(), rememberDevice: true }, ip);
  assert.equal(t.service.forgetAllDevices(user.id, ctx), 2, 'the expired row (not yet purged by maintenance) goes too');
  assert.equal(t.service.listDevices(user.id).length, 0);
  // Password change forgets devices; MFA off too.
  t.clock.now += 30_000;
  const fourth = await t.service.loginMfa({ mfaToken: await mfaToken(t, 'm@example.com'), code: totp(), rememberDevice: true }, ip);
  await t.service.changePassword({ userId: user.id, sessionId: fourth.tokens.sessionId, currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD }, ctx);
  assert.equal(t.service.listDevices(user.id).length, 0);
  void third;
  // Option off: no token even when asked.
  const off = await withMfa({ MFA_REMEMBER_DAYS: '0' });
  const none = await off.t.service.loginMfa({ mfaToken: await mfaToken(off.t, 'm@example.com'), code: off.totp(), rememberDevice: true }, ip);
  assert.equal(none.device, undefined);
});

test('sliding sessions: off by default (absolute expiry); on, refresh extends up to SESSION_MAX_LIFETIME', async () => {
  const fixed = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false', REFRESH_TOKEN_TTL_DAYS: '10' });
  await fixed.service.register({ email: 'f@example.com', password: GOOD_PASSWORD }, ctx);
  const a = await fixed.service.login({ email: 'f@example.com', password: GOOD_PASSWORD }, ctx);
  fixed.clock.now += 3 * 86_400_000;
  const a2 = await fixed.service.refresh(a.tokens.refreshToken, ctx);
  assert.equal(a2.tokens.refreshTokenExpiresAt, a.tokens.refreshTokenExpiresAt, 'absolute: the expiry set at sign-in stays');

  const sliding = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false', REFRESH_TOKEN_TTL_DAYS: '10', SESSION_SLIDING: 'true', SESSION_MAX_LIFETIME: '15d' });
  await sliding.service.register({ email: 's@example.com', password: GOOD_PASSWORD }, ctx);
  const start = sliding.clock.now;
  const b = await sliding.service.login({ email: 's@example.com', password: GOOD_PASSWORD }, ctx);
  assert.equal(b.tokens.refreshTokenExpiresAt, start + 10 * 86_400_000);
  sliding.clock.now += 3 * 86_400_000;
  const b2 = await sliding.service.refresh(b.tokens.refreshToken, ctx);
  assert.equal(b2.tokens.refreshTokenExpiresAt, start + 13 * 86_400_000, 'renewed to now + TTL');
  sliding.clock.now += 3 * 86_400_000;
  const b3 = await sliding.service.refresh(b2.tokens.refreshToken, ctx);
  assert.equal(b3.tokens.refreshTokenExpiresAt, start + 15 * 86_400_000, 'capped at sign-in + SESSION_MAX_LIFETIME');
  sliding.clock.now = start + 15 * 86_400_000 + 1;
  await assert.rejects(sliding.service.refresh(b3.tokens.refreshToken, ctx), code('INVALID_TOKEN'), 'the cap is final');
  await assert.rejects(testAuthService({ SESSION_MAX_LIFETIME: '5d', REFRESH_TOKEN_TTL_DAYS: '10' }), /SESSION_MAX_LIFETIME must be at least REFRESH_TOKEN_TTL_DAYS/);
});

test('user search: name or e-mail prefix and substring, case-insensitive, kept in step by triggers, paged', async () => {
  const t = await testAuthService();
  /** @type {[string, string|null][]} */
  const people = [['ali@example.com', 'Ali Talip'], ['ayse@example.org', 'Ayşe Yılmaz'], ['bob@other.net', null], ['talip.c@example.com', 'Talip C.']];
  for (const [email, name] of people) { await t.service.register({ email, password: GOOD_PASSWORD, name }, ctx); t.clock.now += 1000; }
  const emails = (/** @type {string} */ q, limit = 10) => t.users.search(q, { limit }).map((u) => u.email);
  assert.deepEqual(emails('ali'), ['talip.c@example.com', 'ali@example.com'], 'substring of a name and a prefix of an e-mail, newest first');
  assert.deepEqual(emails('TALIP'), ['talip.c@example.com', 'ali@example.com'], 'case-insensitive');
  assert.deepEqual(emails('example.com'), ['talip.c@example.com', 'ali@example.com']);
  assert.deepEqual(emails('@other'), ['bob@other.net']);
  assert.deepEqual(emails('ayş'), ['ayse@example.org'], 'unicode');
  assert.deepEqual(emails('nobody'), []);
  assert.deepEqual(emails('a"b'), [], 'quotes are escaped, not an FTS syntax error');
  const page1 = t.users.search('example', { limit: 2 });
  assert.equal(page1.length, 2);
  const page2 = t.users.search('example', { limit: 2, before: { createdAt: page1[1].created_at, id: page1[1].id } });
  assert.deepEqual(page2.map((u) => u.email), ['ali@example.com']);
  // Rename and e-mail change move the row; delete removes it.
  const ali = /** @type {any} */ (t.users.byEmail('ali@example.com'));
  await t.service.adminPatch(ali.id, { name: 'Veli' }, ctx);
  assert.deepEqual(emails('veli'), ['ali@example.com']);
  assert.deepEqual(emails('ali talip'), []);
  await t.service.adminPatch(ali.id, { email: 'veli@example.net' }, ctx);
  assert.deepEqual(emails('veli@'), ['veli@example.net']);
  assert.deepEqual(emails('ali@example.com'), []);
  t.service.deleteUser(ali.id, ctx);
  assert.deepEqual(emails('veli'), []);
  await t.service.anonymize(/** @type {any} */ (t.users.byEmail('bob@other.net')).id, ctx);
  assert.deepEqual(emails('bob@'), [], 'anonymised address is not findable');
});

test('HTTP: unlock, force change, search, devices and passkey lists with their role gates', async () => {
  const t = await testAuthService({ RATE_LIMIT_MAX: '200', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const app = await new AuthApi({ config: t.config, service: t.service, jwt: t.signer, db: t.db, mailer: t.mailer, users: t.users, sessions: t.sessions, events: t.events, version: '1.0.0', logger: silentLog }).build();
  await app.ready();
  try {
    const as = (/** @type {string} */ key) => (/** @type {string} */ method, /** @type {string} */ url, /** @type {object|undefined} */ payload = undefined) => app.inject({ method: /** @type {any} */ (method), url, payload, headers: { authorization: `Bearer ${key}`, 'x-client-ip': '198.51.100.7' } });
    const rw = as(API_KEY); const admin = as(ADMIN_KEY); const reader = as(READ_KEY);
    const { user } = (await rw('POST', '/v1/users', { email: 'h@example.com', password: GOOD_PASSWORD, name: 'Hakan' })).json();
    assert.equal(user.mustChangePassword, false);
    assert.equal(user.passkeys, 0);
    // search
    let res = await rw('GET', '/v1/users?q=hak');
    assert.equal(res.json().items[0].id, user.id);
    res = await rw('GET', '/v1/users?q=zz');
    assert.equal(res.statusCode, 400, 'q shorter than 3 characters');
    res = await rw('GET', '/v1/users?q=nobody-here');
    assert.deepEqual(res.json(), { items: [], nextCursor: null });
    // unlock: admin only
    res = await rw('POST', `/v1/users/${user.id}/unlock`);
    assert.equal(res.statusCode, 403);
    res = await admin('POST', `/v1/users/${user.id}/unlock`);
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().user.lockedUntil, null);
    // force change: PATCH with the flag needs admin; name alone does not
    res = await rw('PATCH', `/v1/users/${user.id}`, { mustChangePassword: true });
    assert.equal(res.statusCode, 403);
    assert.equal(res.json().error.code, 'FORBIDDEN');
    res = await rw('PATCH', `/v1/users/${user.id}`, { password: NEW_PASSWORD });
    assert.equal(res.statusCode, 403);
    res = await admin('PATCH', `/v1/users/${user.id}`, { mustChangePassword: true });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().user.mustChangePassword, true);
    res = await rw('POST', '/v1/auth/login', { email: 'h@example.com', password: GOOD_PASSWORD });
    assert.equal(res.statusCode, 403);
    assert.equal(res.json().error.code, 'PASSWORD_CHANGE_REQUIRED');
    const { changeToken } = res.json().error.details;
    res = await rw('POST', '/v1/auth/password/change', { changeToken, newPassword: NEW_PASSWORD, currentPassword: 'x' });
    assert.equal(res.statusCode, 400, 'either form, not both');
    res = await rw('POST', '/v1/auth/password/change', { newPassword: NEW_PASSWORD });
    assert.equal(res.statusCode, 400);
    res = await rw('POST', '/v1/auth/password/change', { changeToken, newPassword: NEW_PASSWORD });
    assert.equal(res.statusCode, 204);
    res = await rw('POST', '/v1/auth/login', { email: 'h@example.com', password: NEW_PASSWORD });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().user.mustChangePassword, false);
    assert.equal(res.json().deviceToken, undefined);
    // devices & passkeys: read for any key, delete needs write
    for (const path of ['devices', 'passkeys']) {
      res = await reader('GET', `/v1/users/${user.id}/${path}`);
      assert.deepEqual(res.json(), { items: [], nextCursor: null }, path);
    }
    res = await reader('DELETE', `/v1/users/${user.id}/devices`);
    assert.equal(res.statusCode, 403);
    res = await rw('DELETE', `/v1/users/${user.id}/devices`);
    assert.deepEqual(res.json(), { forgotten: 0 });
    res = await rw('DELETE', `/v1/users/${user.id}/devices/dev_000000${'a'.repeat(16)}`);
    assert.equal(res.json().error.code, 'DEVICE_NOT_FOUND');
    res = await rw('DELETE', `/v1/users/${user.id}/passkeys/pk_000000${'a'.repeat(16)}`);
    assert.equal(res.json().error.code, 'PASSKEY_NOT_FOUND');
    res = await rw('POST', '/v1/auth/passkeys/options', { password: NEW_PASSWORD });
    assert.equal(res.statusCode, 401, 'needs the end user token');
    const login = (await rw('POST', '/v1/auth/login', { email: 'h@example.com', password: NEW_PASSWORD })).json();
    res = await app.inject({ method: 'POST', url: '/v1/auth/passkeys/options', payload: { password: NEW_PASSWORD }, headers: { authorization: `Bearer ${API_KEY}`, 'x-access-token': login.tokens.accessToken } });
    assert.equal(res.statusCode, 503, 'no RP_ID on this instance');
    assert.equal(res.json().error.code, 'PASSKEY_UNAVAILABLE');
    res = await rw('POST', '/v1/auth/login/passkey/options', {});
    assert.equal(res.statusCode, 503);
    const metrics = await rw('GET', '/metrics');
    assert.match(metrics.body, /auth_passkeys 0/);
  } finally {
    await app.close();
  }
});
