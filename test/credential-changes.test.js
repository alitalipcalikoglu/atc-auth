import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { AuthApi } from '../src/http/auth-api.js';
import { PasswordHasher } from '../src/crypto/password.js';
import { Totp } from '../src/crypto/totp.js';
import { ADMIN_KEY, API_KEY, ctx, GOOD_PASSWORD, silentLog, testAuthService } from './helpers.js';

const NEW_PASSWORD = 'another very good password';
const EMAIL = 'u@example.com';

/** @param {string} c */
const code = (c) => (/** @type {any} */ e) => e.code === c;

/** @param {Record<string, string>} [env] */
async function account(env = {}) {
  const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false', RESEND_COOLDOWN_SEC: '0', ...env });
  const { user } = await t.service.register({ email: EMAIL, password: GOOD_PASSWORD }, ctx);
  const login = (password = GOOD_PASSWORD) => t.service.login({ email: EMAIL, password }, ctx);
  /** Current TOTP code of a secret, `step` periods ahead (each step works once). */
  const totp = (/** @type {string} */ secret, step = 0) => Totp.code(secret, Math.floor(t.clock.now / 30_000) + step);
  const enableMfa = async () => {
    const { secret } = await t.service.mfaSetup(user.id, GOOD_PASSWORD, ctx);
    await t.service.mfaEnable(user.id, { password: GOOD_PASSWORD, code: totp(secret) }, ctx);
    return secret;
  };
  const events = () => t.events.forUser(user.id, { limit: 100 }).map((e) => e.type);
  return { t, user, login, totp, enableMfa, events };
}

/**
 * Run `meanwhile` while the service is inside its next password check (or hash), then let it go on:
 * the exact interleaving of a slow scrypt and a second request, without any timing.
 * @param {any} hasher @param {'verify'|'hash'} method @param {() => Promise<unknown>} meanwhile
 */
function during(hasher, method, meanwhile) {
  const original = hasher[method];
  let used = false;
  hasher[method] = async (/** @type {unknown[]} */ ...args) => {
    const result = await original.apply(hasher, args);
    if (!used) {
      used = true;
      hasher[method] = original;
      await meanwhile();
    }
    return result;
  };
}

/** Everything that was handed out before a credential change. @param {Awaited<ReturnType<typeof account>>} a */
function handOut({ t, user }) {
  const now = t.clock.now;
  t.mails.stop();
  t.service.mails.request({ kind: 'reset_password', email: EMAIL, ip: null });
  t.db.prepare('UPDATE mail_queue SET user_id = ?').run(user.id);
  const token = (/** @type {import('../src/types.js').TokenPurpose} */ purpose, /** @type {string|null} */ payload = null) => t.tokens.issue({ userId: user.id, purpose, ttlMs: 600_000, payload }, now);
  const tokens = { reset_password: token('reset_password'), change_password: token('change_password'), change_email: token('change_email', 'elsewhere@example.com'), verify_email: token('verify_email', EMAIL) };
  const mfaToken = t.service.mfa.createChallenge(user.id, 600_000, now);
  const device = t.service.mfa.rememberDevice({ userId: user.id, ttlMs: 600_000, ip: null, userAgent: null }, now);
  const challenge = randomBytes(32);
  t.service.passkeys.issueChallenge({ challenge, userId: user.id, kind: 'register', ttlMs: 600_000 }, now);
  return {
    tokens, mfaToken,
    /** What still works now. */
    alive: () => [
      ...Object.entries(tokens).filter(([purpose, value]) => t.tokens.peek(value, /** @type {any} */ (purpose), now)).map(([purpose]) => purpose),
      ...(t.service.mfa.challenge(mfaToken, now) ? ['mfa challenge'] : []),
      ...(t.service.mfa.deviceByToken(device.token, now) ? ['device'] : []),
      ...(t.service.passkeys.takeChallenge(challenge, 'register', now) ? ['passkey challenge'] : []),
      ...(t.service.mails.mails.count() ? ['queued mail'] : []),
    ],
  };
}

/** @typedef {Awaited<ReturnType<typeof account>>} Account */
/** @typedef {ReturnType<typeof handOut>} HandedOut */
/** @type {{ name: string, sessions: 'all'|'others'|'keep', verify?: 'dead', mfa?: boolean, act: (a: Account, h: HandedOut, o: { sessionId: string, secret: string }) => unknown }[]} */
const CHANGES = [
  { name: 'reset link', sessions: 'all', act: ({ t }, h) => t.service.resetPassword({ token: h.tokens.reset_password, password: NEW_PASSWORD }, ctx) },
  { name: 'change token', sessions: 'all', act: ({ t }, h) => t.service.changePasswordWithToken({ changeToken: h.tokens.change_password, newPassword: NEW_PASSWORD }, ctx) },
  { name: 'own password change', sessions: 'others', act: ({ t, user }, _h, o) => t.service.changePassword({ userId: user.id, sessionId: o.sessionId, currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD }, ctx) },
  { name: 'temporary password', sessions: 'all', act: ({ t, user }) => t.service.adminPatch(user.id, { password: NEW_PASSWORD }, ctx) },
  { name: 'forced change', sessions: 'all', act: ({ t, user }) => t.service.adminPatch(user.id, { mustChangePassword: true }, ctx) },
  { name: 'disabled account', sessions: 'all', act: ({ t, user }) => t.service.adminPatch(user.id, { status: 'disabled' }, ctx) },
  { name: 'confirmed new address', sessions: 'keep', verify: 'dead', act: ({ t }, h) => t.service.confirmEmailChange(h.tokens.change_email, ctx) },
  { name: 'address set by an administrator', sessions: 'keep', verify: 'dead', act: ({ t, user }) => t.service.adminPatch(user.id, { email: 'set@example.com' }, ctx) },
  { name: 'MFA on', sessions: 'keep', act: ({ t, user, totp }, _h, o) => t.service.mfaEnable(user.id, { password: GOOD_PASSWORD, code: totp(o.secret) }, ctx) },
  { name: 'MFA off', sessions: 'keep', mfa: true, act: ({ t, user, totp }, _h, o) => t.service.mfaDisable(user.id, { password: GOOD_PASSWORD, code: totp(o.secret, 1) }, ctx) },
  { name: 'new recovery codes', sessions: 'keep', mfa: true, act: ({ t, user, totp }, _h, o) => t.service.mfaRecoveryCodes(user.id, { password: GOOD_PASSWORD, code: totp(o.secret, 1) }, ctx) },
  { name: 'MFA reset by an administrator', sessions: 'keep', mfa: true, act: ({ t, user }) => t.service.adminResetMfa(user.id, ctx) },
];

for (const change of CHANGES) {
  test(`credential change (${change.name}): everything handed out on the old credentials stops working`, async () => {
    const a = await account();
    const first = await a.login();
    await a.login();
    const secret = change.mfa ? await a.enableMfa() : (await a.t.service.mfaSetup(a.user.id, GOOD_PASSWORD, ctx)).secret;
    const handedOut = handOut(a);
    assert.equal(handedOut.alive().length, 8, 'everything works before the change');
    a.t.service.passkeys.issueChallenge({ challenge: randomBytes(32), userId: a.user.id, kind: 'signin', ttlMs: 600_000 }, a.t.clock.now);
    await change.act(a, handedOut, { sessionId: first.tokens.sessionId, secret });
    // A verification link proves one address; it goes when that address goes.
    assert.deepEqual(handedOut.alive(), change.verify === 'dead' ? [] : ['verify_email']);
    assert.equal(/** @type {any} */ (a.t.db.prepare('SELECT COUNT(*) AS n FROM passkey_challenges').get()).n, 0);
    assert.equal(a.t.sessions.activeForUser(a.user.id, a.t.clock.now).length, { all: 0, others: 1, keep: 2 }[change.sessions]);
  });
}

test('credential change: an administrator lifting a forced change also spends the change token', async () => {
  const a = await account();
  await a.t.service.adminPatch(a.user.id, { mustChangePassword: true }, ctx);
  const refused = await a.login().catch((e) => e);
  await a.t.service.adminPatch(a.user.id, { mustChangePassword: false }, ctx);
  await assert.rejects(a.t.service.changePasswordWithToken({ changeToken: refused.details.changeToken, newPassword: NEW_PASSWORD }, ctx), code('INVALID_TOKEN'));
});

test('a change token taken with the old password cannot overwrite the password set by a reset', async () => {
  const a = await account();
  await a.t.service.adminPatch(a.user.id, { mustChangePassword: true }, ctx);
  const { changeToken } = (await a.login().catch((e) => e)).details;
  a.t.service.forgotPassword(EMAIL, ctx);
  await a.t.mails.idle();
  await a.t.service.resetPassword({ token: a.t.mailer.lastToken('reset'), password: NEW_PASSWORD }, ctx);
  await assert.rejects(a.t.service.changePasswordWithToken({ changeToken, newPassword: 'the attacker password' }, ctx), code('INVALID_TOKEN'));
  assert.ok((await a.login(NEW_PASSWORD)).tokens.accessToken);
});

test('links mailed to the old address stop working when the address changes, whoever changes it', async () => {
  for (const by of ['user', 'admin']) {
    const { t, user } = await account();
    const oldVerify = t.mailer.lastToken('verify');
    t.service.forgotPassword(EMAIL, ctx);
    await t.mails.idle();
    const oldReset = t.mailer.lastToken('reset');
    if (by === 'admin') await t.service.adminPatch(user.id, { email: 'new@example.com' }, ctx);
    else {
      await t.service.requestEmailChange({ email: EMAIL, password: GOOD_PASSWORD, newEmail: 'new@example.com' }, ctx);
      await t.mails.idle();
      await t.service.confirmEmailChange(t.mailer.lastToken('change'), ctx);
    }
    await assert.rejects(t.service.resetPassword({ token: oldReset, password: NEW_PASSWORD }, ctx), code('INVALID_TOKEN'), by);
    assert.throws(() => t.service.verifyEmail(oldVerify, ctx), code('INVALID_TOKEN'), by);
    assert.equal(t.users.byId(user.id)?.email_verified_at === null, by === 'admin', by);
  }
});

test('a verification link proves only the address it was sent to', async () => {
  const { t, user } = await account();
  const token = t.mailer.lastToken('verify');
  t.users.setEmail(user.id, 'moved@example.com', null, t.clock.now); // even if a path forgot to spend the link
  assert.throws(() => t.service.verifyEmail(token, ctx), code('INVALID_TOKEN'));
  assert.equal(t.users.byId(user.id)?.email_verified_at, null);
});

test('with LOGIN_REQUIRES_VERIFIED_EMAIL an address set by an administrator also ends the open sessions', async () => {
  const { t, user, login } = await account({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'true' });
  t.service.verifyEmail(t.mailer.lastToken('verify'), ctx);
  const session = await login();
  await t.service.adminPatch(user.id, { email: 'set@example.com' }, ctx);
  await assert.rejects(t.service.refresh(session.tokens.refreshToken, ctx), code('INVALID_TOKEN'));
});

// ---------------------------------------------------------------- races with a slow hash

test('race: a sign-in whose password check started before a reset gets no session', async () => {
  const { t, user, login } = await account();
  t.service.forgotPassword(EMAIL, ctx);
  await t.mails.idle();
  during(t.service.hasher, 'verify', () => t.service.resetPassword({ token: t.mailer.lastToken('reset'), password: NEW_PASSWORD }, ctx));
  await assert.rejects(login(), code('INVALID_CREDENTIALS'));
  assert.equal(t.sessions.activeForUser(user.id, t.clock.now).length, 0);
  assert.ok((await login(NEW_PASSWORD)).tokens.accessToken);
});

test('race: a sign-in with the new password while the reset completes succeeds', async () => {
  const { t, login } = await account();
  t.service.forgotPassword(EMAIL, ctx);
  await t.mails.idle();
  during(t.service.hasher, 'verify', () => t.service.resetPassword({ token: t.mailer.lastToken('reset'), password: NEW_PASSWORD }, ctx));
  assert.ok((await login(NEW_PASSWORD)).tokens.accessToken);
});

test('race: a sign-in obeys what happened to the account while the hash ran', async () => {
  /** @type {[string, (a: Account) => Promise<unknown>][]} */
  const cases = [
    ['ACCOUNT_DISABLED', ({ t, user }) => t.service.adminPatch(user.id, { status: 'disabled' }, ctx)],
    ['PASSWORD_CHANGE_REQUIRED', ({ t, user }) => t.service.adminPatch(user.id, { mustChangePassword: true }, ctx)],
    ['MFA_REQUIRED', ({ enableMfa }) => enableMfa()],
    ['INVALID_CREDENTIALS', async ({ t, user }) => t.service.deleteUser(user.id, ctx)],
    ['INVALID_CREDENTIALS', ({ t, user }) => t.service.adminPatch(user.id, { email: 'moved@example.com' }, ctx)],
  ];
  for (const [expected, meanwhile] of cases) {
    const a = await account();
    during(a.t.service.hasher, 'verify', () => meanwhile(a));
    await assert.rejects(a.login(), code(expected), expected);
    assert.equal(a.t.sessions.activeForUser(a.user.id, a.t.clock.now).length, 0, expected);
  }
});

test('race: the rehash of a sign-in never brings back a password that was replaced meanwhile', async () => {
  const { t, user, login } = await account();
  const weak = await new PasswordHasher({ logN: 14 }).hash(GOOD_PASSWORD);
  t.users.setPassword(user.id, weak, t.clock.now);
  t.service.hasher.logN = 15;
  t.service.forgotPassword(EMAIL, ctx);
  await t.mails.idle();
  const token = t.mailer.lastToken('reset');
  during(t.service.hasher, 'hash', () => t.service.resetPassword({ token, password: NEW_PASSWORD }, ctx));
  await assert.rejects(login(), code('INVALID_CREDENTIALS'));
  assert.ok((await login(NEW_PASSWORD)).tokens.accessToken);
});

test('rehash: two sign-ins at once both succeed, and it does not count as a password change', async () => {
  const { t, user, login } = await account();
  const weak = await new PasswordHasher({ logN: 14 }).hash(GOOD_PASSWORD);
  t.users.setPassword(user.id, weak, t.clock.now);
  const changedAt = t.users.byId(user.id)?.password_changed_at;
  t.service.hasher.logN = 15;
  t.clock.now += 1_000;
  during(t.service.hasher, 'hash', () => login());
  assert.ok((await login()).tokens.accessToken);
  assert.equal(PasswordHasher.parse(t.users.byId(user.id)?.password_hash ?? '')?.logN, 15);
  assert.equal(t.users.byId(user.id)?.password_changed_at, changedAt);
});

test('race: a password change is refused when a reset replaced the password it was proven with', async () => {
  const { t, user, login } = await account();
  const { sessionId } = (await login()).tokens;
  t.service.forgotPassword(EMAIL, ctx);
  await t.mails.idle();
  const token = t.mailer.lastToken('reset');
  during(t.service.hasher, 'hash', () => t.service.resetPassword({ token, password: NEW_PASSWORD }, ctx));
  await assert.rejects(t.service.changePassword({ userId: user.id, sessionId, currentPassword: GOOD_PASSWORD, newPassword: 'the attacker password' }, ctx), code('INVALID_CREDENTIALS'));
  assert.ok((await login(NEW_PASSWORD)).tokens.accessToken);
});

test('race: a password change from a session that was signed out meanwhile is refused', async () => {
  const { t, user, login } = await account();
  const { sessionId } = (await login()).tokens;
  during(t.service.hasher, 'hash', async () => t.service.revokeAllSessions(user.id, ctx));
  await assert.rejects(t.service.changePassword({ userId: user.id, sessionId, currentPassword: GOOD_PASSWORD, newPassword: NEW_PASSWORD }, ctx), code('INVALID_TOKEN'));
  assert.ok((await login()).tokens.accessToken, 'the password is unchanged');
});

test('race: a reset link loses against a change of address, a disabled account or another password', async () => {
  /** @type {((a: Account, sessionId: string) => Promise<unknown>)[]} */
  const cases = [
    ({ t, user }) => t.service.adminPatch(user.id, { email: 'moved@example.com' }, ctx),
    ({ t, user }) => t.service.adminPatch(user.id, { status: 'disabled' }, ctx),
    ({ t, user }, sessionId) => t.service.changePassword({ userId: user.id, sessionId, currentPassword: GOOD_PASSWORD, newPassword: 'the owner chose this one' }, ctx),
  ];
  for (const meanwhile of cases) {
    const a = await account();
    const { sessionId } = (await a.login()).tokens;
    a.t.service.forgotPassword(EMAIL, ctx);
    await a.t.mails.idle();
    const before = a.t.mailer.lastToken('reset');
    during(a.t.service.hasher, 'hash', () => meanwhile(a, sessionId));
    await assert.rejects(a.t.service.resetPassword({ token: before, password: NEW_PASSWORD }, ctx), code('INVALID_TOKEN'));
    assert.equal(await a.t.service.hasher.verify(NEW_PASSWORD, a.t.users.byId(a.user.id)?.password_hash ?? ''), false);
  }
});

test('race: MFA steps are decided on the account as it is when they are written', async () => {
  { // a setup that overlaps an enable must not replace the enabled secret (that would turn MFA off)
    const { t, user, enableMfa } = await account();
    during(t.service.hasher, 'verify', () => enableMfa());
    await assert.rejects(t.service.mfaSetup(user.id, GOOD_PASSWORD, ctx), code('MFA_ALREADY_ENABLED'));
    assert.notEqual(t.users.byId(user.id)?.mfa_enabled_at, null);
  }
  /** @type {[string, boolean, (a: Account, secret: string) => Promise<unknown>][]} */
  const steps = [
    ['enable', false, ({ t, user, totp }, secret) => t.service.mfaEnable(user.id, { password: GOOD_PASSWORD, code: totp(secret) }, ctx)],
    ['disable', true, ({ t, user, totp }, secret) => t.service.mfaDisable(user.id, { password: GOOD_PASSWORD, code: totp(secret, 1) }, ctx)],
    ['recovery codes', true, ({ t, user, totp }, secret) => t.service.mfaRecoveryCodes(user.id, { password: GOOD_PASSWORD, code: totp(secret, 1) }, ctx)],
    ['passkey options', false, ({ t, user }) => t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx)],
    ['address change', false, ({ t }) => t.service.requestEmailChange({ email: EMAIL, password: GOOD_PASSWORD, newEmail: 'z@example.com' }, ctx)],
  ];
  for (const [name, enrolled, act] of steps) {
    const a = await account({ RP_ID: 'shop.test.local', RP_ORIGINS: 'https://shop.test.local' });
    const secret = enrolled ? await a.enableMfa() : (await a.t.service.mfaSetup(a.user.id, GOOD_PASSWORD, ctx)).secret;
    const before = [a.t.users.byId(a.user.id)?.mfa_enabled_at, a.t.service.mfa.recoveryCodesLeft(a.user.id)];
    a.t.mails.stop();
    during(a.t.service.hasher, 'verify', () => a.t.service.adminPatch(a.user.id, { password: NEW_PASSWORD }, ctx));
    await assert.rejects(act(a, secret), code('INVALID_CREDENTIALS'), name);
    assert.deepEqual([a.t.users.byId(a.user.id)?.mfa_enabled_at, a.t.service.mfa.recoveryCodesLeft(a.user.id)], before, name);
    assert.equal(/** @type {any} */ (a.t.db.prepare('SELECT (SELECT COUNT(*) FROM passkey_challenges) + (SELECT COUNT(*) FROM mail_queue) AS n').get()).n, 0, name);
  }
});

test('race: a temporary password set over a password the user just changed remembers the right one', async () => {
  const { t, user, login } = await account({ PASSWORD_HISTORY: '3' });
  const { sessionId } = (await login()).tokens;
  during(t.service.hasher, 'hash', () => t.service.changePassword({ userId: user.id, sessionId, currentPassword: GOOD_PASSWORD, newPassword: 'the owner chose this one' }, ctx));
  await t.service.adminPatch(user.id, { password: NEW_PASSWORD }, ctx);
  const history = t.service.mfa.recentPasswords(user.id, 5);
  assert.equal(await t.service.hasher.verify('the owner chose this one', history[0]), true);
  assert.equal(await t.service.hasher.verify(GOOD_PASSWORD, history[1]), true);
});

test('race: an account that keeps changing ends in ACCOUNT_CHANGED instead of a loop', async () => {
  const { t, user } = await account();
  const hasher = /** @type {any} */ (t.service.hasher);
  const original = hasher.hash.bind(hasher);
  let n = 0;
  hasher.hash = async (/** @type {string} */ p) => { const h = await original(p); t.users.markVerified(user.id); t.db.prepare('UPDATE users SET email_verified_at = ? WHERE id = ?').run(++n, user.id); return h; };
  const err = await t.service.adminPatch(user.id, { password: NEW_PASSWORD }, ctx).catch((e) => e);
  assert.deepEqual([err.code, err.statusCode, n], ['ACCOUNT_CHANGED', 409, 3]);
});

test('race: guesses sent at the same time do not get past the lockout', async () => {
  const { t, login } = await account({ LOGIN_MAX_FAILURES: '3' });
  // Twelve checks start before the first one fails.
  const results = await Promise.all(Array.from({ length: 12 }, () => login('wrong guess here').then(() => 'in', (e) => e.code)));
  assert.equal(results.filter((r) => r === 'INVALID_CREDENTIALS').length, 3, String(results));
  assert.equal(results.filter((r) => r === 'ACCOUNT_LOCKED').length, 9, String(results));
});

test('race: no access token is signed for a session that was revoked while it was being signed', async () => {
  const { t, user, login } = await account();
  const sign = t.signer.sign.bind(t.signer);
  t.signer.sign = async (...args) => { const out = await sign(...args); t.service.revokeAllSessions(user.id, ctx); return out; };
  await assert.rejects(login(), code('INVALID_TOKEN'));
});

// ---------------------------------------------------------------- erasing a person

test('anonymize: works for any number of accounts whose ids start alike, and again for the same one', async () => {
  const t = await testAuthService();
  const ids = [];
  for (const n of [1, 2, 3]) ids.push((await t.service.register({ email: `a${n}@example.com`, password: GOOD_PASSWORD }, ctx)).user.id);
  assert.equal(new Set(ids.map((id) => id.slice(0, 8))).size, 1, 'ids made at the same time share their start');
  for (const id of [...ids, ids[0]]) await t.service.anonymize(id, ctx);
  assert.equal(new Set(ids.map((id) => t.users.byId(id)?.email)).size, 3);
});

test('anonymize and delete leave nothing of the person in any table', async () => {
  for (const [method, url] of [['POST', '/anonymize'], ['DELETE', '']]) {
    const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false', RP_ID: 'shop.test.local', RP_ORIGINS: 'https://shop.test.local' });
    const app = await new AuthApi({ config: t.config, service: t.service, jwt: t.signer, db: t.db, mailer: t.mailer, users: t.users, sessions: t.sessions, events: t.events, version: '1.0.0', logger: silentLog }).build();
    try {
      const call = (/** @type {string} */ m, /** @type {string} */ path, /** @type {object|undefined} */ payload = undefined, /** @type {Record<string, string>} */ headers = {}) => app.inject({ method: /** @type {any} */ (m), url: path, payload, headers: { authorization: `Bearer ${ADMIN_KEY}`, 'x-client-ip': '203.0.113.77', 'x-client-user-agent': 'PersonalBrowser/9', ...headers } });
      const body = { email: 'ada.lovelace@example.com', password: GOOD_PASSWORD, name: 'Ada Lovelace' };
      const credentials = { email: body.email, password: GOOD_PASSWORD };
      const { user } = (await call('POST', '/v1/users', body, { 'idempotency-key': 'create-ada-1' })).json();
      await call('POST', `/v1/users/${user.id}/unlock`, undefined, { 'idempotency-key': 'unlock-ada-1' });
      await call('POST', '/v1/auth/login', credentials);
      await call('POST', '/v1/auth/login', { ...credentials, password: 'wrong guess here' });
      await call('POST', '/v1/auth/email/change', { ...credentials, newEmail: 'ada.new@example.com' });
      await t.mails.idle();
      const changeToken = t.mailer.lastToken('change');
      assert.ok(changeToken);
      t.mails.stop();
      await call('POST', '/v1/auth/password/forgot', { email: body.email }); // queued, not yet looked up
      t.db.prepare('UPDATE outbox SET sent_at = 1 WHERE id = (SELECT id FROM outbox LIMIT 1)').run();
      const dump = () => JSON.stringify(/** @type {{ name: string }[]} */ (t.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'users_fts%' AND name NOT LIKE 'sqlite_%'").all()).map(({ name }) => [name, t.db.prepare(`SELECT * FROM ${name}`).all()]));
      const personal = ['ada.lovelace', 'ada.new', 'Ada Lovelace', 'PersonalBrowser', '203.0.113.77'];
      for (const p of personal) assert.ok(dump().includes(p), `${p} is stored before`);

      // The administrator's own address is recorded with the act itself; the person's is not.
      const res = await call(method, `/v1/users/${user.id}${url}`, undefined, { 'x-client-ip': '198.51.100.1' });
      assert.equal(res.statusCode, 204, res.body);
      const left = personal.filter((p) => dump().includes(p));
      assert.deepEqual(left, method === 'DELETE' ? ['203.0.113.77'] : [], `${method}: what the security log keeps`);
      await assert.rejects(t.service.confirmEmailChange(changeToken, ctx), code('INVALID_TOKEN'), 'the open link is dead');
      assert.equal(/** @type {any} */ (t.db.prepare('SELECT COUNT(*) AS n FROM mail_queue').get()).n, 0);
      if (method === 'POST') assert.ok(/** @type {any[]} */ (t.db.prepare('SELECT payload FROM outbox').all()).every((r) => JSON.parse(r.payload).action), 'waiting audit events are still delivered, without the details');
    } finally {
      await app.close();
    }
  }
});

test('PATCH with an address and other fields is refused as a whole for a key without the admin role', async () => {
  const t = await testAuthService();
  const app = await new AuthApi({ config: t.config, service: t.service, jwt: t.signer, db: t.db, mailer: t.mailer, users: t.users, sessions: t.sessions, events: t.events, version: '1.0.0', logger: silentLog }).build();
  const { user } = await t.service.register({ email: EMAIL, password: GOOD_PASSWORD }, ctx);
  const res = await app.inject({ method: 'PATCH', url: `/v1/users/${user.id}`, headers: { authorization: `Bearer ${API_KEY}` }, payload: { email: EMAIL } });
  assert.equal(res.statusCode, 403, 'naming the current address is refused too, so the answer does not confirm it');
  await app.close();
});
