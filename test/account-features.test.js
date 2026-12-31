import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ctx, GOOD_PASSWORD, testAuthService } from './helpers.js';

const code = (/** @type {string} */ c) => (/** @type {any} */ e) => e.code === c;
const at = (/** @type {string} */ ip, /** @type {string} */ ua = 'agent-1') => ({ ip, userAgent: ua });

test('lockout is per account and client address with backoff; one address cannot lock the owner out elsewhere', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3', LOGIN_LOCKOUT_MIN: '10', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  await t.service.register({ email: 'a@example.com', password: GOOD_PASSWORD }, ctx);
  const bad = (/** @type {string} */ ip) => t.service.login({ email: 'a@example.com', password: 'wrong password here' }, at(ip));
  for (let i = 0; i < 3; i += 1) await assert.rejects(bad('203.0.113.1'), code('INVALID_CREDENTIALS'));
  await assert.rejects(bad('203.0.113.1'), code('ACCOUNT_LOCKED'), 'the attacking address is locked');
  await assert.rejects(t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, at('203.0.113.1')), code('ACCOUNT_LOCKED'), 'even with the right password while locked');
  const ok = await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, at('198.51.100.7'));
  assert.ok(ok.tokens.accessToken, 'the owner signs in from another address');
  t.clock.now += 11 * 60_000;
  for (let i = 0; i < 3; i += 1) await assert.rejects(bad('203.0.113.1'), code('INVALID_CREDENTIALS'));
  await assert.rejects(bad('203.0.113.1'), (/** @type {any} */ e) => e.code === 'ACCOUNT_LOCKED' && e.details.retryAfterSec > 15 * 60, 'the second lockout of the same address lasts twice as long');
  t.clock.now += 25 * 60_000;
  assert.ok((await t.service.login({ email: 'a@example.com', password: GOOD_PASSWORD }, at('203.0.113.1'))).tokens.accessToken, 'and ends');
});

test('lockout backstop: many addresses together still lock the account', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3', LOGIN_MAX_FAILURES_TOTAL: '5', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  await t.service.register({ email: 'b@example.com', password: GOOD_PASSWORD }, ctx);
  for (let i = 0; i < 5; i += 1) await assert.rejects(t.service.login({ email: 'b@example.com', password: 'nope nope nope nope' }, at(`192.0.2.${i + 1}`)), code('INVALID_CREDENTIALS'));
  await assert.rejects(t.service.login({ email: 'b@example.com', password: GOOD_PASSWORD }, at('192.0.2.200')), code('ACCOUNT_LOCKED'));
});

test('once the account-wide lock has run out, counting starts over', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3', LOGIN_MAX_FAILURES_TOTAL: '5', LOGIN_LOCKOUT_MIN: '10', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'b@example.com', password: GOOD_PASSWORD }, ctx);
  let n = 0;
  const bad = () => assert.rejects(t.service.login({ email: 'b@example.com', password: 'nope nope nope nope' }, at(`192.0.2.${++n}`)), code('INVALID_CREDENTIALS'));
  const owner = () => t.service.login({ email: 'b@example.com', password: GOOD_PASSWORD }, at('198.51.100.7'));
  const locks = () => t.events.forUser(user.id, { limit: 100 }).filter((e) => e.type === 'account.locked').length;
  for (let i = 0; i < 5; i += 1) await bad();
  await assert.rejects(owner(), code('ACCOUNT_LOCKED'));
  t.clock.now += 10 * 60_000 + 1;
  for (let i = 0; i < 4; i += 1) await bad();
  assert.equal(t.users.byId(user.id)?.failed_logins, 4);
  assert.equal(locks(), 1, 'one wrong password after the lock does not lock again');
  assert.ok((await owner()).tokens.accessToken);
  for (let i = 0; i < 5; i += 1) await bad();
  assert.equal(locks(), 2);
  await assert.rejects(owner(), code('ACCOUNT_LOCKED'), 'the full count still locks');
});

test('sessions are capped per user: the least recently used one is signed out; a new device gets a notice, the first one does not', async () => {
  const t = await testAuthService({ MAX_SESSIONS: '2', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'c@example.com', password: GOOD_PASSWORD }, ctx);
  const login = async (/** @type {string} */ ua) => { t.clock.now += 1_000; return t.service.login({ email: 'c@example.com', password: GOOD_PASSWORD }, at('203.0.113.9', ua)); };
  const first = await login('laptop');
  assert.equal(t.mailer.notices.length, 0, 'the very first device is not announced');
  await login('laptop');
  assert.equal(t.mailer.notices.length, 0, 'a known device is not announced');
  await login('phone');
  assert.deepEqual(t.mailer.notices.map((n) => [n.kind, n.to, n.details.userAgent]), [['new_device', 'c@example.com', 'phone']]);
  assert.equal(t.service.listSessions(user.id).length, 2, 'cap of two');
  assert.equal(t.sessions.byId(first.tokens.sessionId)?.revoked_at !== null, true, 'the oldest session was revoked');
  const off = await testAuthService({ NEW_DEVICE_EMAIL: 'false', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  await off.service.register({ email: 'd@example.com', password: GOOD_PASSWORD }, ctx);
  await off.service.login({ email: 'd@example.com', password: GOOD_PASSWORD }, at('1.1.1.1', 'a'));
  await off.service.login({ email: 'd@example.com', password: GOOD_PASSWORD }, at('1.1.1.1', 'b'));
  assert.equal(off.mailer.notices.length, 0, 'switched off');
});

test('email change: proven with the password, confirmed from the new mailbox, old address told; taken addresses leak nothing', async () => {
  const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'old@example.com', password: GOOD_PASSWORD }, ctx);
  await t.service.register({ email: 'taken@example.com', password: GOOD_PASSWORD }, ctx);
  await assert.rejects(t.service.requestEmailChange({ email: 'old@example.com', password: 'wrong wrong wrong', newEmail: 'new@example.com' }, ctx), code('INVALID_CREDENTIALS'));
  await assert.rejects(t.service.requestEmailChange({ email: 'old@example.com', password: GOOD_PASSWORD, newEmail: 'OLD@example.com' }, ctx), code('INVALID_ARGUMENT'));
  const before = t.mailer.sent.length;
  await t.service.requestEmailChange({ email: 'old@example.com', password: GOOD_PASSWORD, newEmail: 'taken@example.com' }, ctx);
  await t.mails.idle();
  assert.equal(t.mailer.sent.length, before, 'no mail and no error for an address in use');
  await t.service.requestEmailChange({ email: 'old@example.com', password: GOOD_PASSWORD, newEmail: 'New@Example.com' }, ctx);
  await t.mails.idle();
  const mail = t.mailer.sent.at(-1);
  assert.deepEqual([mail?.kind, mail?.to], ['change', 'new@example.com']);
  assert.equal(t.users.byId(user.id)?.email, 'old@example.com', 'nothing changes before the link is used');
  const done = await t.service.confirmEmailChange(t.mailer.lastToken('change'), ctx);
  assert.deepEqual([done.email, done.email_verified_at !== null], ['new@example.com', true]);
  assert.deepEqual(t.mailer.notices.map((n) => [n.kind, n.to]), [['email_changed', 'old@example.com']]);
  await assert.rejects(t.service.confirmEmailChange(t.mailer.lastToken('change'), ctx), code('INVALID_TOKEN'), 'single use');
  assert.ok((await t.service.login({ email: 'new@example.com', password: GOOD_PASSWORD }, ctx)).tokens.accessToken);
  await assert.rejects(t.service.login({ email: 'old@example.com', password: GOOD_PASSWORD }, ctx), code('INVALID_CREDENTIALS'));
  const admin = await t.service.adminPatch(user.id, { email: 'admin-set@example.com' }, ctx);
  assert.deepEqual([admin.email, admin.email_verified_at], ['admin-set@example.com', null]);
  assert.equal(t.mailer.sent.at(-1)?.kind, 'verify');
  await assert.rejects(t.service.adminPatch(user.id, { email: 'taken@example.com' }, ctx), code('EMAIL_TAKEN'));
});

test('personal data: export lists what is stored; anonymize erases the person but keeps the row and its id', async () => {
  const published = /** @type {any[]} */ ([]);
  const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' }, { publish: (/** @type {string} */ ty, /** @type {any} */ d) => published.push([ty, d]) });
  const { user } = await t.service.register({ email: 'gdpr@example.com', password: GOOD_PASSWORD, name: 'Ada' }, ctx);
  await t.service.login({ email: 'gdpr@example.com', password: GOOD_PASSWORD }, at('203.0.113.50'));
  const dump = t.service.exportUser(user.id);
  assert.deepEqual([dump.user.email, dump.user.name, dump.sessions.length, dump.events.map((e) => e.type).sort().includes('login.succeeded')], ['gdpr@example.com', 'Ada', 1, true]);
  assert.equal(dump.events.some((e) => e.ip === '203.0.113.50'), true);
  assert.equal(JSON.stringify(dump).includes('password_hash'), false);
  await t.service.anonymize(user.id, ctx);
  const after = t.users.byId(user.id);
  assert.deepEqual([after?.email.endsWith('@anonymized.invalid'), after?.name, after?.status], [true, null, 'disabled']);
  assert.equal(t.service.listSessions(user.id).length, 0);
  const scrubbed = t.service.exportUser(user.id);
  assert.equal(scrubbed.events.some((e) => e.ip === '203.0.113.50'), false, 'recorded addresses are gone');
  assert.equal(scrubbed.events[0].type, 'account.anonymized');
  await assert.rejects(t.service.login({ email: 'gdpr@example.com', password: GOOD_PASSWORD }, ctx), code('INVALID_CREDENTIALS'));
  assert.deepEqual(published.at(-1), ['auth.user.anonymized', { id: user.id }]);
});

test('every password check shares one lockout: email change and password change cannot be used to guess the password', async () => {
  const t = await testAuthService({ LOGIN_MAX_FAILURES: '3', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'g@example.com', password: GOOD_PASSWORD }, ctx);
  const attacker = at('203.0.113.77');
  const change = (/** @type {string} */ pw) => t.service.requestEmailChange({ email: 'g@example.com', password: pw, newEmail: 'z@example.com' }, attacker);
  for (let i = 0; i < 3; i += 1) await assert.rejects(change('wrong wrong wrong'), code('INVALID_CREDENTIALS'));
  await assert.rejects(change(GOOD_PASSWORD), code('ACCOUNT_LOCKED'), 'the right password is refused while the address is locked');
  await assert.rejects(t.service.login({ email: 'g@example.com', password: GOOD_PASSWORD }, attacker), code('ACCOUNT_LOCKED'), 'sign-in shares the same lock');
  await assert.rejects(t.service.changePassword({ userId: user.id, sessionId: 'x', currentPassword: GOOD_PASSWORD, newPassword: 'another long password!' }, attacker), code('ACCOUNT_LOCKED'));
  assert.ok(t.events.forUser(user.id, { limit: 20 }).some((e) => e.type === 'email.change_failed'), 'failures are recorded as events');
  const other = at('198.51.100.5');
  const guess = (/** @type {string} */ pw) => t.service.changePassword({ userId: user.id, sessionId: 'x', currentPassword: pw, newPassword: 'another long password!' }, other);
  for (let i = 0; i < 3; i += 1) await assert.rejects(guess('nope nope nope nope'), code('INVALID_CREDENTIALS'));
  await assert.rejects(guess(GOOD_PASSWORD), code('ACCOUNT_LOCKED'), 'password change counts and locks too');
  assert.equal(t.mailer.sent.filter((m) => m.kind === 'change').length, 0, 'no mail was sent to the attacker-chosen address');
});

test('the personal-data export covers every table that names the person, ended sessions included, and no secret', async () => {
  const t = await testAuthService({ LOGIN_REQUIRES_VERIFIED_EMAIL: 'false' });
  const { user } = await t.service.register({ email: 'me@example.com', password: GOOD_PASSWORD, name: 'Ada' }, ctx);
  await t.service.register({ email: 'someone@example.com', password: GOOD_PASSWORD }, ctx);
  const login = (/** @type {string} */ ip) => t.service.login({ email: 'me@example.com', password: GOOD_PASSWORD }, at(ip, `agent ${ip}`));
  const gone = await login('203.0.113.1');
  t.service.logout(gone.tokens.refreshToken, ctx);
  t.db.prepare('UPDATE sessions SET expires_at = 1 WHERE id = ?').run((await login('203.0.113.2')).tokens.sessionId);
  const open = await login('203.0.113.3');
  await t.service.login({ email: 'someone@example.com', password: GOOD_PASSWORD }, at('198.51.100.9'));
  t.mails.stop();
  await t.service.requestEmailChange({ email: 'me@example.com', password: GOOD_PASSWORD, newEmail: 'later@example.com' }, ctx);
  t.service.forgotPassword('me@example.com', ctx);
  await t.service.requestEmailChange({ email: 'someone@example.com', password: GOOD_PASSWORD, newEmail: 'me@example.com' }, at('198.51.100.9'));
  await t.service.mfaSetup(user.id, GOOD_PASSWORD, ctx);
  const { device, token } = t.service.mfa.rememberDevice({ userId: user.id, ttlMs: 1, ip: '203.0.113.4', userAgent: 'old browser' }, 5);
  const key = t.service.passkeys.create({ userId: user.id, credentialId: 'cred-1', publicKey: { kty: 'EC' }, alg: -7, signCount: 0, transports: ['usb'], name: 'Key', backedUp: false }, 5);
  t.service.mfa.replaceRecoveryCodes(user.id);
  t.service.mfa.createChallenge(user.id, 1_000, 5);
  t.service.mfa.rememberPassword(user.id, 'old-password-hash', 5, 5);
  t.service.passkeys.issueChallenge({ challenge: Buffer.from('c'), userId: user.id, kind: 'register', ttlMs: 1 }, 5);
  await assert.rejects(t.service.login({ email: 'me@example.com', password: 'wrong wrong wrong' }, at('203.0.113.5')), code('INVALID_CREDENTIALS'));

  const dump = t.service.exportUser(user.id);
  assert.deepEqual(dump.sessions.map((s) => [s.ip, s.revokedAt !== null, s.id === open.tokens.sessionId]).sort(), [['203.0.113.1', true, false], ['203.0.113.2', false, false], ['203.0.113.3', false, true]]);
  assert.deepEqual(dump.passkeys.map((p) => [p.id, p.name, p.credentialId, p.publicKey]), [[key.id, 'Key', 'cred-1', { kty: 'EC' }]]);
  assert.deepEqual(dump.rememberedDevices.map((d) => [d.id, d.ip, d.userAgent]), [[device.id, '203.0.113.4', 'old browser']]);
  assert.equal(dump.knownDevices.length, 3);
  assert.deepEqual(dump.failedSignIns.map((f) => [f.ip, f.failures]), [['203.0.113.5', 1]]);
  assert.deepEqual(dump.links.map((l) => [l.purpose, l.email]), [['verify_email', 'me@example.com']]);
  assert.deepEqual(dump.pendingMails.map((m) => [m.kind, m.email]), [['reset_password', 'me@example.com'], ['change_email', 'later@example.com']]);
  assert.deepEqual([dump.user.failedLogins, dump.user.recoveryCodesLeft], [1, 10]);

  // No stored secret in it, and nothing about anybody else.
  const text = JSON.stringify(dump);
  const secrets = [open.tokens.refreshToken, token];
  for (const [table, column] of [['users', 'password_hash'], ['password_history', 'hash'], ['sessions', 'token_hash'], ['sessions', 'family_key'], ['user_mfa', 'secret'], ['mfa_recovery_codes', 'code_hash'], ['mfa_challenges', 'token_hash'], ['mfa_devices', 'token_hash'], ['action_tokens', 'token_hash'], ['passkey_challenges', 'challenge_hash']]) {
    const rows = /** @type {any[]} */ (t.db.prepare(`SELECT ${column} AS v FROM ${table}`).all());
    assert.ok(rows.length > 0, table);
    secrets.push(...rows.map((r) => String(r.v)));
  }
  for (const s of secrets) assert.equal(text.includes(s), false);
  assert.equal(/someone@example|198\.51\.100\.9/.test(text), false);

  // A new table that names users has to be exported, or named here with a reason.
  const known = ['action_tokens', 'events', 'known_devices', 'login_failures', 'mail_queue', 'mfa_devices', 'passkeys', 'sessions', 'user_mfa', 'mfa_recovery_codes'];
  const secretOnly = ['mfa_challenges', 'passkey_challenges', 'password_history'];
  const tables = /** @type {{ name: string }[]} */ (t.db.prepare("SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c ON c.name = 'user_id' WHERE m.type = 'table' AND m.name NOT LIKE 'users_fts%'").all()).map((r) => r.name);
  assert.deepEqual(tables.sort(), [...known, ...secretOnly].sort());
});
