import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuthApi } from '../src/http/auth-api.js';
import { Totp } from '../src/crypto/totp.js';
import { API_KEY, GOOD_PASSWORD, ctx, silentLog, testAuthService } from './helpers.js';
import { FakeAuthenticator } from './webauthn-fixtures.js';

const code = (/** @type {string} */ c) => (/** @type {any} */ e) => e.code === c;
const invalid = (/** @type {string} */ reason) => (/** @type {any} */ e) => e.code === 'PASSKEY_INVALID' && e.details?.reason === reason;
const RP = { RP_ID: 'shop.test.local', RP_ORIGINS: 'https://shop.test.local,https://www.shop.test.local', LOGIN_REQUIRES_VERIFIED_EMAIL: 'false', MFA_REMEMBER_DAYS: '30' };

/** A registered user with one passkey. @param {Record<string, string>} [env] @param {'ES256'|'RS256'} [alg] */
async function enrolled(env = {}, alg = 'ES256') {
  const t = await testAuthService({ ...RP, ...env });
  const { user } = await t.service.register({ email: 'p@example.com', password: GOOD_PASSWORD, name: 'Pınar' }, ctx);
  const auth = new FakeAuthenticator({ alg });
  const options = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  const passkey = await t.service.registerPasskey(user.id, { name: 'MacBook', credential: auth.create(options.challenge) }, ctx);
  return { t, user, auth, passkey };
}

/** @param {Awaited<ReturnType<typeof testAuthService>>} t */
async function passwordStep(t, email = 'p@example.com') {
  const err = await t.service.login({ email, password: GOOD_PASSWORD }, ctx).then(() => null, (/** @type {any} */ e) => e);
  assert.equal(err?.code, 'MFA_REQUIRED');
  return /** @type {string} */ (err.details.mfaToken);
}

test('registration: password first, then a challenge; the attestation is verified and the credential stored once', async () => {
  const t = await testAuthService(RP);
  const { user } = await t.service.register({ email: 'p@example.com', password: GOOD_PASSWORD, name: 'Pınar' }, ctx);
  await assert.rejects(t.service.passkeyRegistrationOptions(user.id, 'wrong wrong wrong', ctx), code('INVALID_CREDENTIALS'), 'an access token alone cannot bind a passkey');
  const options = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  assert.deepEqual(options.rp, { id: 'shop.test.local', name: 'Shop' });
  assert.equal(Buffer.from(options.user.id, 'base64url').toString(), user.id);
  assert.equal(options.user.name, 'p@example.com');
  assert.equal(options.user.displayName, 'Pınar');
  assert.deepEqual(options.pubKeyCredParams, [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }]);
  assert.equal(options.attestation, 'none');
  assert.deepEqual(options.excludeCredentials, []);
  assert.match(options.challenge, /^[A-Za-z0-9_-]{43}$/);

  const auth = new FakeAuthenticator();
  await assert.rejects(t.service.registerPasskey(user.id, { credential: auth.create(options.challenge, { origin: 'https://evil.test' }) }, ctx), invalid('origin'));
  assert.equal(t.events.forUser(user.id, { limit: 1 })[0].type, 'passkey.failed');
  await assert.rejects(t.service.registerPasskey(user.id, { credential: auth.create(Buffer.alloc(32, 9).toString('base64url')) }, ctx), invalid('challenge'), 'unknown challenge');
  const first = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  await assert.rejects(t.service.registerPasskey(user.id, { credential: auth.create(first.challenge, { idOverride: Buffer.alloc(16, 1).toString('base64url') }) }, ctx), invalid('credential_id'));
  await assert.rejects(t.service.registerPasskey(user.id, { credential: auth.create(first.challenge) }, ctx), invalid('challenge'), 'a challenge is spent by a failed attempt too');
  const expired = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  t.clock.now += 6 * 60_000;
  await assert.rejects(t.service.registerPasskey(user.id, { credential: auth.create(expired.challenge) }, ctx), invalid('challenge'), 'expired');

  const good = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  const passkey = await t.service.registerPasskey(user.id, { name: '  MacBook ', credential: auth.create(good.challenge) }, ctx);
  assert.equal(passkey.name, 'MacBook');
  assert.equal(passkey.credential_id, auth.id);
  assert.equal(passkey.alg, -7);
  assert.equal(passkey.sign_count, 0);
  assert.deepEqual(JSON.parse(passkey.transports), ['internal', 'hybrid']);
  assert.deepEqual(JSON.parse(passkey.public_key), auth.publicKey.export({ format: 'jwk' }));
  assert.equal(t.mailer.notices.at(-1)?.kind, 'passkey_added');
  assert.equal(t.mailer.notices.at(-1)?.details.name, 'MacBook');
  const added = t.events.forUser(user.id, { limit: 1 })[0];
  assert.equal(added.type, 'passkey.added');
  assert.equal(JSON.parse(/** @type {string} */ (added.meta)).format, 'none');
  assert.equal(t.users.byId(user.id)?.passkey_count, 1);
  assert.deepEqual((await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx)).excludeCredentials.map((c) => c.id), [auth.id], 'the browser is told not to re-register it');
  // Another user cannot register the same authenticator; another user's challenge is refused.
  const { user: other } = await t.service.register({ email: 'q@example.com', password: GOOD_PASSWORD }, ctx);
  const otherOptions = await t.service.passkeyRegistrationOptions(other.id, GOOD_PASSWORD, ctx);
  await assert.rejects(t.service.registerPasskey(other.id, { credential: auth.create(otherOptions.challenge) }, ctx), code('PASSKEY_EXISTS'));
  const mine = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  await assert.rejects(t.service.registerPasskey(other.id, { credential: new FakeAuthenticator().create(mine.challenge) }, ctx), invalid('challenge'));
  // Packed self attestation and RS256 are accepted as well.
  const rsa = new FakeAuthenticator({ alg: 'RS256' });
  const rsaOptions = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  const rsaKey = await t.service.registerPasskey(user.id, { credential: rsa.create(rsaOptions.challenge, { fmt: 'packed' }) }, ctx);
  assert.equal(rsaKey.alg, -257);
  assert.equal(t.service.listPasskeys(user.id).length, 2);
  // Not configured: every passkey route answers 503.
  const bare = await testAuthService();
  const { user: u2 } = await bare.service.register({ email: 'b@example.com', password: GOOD_PASSWORD }, ctx);
  await assert.rejects(bare.service.passkeyRegistrationOptions(u2.id, GOOD_PASSWORD, ctx), code('PASSKEY_UNAVAILABLE'));
  assert.throws(() => bare.service.passkeySigninOptions({}, ctx), code('PASSKEY_UNAVAILABLE'));
});

test('second factor: after the password, a passkey assertion completes the sign-in (and may remember the device)', async () => {
  const { t, user, auth } = await enrolled();
  const { secret } = await t.service.mfaSetup(user.id, GOOD_PASSWORD, ctx);
  await t.service.mfaEnable(user.id, { password: GOOD_PASSWORD, code: Totp.code(secret, Math.floor(t.clock.now / 1000 / 30)) }, ctx);
  const mfaToken = await passwordStep(t);
  const options = t.service.passkeySigninOptions({ mfaToken }, ctx);
  assert.equal(options.rpId, 'shop.test.local');
  assert.equal(options.userVerification, 'preferred');
  assert.deepEqual(options.allowCredentials.map((c) => c.id), [auth.id]);
  // A wrong signature is recorded and refused, but the MFA challenge survives for a retry.
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(options.challenge, { badSig: true }), mfaToken }, ctx), invalid('signature'));
  assert.equal(t.events.forUser(user.id, { limit: 1 })[0].type, 'passkey.failed');
  const retry = t.service.passkeySigninOptions({ mfaToken }, ctx);
  const signedIn = await t.service.loginPasskey({ credential: auth.get(retry.challenge, { uv: false }), mfaToken, rememberDevice: true }, ctx);
  assert.ok(signedIn.tokens.accessToken);
  assert.ok(signedIn.device?.token, 'remember-device works with a passkey second factor too');
  assert.equal(t.service.listPasskeys(user.id)[0].sign_count, 2);
  assert.equal(t.service.listPasskeys(user.id)[0].last_used_at, t.clock.now);
  const succeeded = t.events.forUser(user.id, { limit: 10 }).find((e) => e.type === 'login.succeeded');
  assert.equal(JSON.parse(/** @type {string} */ (succeeded?.meta)).method, 'password+passkey');
  assert.throws(() => t.service.passkeySigninOptions({ mfaToken }, ctx), code('INVALID_TOKEN'), 'the MFA challenge is spent');
  // A user with MFA but no passkey is told to use a code.
  const { user: other } = await t.service.register({ email: 'o@example.com', password: GOOD_PASSWORD }, ctx);
  const { secret: s2 } = await t.service.mfaSetup(other.id, GOOD_PASSWORD, ctx);
  await t.service.mfaEnable(other.id, { password: GOOD_PASSWORD, code: Totp.code(s2, Math.floor(t.clock.now / 1000 / 30)) }, ctx);
  const otherToken = await passwordStep(t, 'o@example.com');
  assert.throws(() => t.service.passkeySigninOptions({ mfaToken: otherToken }, ctx), code('PASSKEY_NOT_FOUND'));
  // The first user's passkey cannot finish the second user's challenge.
  const forOther = await passwordStep(t, 'o@example.com');
  const mine = await passwordStep(t);
  const mineOptions = t.service.passkeySigninOptions({ mfaToken: mine }, ctx);
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(mineOptions.challenge), mfaToken: forOther }, ctx), invalid('user_mismatch'));
});

test('passwordless: off by default; on, a discoverable credential with user verification signs in; counter regression is refused', async () => {
  const off = await enrolled();
  assert.throws(() => off.t.service.passkeySigninOptions({}, ctx), code('PASSKEY_NOT_ALLOWED'));
  const { t, user, auth } = await enrolled({ PASSKEY_PASSWORDLESS: 'true' });
  const options = t.service.passkeySigninOptions({}, ctx);
  assert.equal(options.userVerification, 'required');
  assert.deepEqual(options.allowCredentials, [], 'discoverable: the browser picks');
  const handle = Buffer.from(user.id).toString('base64url');
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(options.challenge, { uv: false, userHandle: handle }) }, ctx), invalid('user_verification'));
  const again = t.service.passkeySigninOptions({}, ctx);
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(again.challenge, { userHandle: Buffer.from('usr_someoneelse').toString('base64url') }) }, ctx), invalid('user_handle'));
  const third = t.service.passkeySigninOptions({}, ctx);
  const unknown = new FakeAuthenticator();
  await assert.rejects(t.service.loginPasskey({ credential: unknown.get(third.challenge) }, ctx), invalid('unknown_credential'));
  const fourth = t.service.passkeySigninOptions({}, ctx);
  const signedIn = await t.service.loginPasskey({ credential: auth.get(fourth.challenge, { userHandle: handle }) }, ctx);
  assert.equal(signedIn.user.id, user.id);
  assert.equal(signedIn.device, undefined, 'remember-device is for the second-factor path only');
  assert.equal(JSON.parse(/** @type {string} */ (t.events.forUser(user.id, { limit: 1 })[0].meta)).method, 'passkey');
  // Replaying the same counter (a clone) is refused and recorded.
  const stored = t.service.listPasskeys(user.id)[0].sign_count;
  const fifth = t.service.passkeySigninOptions({}, ctx);
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(fifth.challenge, { signCount: stored }) }, ctx), invalid('counter'));
  const regressed = t.events.forUser(user.id, { limit: 1 })[0];
  assert.equal(regressed.type, 'passkey.counter_regressed');
  assert.deepEqual(JSON.parse(/** @type {string} */ (regressed.meta)), { passkeyId: t.service.listPasskeys(user.id)[0].id, stored, presented: stored });
  // A second-factor challenge cannot be used for passwordless, and the other way round.
  const { secret } = await t.service.mfaSetup(user.id, GOOD_PASSWORD, ctx);
  await t.service.mfaEnable(user.id, { password: GOOD_PASSWORD, code: Totp.code(secret, Math.floor(t.clock.now / 1000 / 30)) }, ctx);
  const mfaToken = await passwordStep(t);
  const second = t.service.passkeySigninOptions({ mfaToken }, ctx);
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(second.challenge, { signCount: stored + 10 }) }, ctx), invalid('challenge_kind'));
  // Disabled and must-change accounts are still stopped.
  await t.service.adminPatch(user.id, { mustChangePassword: true }, ctx);
  const sixth = t.service.passkeySigninOptions({}, ctx);
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(sixth.challenge, { signCount: stored + 20, userHandle: handle }) }, ctx), code('PASSWORD_CHANGE_REQUIRED'));
  await t.service.adminPatch(user.id, { mustChangePassword: false, status: 'disabled' }, ctx);
  const seventh = t.service.passkeySigninOptions({}, ctx);
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(seventh.challenge, { signCount: stored + 30, userHandle: handle }) }, ctx), code('ACCOUNT_DISABLED'));
});

test('a passkey sign-in obeys LOGIN_REQUIRES_VERIFIED_EMAIL like a password sign-in, passwordless and as second factor', async () => {
  const { t, user, auth } = await enrolled({ PASSKEY_PASSWORDLESS: 'true', LOGIN_REQUIRES_VERIFIED_EMAIL: 'true' });
  const signIn = () => t.service.loginPasskey({ credential: auth.get(t.service.passkeySigninOptions({}, ctx).challenge, { userHandle: Buffer.from(user.id).toString('base64url') }) }, ctx);
  await assert.rejects(signIn(), code('EMAIL_NOT_VERIFIED'));
  assert.equal(t.sessions.activeForUser(user.id, t.clock.now).length, 0);
  assert.equal(JSON.parse(/** @type {string} */ (t.events.forUser(user.id, { limit: 1 })[0].meta)).reason, 'unverified');
  // The rule is answered only to a proven credential: a bad signature learns nothing about the account.
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(t.service.passkeySigninOptions({}, ctx).challenge, { badSig: true }) }, ctx), invalid('signature'));
  const mfaToken = t.service.mfa.createChallenge(user.id, 60_000, t.clock.now); // as if the address lost its verification after the password step
  await assert.rejects(t.service.loginPasskey({ credential: auth.get(t.service.passkeySigninOptions({ mfaToken }, ctx).challenge), mfaToken }, ctx), code('EMAIL_NOT_VERIFIED'));
  t.users.markVerified(user.id, t.clock.now);
  assert.ok((await signIn()).tokens.accessToken);
});

test('remove, anonymise and RS256 round trip', async () => {
  const { t, user, auth, passkey } = await enrolled({ PASSKEY_PASSWORDLESS: 'true' }, 'RS256');
  const options = t.service.passkeySigninOptions({}, ctx);
  const signedIn = await t.service.loginPasskey({ credential: auth.get(options.challenge, { userHandle: Buffer.from(user.id).toString('base64url') }) }, ctx);
  assert.equal(signedIn.user.id, user.id);
  await t.service.removePasskey(user.id, passkey.id, ctx);
  assert.equal(t.mailer.notices.at(-1)?.kind, 'passkey_removed');
  assert.equal(t.events.forUser(user.id, { limit: 1 })[0].type, 'passkey.removed');
  await assert.rejects(t.service.removePasskey(user.id, passkey.id, ctx), code('PASSKEY_NOT_FOUND'));
  assert.equal(t.users.byId(user.id)?.passkey_count, 0);
  const again = await t.service.passkeyRegistrationOptions(user.id, GOOD_PASSWORD, ctx);
  await t.service.registerPasskey(user.id, { credential: auth.create(again.challenge) }, ctx);
  await t.service.anonymize(user.id, ctx);
  assert.equal(t.service.listPasskeys(user.id).length, 0);
});

test('HTTP: the whole ceremony over the API, lists, delete and validation', async () => {
  const t = await testAuthService({ ...RP, PASSKEY_PASSWORDLESS: 'true', RATE_LIMIT_MAX: '200' });
  const app = await new AuthApi({ config: t.config, service: t.service, jwt: t.signer, db: t.db, mailer: t.mailer, users: t.users, sessions: t.sessions, events: t.events, version: '1.0.0', logger: silentLog }).build();
  await app.ready();
  try {
    const call = (/** @type {string} */ method, /** @type {string} */ url, /** @type {[object?, string?]} */ [payload, access] = []) => app.inject({ method: /** @type {any} */ (method), url, payload, headers: { authorization: `Bearer ${API_KEY}`, 'x-client-ip': '198.51.100.7', ...(access ? { 'x-access-token': access } : {}) } });
    const { user } = (await call('POST', '/v1/users', [{ email: 'h@example.com', password: GOOD_PASSWORD }])).json();
    const login = (await call('POST', '/v1/auth/login', [{ email: 'h@example.com', password: GOOD_PASSWORD }])).json();
    const access = login.tokens.accessToken;
    let res = await call('POST', '/v1/auth/passkeys/options', [{ password: 'wrong wrong wrong' }, access]);
    assert.equal(res.statusCode, 401);
    res = await call('POST', '/v1/auth/passkeys/options', [{ password: GOOD_PASSWORD }, access]);
    assert.equal(res.statusCode, 200);
    const { options } = res.json();
    const auth = new FakeAuthenticator();
    res = await call('POST', '/v1/auth/passkeys', [{ name: 'Phone', credential: { id: 'not base64url!', response: { clientDataJSON: 'AAAA' } } }, access]);
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error.code, 'VALIDATION_FAILED');
    res = await call('POST', '/v1/auth/passkeys', [{ name: 'Phone', credential: { id: 'AAAA', response: { clientDataJSON: 'AAAA' } } }, access]);
    assert.equal(res.statusCode, 400, 'attestationObject missing');
    assert.equal(res.json().error.code, 'INVALID_ARGUMENT');
    res = await call('POST', '/v1/auth/passkeys', [{ name: 'Phone', credential: auth.create(options.challenge) }, access]);
    assert.equal(res.statusCode, 201);
    const { passkey } = res.json();
    assert.equal(passkey.name, 'Phone');
    assert.equal(passkey.alg, 'ES256');
    assert.equal(passkey.credentialId, auth.id);
    assert.deepEqual(passkey.transports, ['internal', 'hybrid']);
    assert.equal(passkey.signCount, 0);
    assert.equal(passkey.lastUsedAt, null);
    res = await call('GET', `/v1/users/${user.id}`);
    assert.equal(res.json().user.passkeys, 1);
    res = await call('GET', `/v1/users/${user.id}/passkeys`);
    assert.deepEqual(res.json().items.map((/** @type {any} */ p) => p.id), [passkey.id]);
    // passwordless sign-in
    res = await call('POST', '/v1/auth/login/passkey/options', [{}]);
    assert.equal(res.statusCode, 200);
    const signin = res.json().options;
    assert.equal(signin.userVerification, 'required');
    res = await call('POST', '/v1/auth/login/passkey', [{ credential: auth.get(signin.challenge, { userHandle: Buffer.from(user.id).toString('base64url') }) }]);
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().user.id, user.id);
    assert.equal(res.json().tokens.tokenType, 'Bearer');
    res = await call('POST', '/v1/auth/login/passkey', [{ credential: auth.get(signin.challenge) }]);
    assert.equal(res.statusCode, 400);
    assert.deepEqual(res.json().error.details, { reason: 'challenge' }, 'challenge spent');
    const metrics = await call('GET', '/metrics');
    assert.match(metrics.body, /auth_passkeys 1/);
    res = await call('DELETE', `/v1/users/${user.id}/passkeys/${passkey.id}`);
    assert.equal(res.statusCode, 204);
    res = await call('GET', `/v1/users/${user.id}/passkeys`);
    assert.deepEqual(res.json(), { items: [], nextCursor: null });
  } finally {
    await app.close();
  }
});
