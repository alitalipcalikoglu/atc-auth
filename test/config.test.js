import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Config, ConfigError } from '../src/config.js';
import { fullEnv, testConfig } from './helpers.js';

test('defaults apply and required values are enforced', () => {
  const c = testConfig();
  assert.equal(c.port, 3002);
  assert.equal(c.accessTokenTtlSec, 900);
  assert.equal(c.emailLocale, 'tr');
  assert.equal(c.notifyUrl, 'http://127.0.0.1:1', 'trailing slash stripped');
  assert.deepEqual(c.apiKeys.map((k) => k.id), ['test', 'other', 'reader', 'admin']);
  assert.deepEqual(c.apiKeys.map((k) => [k.role, k.scopes]), [['readwrite', ['proxy']], ['readwrite', null], ['read', null], ['admin', ['proxy']]], 'a key with no role (the "other" key) defaults to readwrite, same access as before Stage 4');
  assert.equal(c.mfaRememberDays, 30);
  assert.equal(c.sessionSliding, false);
  assert.equal(c.sessionMaxLifetimeMs, 90 * 86_400_000);
  assert.equal(c.rpId, null);
  assert.deepEqual(c.rpOrigins, []);
  assert.equal(c.passkeyPasswordless, false);
  for (const missing of ['AUTH_API_KEYS', 'JWT_PRIVATE_KEY_PATH', 'JWT_ISSUER', 'JWT_AUDIENCE', 'NOTIFY_URL', 'NOTIFY_API_KEY', 'APP_NAME', 'VERIFY_URL_TEMPLATE', 'RESET_URL_TEMPLATE']) {
    assert.throws(() => Config.fromEnv({ ...fullEnv(), [missing]: '' }), ConfigError, missing);
  }
});

test('rejects malformed values', () => {
  const bad = [
    { AUTH_API_KEYS: 'a:short' }, { JWT_ISSUER: 'auth.local' }, { NOTIFY_URL: 'ftp://x' }, { NOTIFY_API_KEY: 'short' },
    { EMAIL_LOCALE: 'de' }, { VERIFY_URL_TEMPLATE: 'https://x/verify' }, { RESET_URL_TEMPLATE: 'http://x/reset?t={token}' },
    { ACCESS_TOKEN_TTL_SEC: '10' }, { SCRYPT_LOG_N: '12' }, { TLS_CERT_PATH: '/c.pem' }, { PASSWORD_MIN_LENGTH: '4' },
  ];
  for (const o of bad) assert.throws(() => Config.fromEnv({ ...fullEnv(), ...o }), ConfigError, JSON.stringify(o));
});

test('Config: WEBHOOK_OUT_URL and WEBHOOK_OUT_API_KEY come together', () => {
  assert.equal(testConfig().webhookOut, null);
  assert.equal(testConfig({ WEBHOOK_OUT_URL: 'http://h:3009/', WEBHOOK_OUT_API_KEY: 'k' }).webhookOut?.url, 'http://h:3009');
  assert.throws(() => testConfig({ WEBHOOK_OUT_URL: 'http://h' }), ConfigError);
  assert.throws(() => testConfig({ WEBHOOK_OUT_URL: 'http://h:3009', WEBHOOK_OUT_API_KEY: 'k', ALLOW_INSECURE_URLS: '', NOTIFY_URL: 'https://notify.test' }), /WEBHOOK_OUT_URL.*ALLOW_INSECURE_URLS/);
});

test('contract: outbound URLs must be https unless ALLOW_INSECURE_URLS=true; PORT 0 only for tests', () => {
  const base = { ...fullEnv(), ALLOW_INSECURE_URLS: '' };
  assert.throws(() => Config.fromEnv({ ...base, NOTIFY_URL: 'http://notify.internal:3001' }), (e) => e instanceof ConfigError && /ALLOW_INSECURE_URLS/.test(e.message));
  assert.equal(Config.fromEnv({ ...base, NOTIFY_URL: 'https://notify.internal:3001/' }).notifyUrl, 'https://notify.internal:3001');
  assert.throws(() => Config.fromEnv({ ...base, NOTIFY_URL: 'https://notify.internal', PASSWORD_BREACH_URL: 'http://hibp.local' }), /ALLOW_INSECURE_URLS/);
  assert.throws(() => Config.fromEnv({ ...fullEnv(), PORT: '0' }), /ALLOW_EPHEMERAL_PORT/);
  assert.equal(Config.fromEnv({ ...fullEnv(), PORT: '0', ALLOW_EPHEMERAL_PORT: 'true' }).port, 0);
  assert.throws(() => Config.fromEnv({ ...fullEnv(), AUTH_API_KEYS: `x:${'a'.repeat(64)}:owner` }), /must be one of/);
});

test('passkey relying party: RP_ID and RP_ORIGINS together, https origins on the RP_ID domain, http only when insecure URLs are allowed', () => {
  const ok = testConfig({ RP_ID: 'example.com', RP_ORIGINS: 'https://example.com, https://app.example.com:8443' });
  assert.equal(ok.rpId, 'example.com');
  assert.deepEqual(ok.rpOrigins, ['https://example.com', 'https://app.example.com:8443']);
  assert.throws(() => testConfig({ RP_ID: 'example.com' }), /RP_ID and RP_ORIGINS must be set together/);
  assert.throws(() => testConfig({ RP_ORIGINS: 'https://example.com' }), /RP_ID and RP_ORIGINS must be set together/);
  assert.throws(() => testConfig({ RP_ID: 'Example.com', RP_ORIGINS: 'https://example.com' }), /lower-case hostname/);
  assert.throws(() => testConfig({ RP_ID: 'example.com', RP_ORIGINS: 'https://example.com/app' }), /bare origin/);
  assert.throws(() => testConfig({ RP_ID: 'example.com', RP_ORIGINS: 'https://other.net' }), /is not on RP_ID/);
  assert.throws(() => testConfig({ RP_ID: 'example.com', RP_ORIGINS: 'https://notexample.com' }), /is not on RP_ID/);
  assert.throws(() => testConfig({ RP_ID: 'example.com', RP_ORIGINS: 'http://example.com', ALLOW_INSECURE_URLS: '', NOTIFY_URL: 'https://notify.test' }), /must be https/);
  assert.equal(testConfig({ RP_ID: 'localhost', RP_ORIGINS: 'http://localhost:5173' }).rpOrigins[0], 'http://localhost:5173', 'ALLOW_INSECURE_URLS is on in the test env');
  assert.throws(() => testConfig({ SESSION_MAX_LIFETIME: '10d', REFRESH_TOKEN_TTL_DAYS: '30' }), /SESSION_MAX_LIFETIME must be at least REFRESH_TOKEN_TTL_DAYS/);
  assert.equal(testConfig({ SESSION_SLIDING: 'true', SESSION_MAX_LIFETIME: '180d' }).sessionMaxLifetimeMs, 180 * 86_400_000);
  assert.equal(testConfig({ MFA_REMEMBER_DAYS: '0' }).mfaRememberDays, 0);
});
