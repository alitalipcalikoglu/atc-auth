import { ApiKeyAuth as CoreApiKeyAuth } from '@atc-web/atc-service-core/auth';
import { ConfigError, EnvReader, parseApiKeys, parseAudit, parseTrustedProxies } from '@atc-web/atc-service-core/config';
import { EventPublisher } from './events/event-publisher.js';

/** @typedef {import('./types.js').ApiKey} ApiKey */

export { ConfigError };

/** Validated service configuration. Build with {@link Config.fromEnv}. */
export class Config {
  static MIN_SECRET_LENGTH = 32;
  /** Room for the close calls (server, publisher, database) after the longest operation and the audit drain. */
  static SHUTDOWN_MARGIN_MS = 5_000;

  /** @param {import('./types.js').ConfigValues} v */
  constructor(v) {
    this.port = v.port;
    this.host = v.host;
    this.logLevel = v.logLevel;
    this.trustedProxies = v.trustedProxies;
    this.tls = v.tls;
    this.audit = v.audit;
    this.webhookOut = v.webhookOut;
    this.bodyLimit = v.bodyLimit;
    this.dbPath = v.dbPath;
    this.dbBackupDir = v.dbBackupDir;
    this.apiKeys = v.apiKeys;
    this.rateLimitMax = v.rateLimitMax;
    this.jwtPrivateKeyPath = v.jwtPrivateKeyPath;
    this.jwtPreviousPublicKeyPath = v.jwtPreviousPublicKeyPath;
    this.jwtIssuer = v.jwtIssuer;
    this.jwtAudience = v.jwtAudience;
    this.accessTokenTtlSec = v.accessTokenTtlSec;
    this.refreshTokenTtlDays = v.refreshTokenTtlDays;
    this.verifyTokenTtlMin = v.verifyTokenTtlMin;
    this.resetTokenTtlMin = v.resetTokenTtlMin;
    this.passwordMinLength = v.passwordMinLength;
    this.scryptLogN = v.scryptLogN;
    this.loginMaxFailures = v.loginMaxFailures;
    this.loginMaxFailuresTotal = v.loginMaxFailuresTotal;
    this.maxSessions = v.maxSessions;
    this.newDeviceEmail = v.newDeviceEmail;
    this.loginLockoutMin = v.loginLockoutMin;
    this.loginRequiresVerifiedEmail = v.loginRequiresVerifiedEmail;
    this.resendCooldownSec = v.resendCooldownSec;
    this.notifyUrl = v.notifyUrl;
    this.notifyApiKey = v.notifyApiKey;
    this.notifyTimeoutMs = v.notifyTimeoutMs;
    this.auditDrainMs = v.auditDrainMs;
    this.appName = v.appName;
    this.emailLocale = v.emailLocale;
    this.verifyUrlTemplate = v.verifyUrlTemplate;
    this.resetUrlTemplate = v.resetUrlTemplate;
    this.changeEmailUrlTemplate = v.changeEmailUrlTemplate;
    this.eventRetentionDays = v.eventRetentionDays;
    this.auditOutboxRetentionDays = v.auditOutboxRetentionDays;
    this.mfaSecretsKey = v.mfaSecretsKey;
    this.mfaChallengeTtlSec = v.mfaChallengeTtlSec;
    this.passwordHistory = v.passwordHistory;
    this.passwordBreachCheck = v.passwordBreachCheck;
    this.passwordBreachUrl = v.passwordBreachUrl;
    this.passwordBreachTimeoutMs = v.passwordBreachTimeoutMs;
    this.mfaRememberDays = v.mfaRememberDays;
    this.sessionSliding = v.sessionSliding;
    this.sessionMaxLifetimeMs = v.sessionMaxLifetimeMs;
    this.rpId = v.rpId;
    this.rpOrigins = v.rpOrigins;
    this.passkeyPasswordless = v.passkeyPasswordless;
    this.passkeyChallengeTtlSec = v.passkeyChallengeTtlSec;
    Object.freeze(this);
  }

  /**
   * Force-exit budget of a graceful shutdown: the longest in-flight request (a sign-up that mails
   * through atc-notify and checks the password against the breach list) plus the audit drain budget
   * plus a margin for the close calls. PM2's `kill_timeout` in `ecosystem.config.cjs` must exceed it.
   */
  get forceExitMs() {
    return this.notifyTimeoutMs + this.passwordBreachTimeoutMs + this.auditDrainMs + Config.SHUTDOWN_MARGIN_MS;
  }

  /**
   * @param {NodeJS.ProcessEnv} [env]
   * @returns {Config}
   */
  static fromEnv(env = process.env) {
    const r = new EnvReader(env);

    const certPath = r.optional('TLS_CERT_PATH');
    const keyPath = r.optional('TLS_KEY_PATH');
    if (Boolean(certPath) !== Boolean(keyPath)) throw new ConfigError('TLS_CERT_PATH and TLS_KEY_PATH must be set together');

    const jwtIssuer = r.required('JWT_ISSUER');
    if (!/^https?:\/\/[^\s]+$/.test(jwtIssuer)) throw new ConfigError('JWT_ISSUER must be an absolute http(s) URL');

    // https only; http needs ALLOW_INSECURE_URLS=true (a local install), see EnvReader#url.
    const notifyUrl = r.url('NOTIFY_URL', { required: true });
    const notifyApiKey = r.required('NOTIFY_API_KEY');
    if (notifyApiKey.length < Config.MIN_SECRET_LENGTH) throw new ConfigError(`NOTIFY_API_KEY must be at least ${Config.MIN_SECRET_LENGTH} characters`);

    const emailLocale = r.optional('EMAIL_LOCALE') || 'tr';
    if (emailLocale !== 'tr' && emailLocale !== 'en') throw new ConfigError('EMAIL_LOCALE must be tr or en');

    const refreshTokenTtlDays = r.integer('REFRESH_TOKEN_TTL_DAYS', 30, { min: 1, max: 365 });
    const sessionMaxLifetimeMs = r.duration('SESSION_MAX_LIFETIME', 90 * 86_400_000, { min: 3_600_000, max: 730 * 86_400_000 });
    if (sessionMaxLifetimeMs < refreshTokenTtlDays * 86_400_000) throw new ConfigError('SESSION_MAX_LIFETIME must be at least REFRESH_TOKEN_TTL_DAYS');
    const { rpId, rpOrigins } = Config.#relyingParty(r);

    return new Config({
      port: r.port('PORT', 3002),
      host: r.optional('HOST') || '0.0.0.0',
      logLevel: r.optional('LOG_LEVEL') || 'info',
      trustedProxies: parseTrustedProxies(r),
      tls: certPath ? { certPath, keyPath } : null,
      audit: parseAudit(r),
      webhookOut: EventPublisher.parseEnv(r, ConfigError),
      bodyLimit: r.integer('BODY_LIMIT', 16_384, { min: 1_024 }),
      dbPath: r.optional('DB_PATH') || './data/auth.db',
      dbBackupDir: r.optional('DB_BACKUP_DIR') || undefined,
      apiKeys: Config.#parseApiKeys(r.required('AUTH_API_KEYS')),
      rateLimitMax: r.integer('RATE_LIMIT_MAX', 600, { min: 1 }),
      jwtPrivateKeyPath: r.required('JWT_PRIVATE_KEY_PATH'),
      jwtPreviousPublicKeyPath: r.optional('JWT_PREVIOUS_PUBLIC_KEY_PATH') || null,
      jwtIssuer,
      jwtAudience: r.required('JWT_AUDIENCE'),
      accessTokenTtlSec: r.integer('ACCESS_TOKEN_TTL_SEC', 900, { min: 60, max: 86_400 }),
      refreshTokenTtlDays,
      verifyTokenTtlMin: r.integer('VERIFY_TOKEN_TTL_MIN', 1_440, { min: 5 }),
      resetTokenTtlMin: r.integer('RESET_TOKEN_TTL_MIN', 60, { min: 5, max: 1_440 }),
      passwordMinLength: r.integer('PASSWORD_MIN_LENGTH', 10, { min: 8, max: 128 }),
      scryptLogN: r.integer('SCRYPT_LOG_N', 15, { min: 14, max: 20 }),
      loginMaxFailures: r.integer('LOGIN_MAX_FAILURES', 10, { min: 3, max: 100 }),
      loginMaxFailuresTotal: r.integer('LOGIN_MAX_FAILURES_TOTAL', 50, { min: 3, max: 10_000 }),
      maxSessions: r.integer('MAX_SESSIONS', 10, { min: 0, max: 1_000 }),
      newDeviceEmail: r.boolean('NEW_DEVICE_EMAIL', true),
      loginLockoutMin: r.integer('LOGIN_LOCKOUT_MIN', 15, { min: 1 }),
      loginRequiresVerifiedEmail: r.boolean('LOGIN_REQUIRES_VERIFIED_EMAIL', false),
      resendCooldownSec: r.integer('RESEND_COOLDOWN_SEC', 60, { min: 0, max: 3_600 }),
      notifyUrl,
      notifyApiKey,
      notifyTimeoutMs: r.integer('NOTIFY_TIMEOUT_MS', 5_000, { min: 500, max: 60_000 }),
      auditDrainMs: r.duration('AUDIT_DRAIN_MS', 5_000, { min: 0, max: 60_000 }),
      appName: r.required('APP_NAME'),
      emailLocale,
      verifyUrlTemplate: Config.#urlTemplate(r.required('VERIFY_URL_TEMPLATE'), 'VERIFY_URL_TEMPLATE'),
      changeEmailUrlTemplate: Config.#urlTemplate(r.optional('CHANGE_EMAIL_URL_TEMPLATE') || r.required('VERIFY_URL_TEMPLATE'), 'CHANGE_EMAIL_URL_TEMPLATE'),
      resetUrlTemplate: Config.#urlTemplate(r.required('RESET_URL_TEMPLATE'), 'RESET_URL_TEMPLATE'),
      eventRetentionDays: r.integer('EVENT_RETENTION_DAYS', 90, { min: 1 }),
      auditOutboxRetentionDays: r.integer('AUDIT_OUTBOX_RETENTION_DAYS', 7, { min: 1 }),
      mfaSecretsKey: Config.#hexKey(r.optional('MFA_SECRETS_KEY'), 'MFA_SECRETS_KEY'),
      mfaChallengeTtlSec: r.integer('MFA_CHALLENGE_TTL_SEC', 300, { min: 30, max: 1_800 }),
      passwordHistory: r.integer('PASSWORD_HISTORY', 5, { min: 0, max: 24 }),
      passwordBreachCheck: r.boolean('PASSWORD_BREACH_CHECK', false),
      passwordBreachUrl: Config.#origin(r.url('PASSWORD_BREACH_URL') || 'https://api.pwnedpasswords.com', 'PASSWORD_BREACH_URL'),
      passwordBreachTimeoutMs: r.integer('PASSWORD_BREACH_TIMEOUT_MS', 2_000, { min: 200, max: 10_000 }),
      mfaRememberDays: r.integer('MFA_REMEMBER_DAYS', 30, { min: 0, max: 365 }),
      sessionSliding: r.boolean('SESSION_SLIDING', false),
      sessionMaxLifetimeMs,
      rpId,
      rpOrigins,
      passkeyPasswordless: r.boolean('PASSKEY_PASSWORDLESS', false),
      passkeyChallengeTtlSec: r.integer('PASSKEY_CHALLENGE_TTL_SEC', 300, { min: 30, max: 1_800 }),
    });
  }

  /**
   * `RP_ID` (a hostname such as `example.com`; browsers only accept a registrable suffix of the
   * page's host) and `RP_ORIGINS` (the page origins, `https://` unless `ALLOW_INSECURE_URLS=true`
   * for a local install). Both or neither; without them the passkey routes answer `503`.
   * @param {EnvReader} r
   * @returns {{ rpId: string|null, rpOrigins: string[] }}
   */
  static #relyingParty(r) {
    const rpId = r.optional('RP_ID');
    const origins = r.list('RP_ORIGINS');
    if (!rpId && origins.length === 0) return { rpId: null, rpOrigins: [] };
    if (!rpId || origins.length === 0) throw new ConfigError('RP_ID and RP_ORIGINS must be set together');
    if (!/^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(rpId)) throw new ConfigError('RP_ID must be a lower-case hostname such as example.com');
    const insecure = r.boolean('ALLOW_INSECURE_URLS', false);
    for (const o of origins) {
      /** @type {URL} */
      let u;
      try { u = new URL(o); } catch { throw new ConfigError(`RP_ORIGINS entry "${o}" is not a URL`); }
      if (u.origin !== o) throw new ConfigError(`RP_ORIGINS entry "${o}" must be a bare origin (scheme, host, optional port)`);
      if (u.protocol !== 'https:' && !(u.protocol === 'http:' && insecure)) throw new ConfigError(`RP_ORIGINS entry "${o}" must be https (http needs ALLOW_INSECURE_URLS=true)`);
      const host = u.hostname.toLowerCase();
      if (host !== rpId && !host.endsWith(`.${rpId}`)) throw new ConfigError(`RP_ORIGINS entry "${o}" is not on RP_ID ${rpId}`);
    }
    return { rpId, rpOrigins: origins };
  }

  /** 32-byte key as 64 hex characters, or null when unset. @param {string} value @param {string} name */
  static #hexKey(value, name) {
    if (!value) return null;
    if (!/^[0-9a-fA-F]{64}$/.test(value)) throw new ConfigError(`${name} must be 64 hex characters (openssl rand -hex 32)`);
    return Buffer.from(value, 'hex');
  }

  /** @param {string} value @param {string} name */
  static #origin(value, name) {
    if (!/^https?:\/\/[^\s/]+$/.test(value.replace(/\/+$/, ''))) throw new ConfigError(`${name} must be an origin like https://api.pwnedpasswords.com`);
    return value.replace(/\/+$/, '');
  }

  /**
   * @param {string} value
   * @param {string} name
   */
  static #urlTemplate(value, name) {
    if (!/^https:\/\/[^\s]+$/.test(value)) throw new ConfigError(`${name} must be an absolute https URL`);
    if (!value.includes('{token}')) throw new ConfigError(`${name} must contain {token}`);
    return value;
  }

  /** Roles a key may hold. Missing role defaults to `readwrite` — every key issued before Stage 4
   * (plain `id:secret`) keeps working exactly as before. */
  /** The platform's one role scheme; `admin` is accepted and may do everything `readwrite` may. */
  static ROLES = [...CoreApiKeyAuth.ROLES];

  /**
   * Parse `id:secret[:role[:proxy]]`. `proxy` is the only valid flag today (a 4th field is a
   * `+`-joined list for consistency with every other service, but this service has exactly one
   * flag) — a key without it is not trusted to set `X-Client-IP`, see `ApiKeyAuth.isProxyTrusted`.
   * @param {string} raw
   * @returns {ApiKey[]}
   */
  static #parseApiKeys(raw) {
    return parseApiKeys(raw, 'AUTH_API_KEYS', {
      roles: Config.ROLES, minSecretLength: Config.MIN_SECRET_LENGTH,
      scopeValidate: (s) => s === 'proxy', scopeNoun: 'flag',
    });
  }
}
