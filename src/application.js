import { Config } from './config.js';
import { AuditClient, AuditOutbox } from '@atc-web/atc-service-core/audit';
import { EventPublisher } from '@atc-web/atc-service-core/events';
import { readServiceVersion } from '@atc-web/atc-service-core/fastify';
import { Lifecycle } from '@atc-web/atc-service-core/lifecycle';
import { AuditEvents } from './domain/audit-events.js';
import { JwtSigner } from './crypto/jwt.js';
import { PasswordHasher } from './crypto/password.js';
import { Database } from './db.js';
import { AuthService } from './domain/auth-service.js';
import { BreachCheck } from './domain/breach-check.js';
import { MfaStore } from './store/mfa-store.js';
import { PasskeyStore } from './store/passkey-store.js';
import { SecretBox } from '@atc-web/atc-service-core/secrets';
import { MailQueue } from './domain/mail-queue.js';
import { NotifyMailer } from './domain/mailer.js';
import { PasswordPolicy } from './domain/password-policy.js';
import { AuthApi } from './http/auth-api.js';
import { Maintenance } from './maintenance.js';
import { ActionTokenStore } from './store/action-token-store.js';
import { EventStore } from './store/event-store.js';
import { GuardStore } from './store/guard-store.js';
import { MailStore } from './store/mail-store.js';
import { SessionStore } from './store/session-store.js';
import { UserStore } from './store/user-store.js';

/**
 * Composition root: wires configuration, storage, crypto, domain, HTTP and maintenance,
 * and owns the process lifecycle.
 */
export class Application {
  /** @param {Config} config */
  constructor(config) {
    this.config = config;
    this.version = readServiceVersion(import.meta.url);
    this.db = new Database(config.dbPath, { backupDir: config.dbBackupDir });
    this.users = new UserStore(this.db);
    this.sessions = new SessionStore(this.db);
    this.tokens = new ActionTokenStore(this.db);
    const outbox = new AuditOutbox(this.db, { table: 'outbox', retentionMs: config.auditOutboxRetentionDays * 86_400_000 });
    this.events = new EventStore(this.db, outbox, config.audit ? AuditEvents.fromSecurityEvent : null);
    this.guard = new GuardStore(this.db);
    // Outbox mode, not buffered: a security event must survive a crash between the business
    // mutation that caused it and the network call that reports it — see EventStore.record and
    // docs/READINESS.md's Persistence section. Without AUDIT_URL no outbox row is written at all.
    this.audit = new AuditClient({ target: config.audit, outbox });
    this.publisher = new EventPublisher({ source: 'atc-auth', target: config.webhookOut });
    this.jwt = JwtSigner.fromFiles({
      privateKeyPath: config.jwtPrivateKeyPath,
      previousPublicKeyPath: config.jwtPreviousPublicKeyPath,
      issuer: config.jwtIssuer,
      audience: config.jwtAudience,
      ttlSec: config.accessTokenTtlSec,
    });
    this.mailer = new NotifyMailer({ baseUrl: config.notifyUrl, apiKey: config.notifyApiKey, appName: config.appName, locale: config.emailLocale, timeoutMs: config.notifyTimeoutMs });
    /** @type {import('fastify').FastifyInstance|null} */
    this.app = null;
    /** @type {MailQueue|null} */
    this.mails = null;
    /** @type {Maintenance|null} */
    this.maintenance = null;
    /** @type {(reason: string) => Promise<void>} */
    this.shutdown = async () => {};
  }

  /** Build from `process.env`; exits with a readable message on bad configuration. */
  static fromEnv() {
    try {
      return new Application(Config.fromEnv());
    } catch (err) {
      if (err instanceof Error && err.name === 'ConfigError') {
        console.error(`configuration error: ${err.message}`);
        process.exit(1);
      }
      throw err;
    }
  }

  async start() {
    const { config } = this;
    await this.jwt.init();
    const mfa = new MfaStore(this.db);
    const passkeys = new PasskeyStore(this.db);
    const mails = new MailQueue({
      db: this.db, mails: new MailStore(this.db), users: this.users, tokens: this.tokens, events: this.events, mailer: this.mailer, log: /** @type {any} */ (console),
      options: {
        verifyTtlMs: config.verifyTokenTtlMin * 60_000,
        resetTtlMs: config.resetTokenTtlMin * 60_000,
        resendCooldownMs: config.resendCooldownSec * 1000,
        verifyUrlTemplate: config.verifyUrlTemplate,
        resetUrlTemplate: config.resetUrlTemplate,
        changeEmailUrlTemplate: config.changeEmailUrlTemplate,
      },
    });
    this.mails = mails;
    const service = new AuthService({
      db: this.db, users: this.users, sessions: this.sessions, tokens: this.tokens, events: this.events, guard: this.guard, publisher: this.publisher,
      mfa, passkeys, mfaBox: config.mfaSecretsKey ? new SecretBox(config.mfaSecretsKey) : null,
      breach: config.passwordBreachCheck ? new BreachCheck({ url: config.passwordBreachUrl, timeoutMs: config.passwordBreachTimeoutMs, log: { warn: (o, m) => this.app?.log.warn(o, m) } }) : null,
      hasher: new PasswordHasher({ logN: config.scryptLogN }),
      policy: new PasswordPolicy({ minLength: config.passwordMinLength }),
      jwt: this.jwt, mailer: this.mailer, mails, log: /** @type {any} */ (console),
      options: {
        refreshTtlMs: config.refreshTokenTtlDays * 86_400_000,
        verifyTtlMs: config.verifyTokenTtlMin * 60_000,
        loginMaxFailures: config.loginMaxFailures,
        loginMaxFailuresTotal: config.loginMaxFailuresTotal,
        maxSessions: config.maxSessions,
        newDeviceEmail: config.newDeviceEmail,
        lockoutMs: config.loginLockoutMin * 60_000,
        loginRequiresVerifiedEmail: config.loginRequiresVerifiedEmail,
        verifyUrlTemplate: config.verifyUrlTemplate,
        passwordHistory: config.passwordHistory,
        mfaChallengeTtlMs: config.mfaChallengeTtlSec * 1000,
        mfaIssuer: config.appName,
        mfaRememberMs: config.mfaRememberDays * 86_400_000,
        sessionSliding: config.sessionSliding,
        sessionMaxLifetimeMs: config.sessionMaxLifetimeMs,
        rpId: config.rpId,
        rpOrigins: config.rpOrigins,
        passkeyPasswordless: config.passkeyPasswordless,
        passkeyChallengeTtlMs: config.passkeyChallengeTtlSec * 1000,
      },
    });
    const api = new AuthApi({ config, service, jwt: this.jwt, db: this.db, mailer: this.mailer, users: this.users, sessions: this.sessions, events: this.events, publisher: this.publisher, version: this.version, audit: this.audit });
    const app = await api.build();
    this.app = app;
    service.log = app.log.child({ component: 'atc-auth' });
    mails.log = app.log.child({ component: 'mail-queue' });
    this.maintenance = new Maintenance({ sessions: this.sessions, tokens: this.tokens, events: this.events, guard: this.guard, mfa, passkeys, log: app.log.child({ component: 'maintenance' }), options: { eventRetentionDays: config.eventRetentionDays } });
    // Order and budget: core README "Shutdown order"; forceExitMs is derived in Config, kill_timeout in ecosystem.config.cjs exceeds it.
    const { shutdown } = Lifecycle.install({
      forceExitMs: config.forceExitMs,
      log: app.log,
      steps: [
        () => this.maintenance?.stop(),
        // Stopped before the server and awaited after it, so a mail in flight shares the request budget; queued ones stay in the database.
        () => mails.stop(),
        () => this.app?.close(),
        () => mails.close(),
        () => this.publisher.close(),
        async () => { const left = await this.audit.drain({ timeoutMs: config.auditDrainMs }); if (left.pending) app.log.warn(left, 'audit backlog not delivered within AUDIT_DRAIN_MS; it stays in the outbox for the next start'); },
        () => this.audit.close(),
        () => this.db.close(),
      ],
    });
    this.shutdown = shutdown;
    this.audit.logger = app.log;
    this.publisher.logger = app.log;
    this.audit.start();
    await app.listen({ port: config.port, host: config.host });
    app.log.info({ tls: config.tls !== null, kid: this.jwt.kid, issuer: config.jwtIssuer }, config.tls ? 'serving HTTPS' : 'serving plain HTTP, terminate TLS at a reverse proxy');
    this.maintenance.start();
    mails.start();
    if (process.send) process.send('ready'); // PM2 wait_ready
  }

}
