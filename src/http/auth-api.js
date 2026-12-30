import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import rateLimit from '@fastify/rate-limit';
import Fastify from 'fastify';
import { registerInfo, registerOpenApi, registerProbes, registerRequestContext, requestOptions } from '@atc-web/atc-service-core/fastify';
import { Idempotency } from '@atc-web/atc-service-core/idempotency';
import { Cursor, Page } from '@atc-web/atc-service-core/pagination';
import { AuthError } from '../domain/errors.js';
import { ApiKeyAuth } from './api-key-auth.js';
import { Schemas } from './schemas.js';
import { Views } from './views.js';
import { AuditMetrics } from '@atc-web/atc-service-core/audit';

/** @typedef {import('../config.js').Config} Config */
/** @typedef {import('../domain/auth-service.js').AuthService} AuthService */
/** @typedef {import('../domain/auth-service.js').Ctx} Ctx */
/** @typedef {import('fastify').FastifyInstance} FastifyInstance */
/** @typedef {import('fastify').FastifyRequest} FastifyRequest */
/** @typedef {import('fastify').FastifyReply} FastifyReply */

/** Keyset positions behind the opaque cursors of the user and event lists. */
class ListCursors {
  /**
   * @param {Record<string, unknown>} p
   * @returns {p is { at: number, id: string }}
   */
  static isUser(p) {
    return Number.isSafeInteger(p.at) && typeof p.id === 'string' && /^usr_[0-9a-z]{6,12}[0-9a-f]{16}$/.test(p.id);
  }

  /**
   * @param {Record<string, unknown>} p
   * @returns {p is { id: number }}
   */
  static isEvent(p) {
    return Number.isSafeInteger(p.id) && /** @type {number} */ (p.id) > 0;
  }
}

/**
 * HTTP surface. Callers are trusted application backends holding an API key; they forward the
 * end user's address and agent in `X-Client-IP` / `X-Client-User-Agent` for the audit log.
 */
export class AuthApi {
  static READY_CACHE_MS = 30_000;

  /**
   * @param {object} deps
   * @param {Config} deps.config
   * @param {AuthService} deps.service
   * @param {import('../crypto/jwt.js').JwtSigner} deps.jwt
   * @param {import('../db.js').Database} deps.db
   * @param {import('../domain/mailer.js').Mailer} deps.mailer
   * @param {import('../store/user-store.js').UserStore} deps.users
   * @param {import('../store/session-store.js').SessionStore} deps.sessions
   * @param {import('../store/event-store.js').EventStore} deps.events
   * @param {string} deps.version
   * @param {import('@atc-web/atc-service-core/events').EventPublisher} [deps.publisher]
   * @param {Parameters<typeof AuditMetrics.lines>[0]} [deps.audit] Audit forwarding state, for /metrics.
   * @param {import('../types.js').Logger} [deps.logger]
   */
  constructor({ config, service, jwt, db, mailer, users, sessions, events, publisher, version, audit, logger }) {
    this.audit = audit;
    this.publisher = publisher ?? null;
    this.config = config;
    this.service = service;
    this.jwt = jwt;
    this.db = db;
    this.mailer = mailer;
    this.users = users;
    this.sessions = sessions;
    this.events = events;
    this.version = version;
    this.logger = logger;
    this.auth = new ApiKeyAuth(config.apiKeys);
  }

  /** @returns {Promise<FastifyInstance>} */
  async build() {
    const { config } = this;
    const app = Fastify({
      ...(config.tls ? { https: { cert: readFileSync(config.tls.certPath), key: readFileSync(config.tls.keyPath), minVersion: 'TLSv1.2' } } : {}),
      ...requestOptions({ trustedProxies: config.trustedProxies, logger: this.logger, logLevel: config.logLevel, extraRedact: ['req.headers["x-access-token"]'] }),
      bodyLimit: config.bodyLimit,
      ajv: { customOptions: { removeAdditional: false, coerceTypes: false } },
    });
    registerRequestContext(app, { trustedProxies: config.trustedProxies });
    app.decorateRequest('apiKeyId', '');
    app.decorateRequest('apiKeyRole', undefined);
    app.decorateRequest('apiKeyScopes', null);
    app.setErrorHandler(this.#errorHandler);
    // Opt-in per route: only admin create-style routes that answer without secrets (never /v1/auth/*, MFA, tokens).
    Idempotency.register(app, { raw: this.db.raw });
    app.setNotFoundHandler((_request, reply) => {
      reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'route not found' } });
    });
    app.addHook('onSend', async (_request, reply) => {
      if (!reply.hasHeader('cache-control')) reply.header('cache-control', 'no-store');
    });
    this.#registerPublic(app);
    await app.register((api) => this.#registerV1(api), { prefix: '/v1' });
    await app.register((ops) => this.#registerMetrics(ops));
    return app;
  }

  /** @type {FastifyInstance['errorHandler']} */
  #errorHandler = (rawErr, request, reply) => {
    const err = /** @type {import('fastify').FastifyError & { validation?: { instancePath: string, message?: string, params: object }[], details?: Record<string, unknown> }} */ (rawErr);
    if (err instanceof AuthError) {
      const retry = /** @type {{ retryAfterSec?: number }|undefined} */ (err.details)?.retryAfterSec;
      if (retry) reply.header('retry-after', String(retry));
      return reply.code(err.statusCode).send({ error: { code: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) } });
    }
    if (err.validation) {
      return reply.code(400).send({
        error: { code: 'VALIDATION_FAILED', message: err.message, details: err.validation.map((v) => ({ path: v.instancePath, message: v.message, params: v.params })) },
      });
    }
    const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 500;
    if (status >= 500) {
      request.log.error({ err }, 'unhandled error');
      return reply.code(status).send({ error: { code: 'INTERNAL_ERROR', message: 'internal error' } });
    }
    return reply.code(status).send({ error: { code: err.code ?? 'REQUEST_ERROR', message: err.message } });
  };

  /**
   * Audit context: a calling backend holding a `proxy`-flagged key may forward the end user's
   * address via `X-Client-IP`; every other key gets the socket peer address regardless of what it
   * sends in that header (Stage 4 — see `ApiKeyAuth.isProxyTrusted`).
   * @param {FastifyRequest} request
   * @returns {Ctx}
   */
  static ctx(request) {
    const forwarded = request.headers['x-client-ip'];
    const trusted = ApiKeyAuth.isProxyTrusted(request);
    const ip = trusted && typeof forwarded === 'string' && isIP(forwarded.trim()) ? forwarded.trim() : request.ip;
    const ua = request.headers['x-client-user-agent'] ?? request.headers['user-agent'];
    return { ip: ip || null, userAgent: typeof ua === 'string' ? ua.slice(0, 512) : null };
  }

  /** @param {FastifyInstance} app */
  #registerPublic(app) {
    registerProbes(app, async () => {
      this.db.ping();
      await this.mailer.verify();
    }, { cacheMs: AuthApi.READY_CACHE_MS });
    registerOpenApi(app, new URL('../../openapi.yaml', import.meta.url));
    registerInfo(app, {
      service: 'atc-auth',
      version: this.version,
      capabilities: ['jwks', 'email-verification', 'password-reset', 'refresh-tokens', 'mfa-totp', 'password-history', 'user-search', 'force-password-change', 'mfa-remember-device', 'sliding-sessions', 'passkeys'],
      schemaVersion: this.db.schemaVersion,
    });
    app.get('/.well-known/jwks.json', { logLevel: 'warn' }, async (_request, reply) => {
      reply.header('cache-control', 'public, max-age=300');
      return this.jwt.jwks();
    });
  }

  /** @param {FastifyInstance} api */
  async #registerV1(api) {
    // The limiter runs before authentication so refused keys count too: a valid key is bucketed by
    // its id (resolved here the same constant-time way the hook does), anything else by address.
    await api.register(rateLimit, {
      max: this.config.rateLimitMax,
      timeWindow: '1 minute',
      keyGenerator: (request) => {
        const header = request.headers.authorization ?? '';
        const secret = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
        return (secret && this.auth.identify(secret)) || `ip:${request.ip}`;
      },
      errorResponseBuilder: (_request, context) => Object.assign(new Error(`rate limit exceeded, retry in ${context.after}`), { statusCode: 429, code: 'RATE_LIMITED' }),
    });
    // The limiter attaches itself per route (an `onRoute` hook), and route-level hooks run after
    // instance-level ones; the key check is attached the same way, after it, so a refused key has
    // already been counted by the time it is answered with 401.
    api.addHook('onRoute', (route) => {
      const own = route.onRequest;
      route.onRequest = [...(Array.isArray(own) ? own : own ? [own] : []), this.auth.hook];
    });
    const s = this.service;
    const ctx = AuthApi.ctx;

    // ---- users (administration by the calling backend)
    api.post('/users', { config: { idempotent: true }, schema: { body: Schemas.register }, preValidation: ApiKeyAuth.require('write') }, async (request, reply) => {
      const body = /** @type {{ email: string, password: string, name?: string|null }} */ (request.body);
      const { user, verificationEmailSent } = await s.register(body, ctx(request));
      reply.header('location', `/v1/users/${user.id}`);
      return reply.code(201).send({ user: Views.user(user), verificationEmailSent });
    });

    api.get('/users', { schema: { querystring: Schemas.listUsersQuery } }, async (request) => {
      const q = /** @type {{ email?: string, q?: string, limit?: string, cursor?: string }} */ (request.query);
      if (q.email) {
        const u = this.users.byEmail(q.email);
        return { items: u ? [Views.user(u)] : [], nextCursor: null };
      }
      const limit = q.limit ? Number(q.limit) : 20;
      const at = q.cursor ? Cursor.decode(q.cursor, ListCursors.isUser) : undefined;
      const page = { limit: limit + 1, before: at ? { createdAt: at.at, id: at.id } : undefined };
      const rows = q.q ? this.users.search(q.q, page) : this.users.list(page);
      const { items, nextCursor } = Page.of(rows, limit, (last) => ({ at: last.created_at, id: last.id }));
      return { items: items.map(Views.user), nextCursor };
    });

    api.get('/users/:id', { schema: { params: Schemas.idParams } }, async (request) => {
      const u = this.users.byId(/** @type {{ id: string }} */ (request.params).id);
      if (!u) throw new AuthError('USER_NOT_FOUND', 'user not found');
      return { user: Views.user(u) };
    });

    api.patch('/users/:id', { schema: { params: Schemas.idParams, body: Schemas.patchUser }, preValidation: ApiKeyAuth.require('write') }, async (request) => {
      const { id } = /** @type {{ id: string }} */ (request.params);
      const body = /** @type {{ email?: string, name?: string|null, status?: 'active'|'disabled', mustChangePassword?: boolean, password?: string }} */ (request.body);
      // Each of these can hand the account to someone else; the rest of the patch is routine.
      if ((body.mustChangePassword !== undefined || body.password !== undefined || body.email !== undefined) && !ApiKeyAuth.hasRole(request, 'admin')) throw new AuthError('FORBIDDEN', 'email, mustChangePassword and password need an API key with the "admin" role');
      return { user: Views.user(await s.adminPatch(id, body, ctx(request))) };
    });

    api.post('/users/:id/unlock', { config: { idempotent: true }, schema: { params: Schemas.idParams }, preValidation: ApiKeyAuth.require('admin') }, async (request) => ({
      user: Views.user(s.adminUnlock(/** @type {{ id: string }} */ (request.params).id, ctx(request))),
    }));

    api.get('/users/:id/export', { schema: { params: Schemas.idParams } }, async (request) => s.exportUser(/** @type {{ id: string }} */ (request.params).id));

    // Neither can be undone, so a key that serves end users (a gateway's, a backend's) is not enough for them.
    api.post('/users/:id/anonymize', { config: { idempotent: true }, schema: { params: Schemas.idParams }, preValidation: ApiKeyAuth.require('admin') }, async (request, reply) => {
      await s.anonymize(/** @type {{ id: string }} */ (request.params).id, ctx(request));
      return reply.code(204).send();
    });

    api.delete('/users/:id', { schema: { params: Schemas.idParams }, preValidation: ApiKeyAuth.require('admin') }, async (request, reply) => {
      s.deleteUser(/** @type {{ id: string }} */ (request.params).id, ctx(request));
      return reply.code(204).send();
    });

    api.get('/users/:id/sessions', { schema: { params: Schemas.idParams } }, async (request) => ({
      items: s.listSessions(/** @type {{ id: string }} */ (request.params).id).map(Views.session),
      nextCursor: null,
    }));

    api.delete('/users/:id/sessions', { schema: { params: Schemas.idParams }, preValidation: ApiKeyAuth.require('write') }, async (request) => ({
      revoked: s.revokeAllSessions(/** @type {{ id: string }} */ (request.params).id, ctx(request)),
    }));

    api.delete('/users/:id/sessions/:sid', { schema: { params: Schemas.idSidParams }, preValidation: ApiKeyAuth.require('write') }, async (request, reply) => {
      const { id, sid } = /** @type {{ id: string, sid: string }} */ (request.params);
      s.revokeSession(id, sid, ctx(request));
      return reply.code(204).send();
    });

    // ---- remembered devices and passkeys of a user (administration, or the user's own through the backend)
    api.get('/users/:id/devices', { schema: { params: Schemas.idParams } }, async (request) => ({
      items: s.listDevices(/** @type {{ id: string }} */ (request.params).id).map(Views.device),
      nextCursor: null,
    }));

    api.delete('/users/:id/devices', { schema: { params: Schemas.idParams }, preValidation: ApiKeyAuth.require('write') }, async (request) => ({
      forgotten: s.forgetAllDevices(/** @type {{ id: string }} */ (request.params).id, ctx(request)),
    }));

    api.delete('/users/:id/devices/:did', { schema: { params: Schemas.idDeviceParams }, preValidation: ApiKeyAuth.require('write') }, async (request, reply) => {
      const { id, did } = /** @type {{ id: string, did: string }} */ (request.params);
      s.forgetDevice(id, did, ctx(request));
      return reply.code(204).send();
    });

    api.get('/users/:id/passkeys', { schema: { params: Schemas.idParams } }, async (request) => ({
      items: s.listPasskeys(/** @type {{ id: string }} */ (request.params).id).map(Views.passkey),
      nextCursor: null,
    }));

    api.delete('/users/:id/passkeys/:pkid', { schema: { params: Schemas.idPasskeyParams }, preValidation: ApiKeyAuth.require('write') }, async (request, reply) => {
      const { id, pkid } = /** @type {{ id: string, pkid: string }} */ (request.params);
      await s.removePasskey(id, pkid, ctx(request));
      return reply.code(204).send();
    });

    api.get('/users/:id/events', { schema: { params: Schemas.idParams, querystring: Schemas.listEventsQuery } }, async (request) => {
      const { id } = /** @type {{ id: string }} */ (request.params);
      const q = /** @type {{ limit?: string, cursor?: string }} */ (request.query);
      if (!this.users.byId(id)) throw new AuthError('USER_NOT_FOUND', 'user not found');
      const limit = q.limit ? Number(q.limit) : 50;
      const beforeId = q.cursor ? Cursor.decode(q.cursor, ListCursors.isEvent).id : undefined;
      const rows = this.events.forUser(id, { limit: limit + 1, beforeId });
      const { items, nextCursor } = Page.of(rows, limit, (last) => ({ id: last.id }));
      return { items: items.map(Views.event), nextCursor };
    });

    // ---- authentication flows
    api.post('/auth/login', { schema: { body: Schemas.login } }, async (request) => Views.signIn(await s.login(/** @type {any} */ (request.body), ctx(request))));

    api.post('/auth/login/mfa', { schema: { body: Schemas.loginMfa } }, async (request) => Views.signIn(await s.loginMfa(/** @type {any} */ (request.body), ctx(request))));

    // ---- passkeys at sign-in: second factor after the password (mfaToken) or passwordless
    api.post('/auth/login/passkey/options', { schema: { body: Schemas.passkeySigninOptions } }, async (request) => ({
      options: s.passkeySigninOptions(/** @type {{ mfaToken?: string }} */ (request.body), ctx(request)),
    }));

    api.post('/auth/login/passkey', { schema: { body: Schemas.loginPasskey } }, async (request) => Views.signIn(await s.loginPasskey(/** @type {any} */ (request.body), ctx(request))));

    api.post('/auth/refresh', { schema: { body: Schemas.refresh } }, async (request) => {
      const { user, tokens } = await s.refresh(/** @type {{ refreshToken: string }} */ (request.body).refreshToken, ctx(request));
      return { user: Views.user(user), tokens: Views.tokens(tokens) };
    });

    api.post('/auth/logout', { schema: { body: Schemas.refresh } }, async (request, reply) => {
      s.logout(/** @type {{ refreshToken: string }} */ (request.body).refreshToken, ctx(request));
      return reply.code(204).send();
    });

    api.post('/auth/introspect', { schema: { body: Schemas.introspect } }, async (request) => {
      const r = await s.introspect(/** @type {{ accessToken: string }} */ (request.body).accessToken);
      return { active: r.active, ...(r.reason ? { reason: r.reason } : {}), ...(r.claims ? { claims: r.claims } : {}) };
    });

    api.post('/auth/verify-email', { schema: { body: Schemas.token } }, async (request) => ({
      user: Views.user(s.verifyEmail(/** @type {{ token: string }} */ (request.body).token, ctx(request))),
    }));

    api.post('/auth/verify-email/resend', { schema: { body: Schemas.emailOnly } }, async (request, reply) => {
      await s.resendVerification(/** @type {{ email: string }} */ (request.body).email, ctx(request));
      return reply.code(202).send({ accepted: true });
    });

    api.post('/auth/email/change', { schema: { body: Schemas.changeEmail } }, async (request, reply) => {
      await s.requestEmailChange(/** @type {any} */ (request.body), ctx(request));
      return reply.code(202).send({ accepted: true });
    });

    api.post('/auth/email/confirm', { schema: { body: Schemas.token } }, async (request) => ({
      user: Views.user(await s.confirmEmailChange(/** @type {{ token: string }} */ (request.body).token, ctx(request))),
    }));

    api.post('/auth/password/forgot', { schema: { body: Schemas.emailOnly } }, async (request, reply) => {
      await s.forgotPassword(/** @type {{ email: string }} */ (request.body).email, ctx(request));
      return reply.code(202).send({ accepted: true });
    });

    api.post('/auth/password/reset', { schema: { body: Schemas.resetPassword } }, async (request) => ({
      user: Views.user(await s.resetPassword(/** @type {any} */ (request.body), ctx(request))),
    }));

    // The end user's access token travels in X-Access-Token; the API key stays in Authorization.
    // A forced change (403 PASSWORD_CHANGE_REQUIRED at sign-in) uses the change token instead: no session exists yet.
    api.post('/auth/password/change', { schema: { body: Schemas.changePassword } }, async (request, reply) => {
      const body = /** @type {{ currentPassword?: string, newPassword: string, changeToken?: string }} */ (request.body);
      if (body.changeToken !== undefined) {
        await s.changePasswordWithToken({ changeToken: body.changeToken, newPassword: body.newPassword }, ctx(request));
        return reply.code(204).send();
      }
      const claims = await this.#endUser(request);
      await s.changePassword({ userId: claims.sub, sessionId: claims.sid, currentPassword: /** @type {string} */ (body.currentPassword), newPassword: body.newPassword }, ctx(request));
      return reply.code(204).send();
    });

    // ---- the end user's own MFA (X-Access-Token)
    // Every MFA change proves the password again: an access token alone must not be enough to bind another device.
    api.post('/auth/mfa/setup', { schema: { body: Schemas.passwordOnly } }, async (request) => s.mfaSetup((await this.#endUser(request)).sub, /** @type {{ password: string }} */ (request.body).password, ctx(request)));
    api.post('/auth/mfa/enable', { schema: { body: Schemas.disableMfa } }, async (request) => ({
      recoveryCodes: await s.mfaEnable((await this.#endUser(request)).sub, /** @type {{ password: string, code: string }} */ (request.body), ctx(request)),
    }));
    api.post('/auth/mfa/disable', { schema: { body: Schemas.disableMfa } }, async (request, reply) => {
      await s.mfaDisable((await this.#endUser(request)).sub, /** @type {{ password: string, code: string }} */ (request.body), ctx(request));
      return reply.code(204).send();
    });
    api.post('/auth/mfa/recovery-codes', { schema: { body: Schemas.disableMfa } }, async (request) => ({
      recoveryCodes: await s.mfaRecoveryCodes((await this.#endUser(request)).sub, /** @type {{ password: string, code: string }} */ (request.body), ctx(request)),
    }));

    // ---- the end user's own passkeys (X-Access-Token); the password is proved again before a new one is bound
    api.post('/auth/passkeys/options', { schema: { body: Schemas.passwordOnly } }, async (request) => ({
      options: await s.passkeyRegistrationOptions((await this.#endUser(request)).sub, /** @type {{ password: string }} */ (request.body).password, ctx(request)),
    }));
    api.post('/auth/passkeys', { schema: { body: Schemas.registerPasskey } }, async (request, reply) => {
      const passkey = await s.registerPasskey((await this.#endUser(request)).sub, /** @type {any} */ (request.body), ctx(request));
      return reply.code(201).send({ passkey: Views.passkey(passkey) });
    });

    // ---- administration of a user's MFA
    api.delete('/users/:id/mfa', { schema: { params: Schemas.idParams }, preValidation: ApiKeyAuth.require('admin') }, async (request, reply) => {
      await s.adminResetMfa(/** @type {{ id: string }} */ (request.params).id, ctx(request));
      return reply.code(204).send();
    });
  }

  /**
   * The signed-in end user behind `X-Access-Token` (the API key stays in Authorization).
   * @param {FastifyRequest} request
   */
  async #endUser(request) {
    const header = request.headers['x-access-token'];
    const intro = typeof header === 'string' && header ? await this.service.introspect(header) : { active: false, reason: 'MISSING' };
    if (!intro.active || !intro.claims) throw new AuthError('INVALID_TOKEN', `access token ${intro.reason === 'MISSING' ? 'missing' : 'not active'}`);
    return intro.claims;
  }

  /** @param {FastifyInstance} ops */
  #registerMetrics(ops) {
    ops.addHook('onRequest', this.auth.hook);
    ops.get('/metrics', { logLevel: 'warn' }, async (_request, reply) => {
      const u = this.users.counts();
      reply.type('text/plain; version=0.0.4; charset=utf-8');
      return [
        '# HELP auth_users Users by status.',
        '# TYPE auth_users gauge',
        `auth_users{status="active"} ${u.active}`,
        `auth_users{status="disabled"} ${u.disabled}`,
        '# HELP auth_sessions_active Sessions that are neither revoked nor expired.',
        '# TYPE auth_sessions_active gauge',
        `auth_sessions_active ${this.sessions.countActive()}`,
        '# HELP auth_passkeys Registered passkeys.',
        '# TYPE auth_passkeys gauge',
        `auth_passkeys ${this.service.passkeys.count()}`,
        ...AuditMetrics.lines(this.audit),
        ...this.service.mails.metricLines(),
        ...(this.publisher?.metricLines() ?? []),
        '# HELP auth_process_uptime_seconds Process uptime.',
        '# TYPE auth_process_uptime_seconds gauge',
        `auth_process_uptime_seconds ${process.uptime().toFixed(0)}`,
        '',
      ].join('\n');
    });
  }
}
