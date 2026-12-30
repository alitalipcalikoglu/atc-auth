import { ApiKeyAuth as CoreApiKeyAuth } from '@atc-web/atc-service-core/auth';
import { AuthError } from '../domain/errors.js';

/** @typedef {import('../types.js').ApiKey} ApiKey */

/**
 * Bearer API-key authentication for Fastify — the calling-backend key, not an end user's session
 * or JWT (those stay entirely local; nothing about login, tokens or passwords moves here). Thin
 * wrapper over service-core's `ApiKeyAuth`: `decorate` attaches `request.apiKeyId`, `apiKeyRole`
 * and `apiKeyScopes`, `identify()` keeps returning the id string.
 *
 * Stage 4 adds a role (`read`/`write`/`readwrite`, default `readwrite` — every key from before
 * Stage 4, plain `id:secret`, keeps its full access unchanged) and one flag, `proxy`. Only the
 * clearly back-office routes under `/v1/users` are gated by role: `write` for ordinary
 * administration, `admin` for whatever can hand an account to someone else (address, MFA reset,
 * password, unlock) — this is deliberately narrow, not a full read/write split across every route,
 * since most routes here proxy an end user's own action (login, refresh, password reset, …) and
 * "read-only" has no sensible meaning for them. `proxy` gates something unrelated to role: whether
 * the key is trusted to set `X-Client-IP` for the audit log (see `isProxyTrusted`) — a key without
 * it gets `request.ip` regardless of role.
 */
export class ApiKeyAuth {
  /** @param {ApiKey[]} apiKeys */
  constructor(apiKeys) {
    this.core = new CoreApiKeyAuth(apiKeys, {
      decorate: (request, key) => {
        request.apiKeyId = key.id;
        request.apiKeyRole = key.role;
        request.apiKeyScopes = key.scopes ?? null;
      },
    });
  }

  /** Fastify `onRequest` hook. */
  get hook() {
    return this.core.hook;
  }

  /**
   * @param {string} secret Presented secret.
   * @returns {string|undefined} Matching key id.
   */
  identify(secret) {
    return this.core.identify(secret)?.id;
  }

  /**
   * Whether the presented key satisfies `need` under the platform lattice (`admin` satisfies everything).
   * @param {import('fastify').FastifyRequest} request @param {'read'|'write'|'admin'} need
   */
  static hasRole(request, need) {
    const role = /** @type {{ apiKeyRole?: string }} */ (request).apiKeyRole ?? 'readwrite';
    return need === 'admin' ? role === 'admin' : CoreApiKeyAuth.GRANTS[need]?.includes(role) ?? false;
  }

  /**
   * Route-level role guard, registered as `preValidation` so a key without the role gets 403 before
   * the body is validated. The platform lattice (core `ApiKeyAuth.GRANTS`): `write`/`readwrite`/`admin`
   * satisfy `need: 'write'`; `read`/`readwrite`/`admin` satisfy `need: 'read'`; only `admin` satisfies `need: 'admin'`.
   * @param {'read'|'write'|'admin'} need
   */
  static require(need) {
    return CoreApiKeyAuth.require(need, {
      roleOf: (request) => /** @type {any} */ (request).apiKeyRole,
      makeError: () => new AuthError('FORBIDDEN', `this API key does not have "${need}" access`),
    });
  }

  /**
   * Whether the presented key may set `X-Client-IP` (see `AuthApi.ctx`). Unlike `scopes`
   * elsewhere in this codebase, `null`/omitted here means "not trusted" — the opposite of the
   * "no scopes = every scope" convention other services use for an allow-list, because this is a
   * single security-relevant flag, not a named-resource allow-list, and a key minted before this
   * flag existed must not silently gain IP-spoofing trust just because it has no scopes at all.
   * @param {import('fastify').FastifyRequest} request
   */
  static isProxyTrusted(request) {
    const scopes = /** @type {any} */ (request).apiKeyScopes;
    return Array.isArray(scopes) && scopes.includes('proxy');
  }
}
