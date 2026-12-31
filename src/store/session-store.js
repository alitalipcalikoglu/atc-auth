import { Ids } from '@atc-web/atc-service-core/ids';
import { OpaqueToken } from '../crypto/opaque-token.js';
import { RefreshToken } from '../crypto/refresh-token.js';

/** @typedef {import('../db.js').Database} Database */
/** @typedef {import('../types.js').SessionRow} SessionRow */

/**
 * Refresh-token families. Each row holds the hash of the one currently valid refresh token
 * and the key that recognises every earlier one, so a replay is detectable however often the session
 * was refreshed since, in constant space.
 */
export class SessionStore {
  static COLUMNS = 'id, user_id, token_hash, legacy_token_hash, family_key, created_at, last_used_at, expires_at, revoked_at, ip, user_agent';

  /** @param {Database} db */
  constructor(db) {
    const C = SessionStore.COLUMNS;
    this.stmt = {
      insert: db.prepare(`INSERT INTO sessions (id, user_id, token_hash, family_key, created_at, last_used_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
      byId: db.prepare(`SELECT ${C} FROM sessions WHERE id = ?`),
      byTokenHash: db.prepare(`SELECT ${C} FROM sessions WHERE token_hash = ?1 OR legacy_token_hash = ?1 OR previous_token_hash = ?1`),
      rotate: db.prepare(`UPDATE sessions SET token_hash = ?, last_used_at = ?, ip = COALESCE(?, ip), user_agent = COALESCE(?, user_agent) WHERE id = ? AND revoked_at IS NULL`),
      revoke: db.prepare(`UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`),
      extend: db.prepare(`UPDATE sessions SET expires_at = ? WHERE id = ? AND revoked_at IS NULL AND expires_at < ?`),
      revokeAllForUser: db.prepare(`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`),
      activeForUser: db.prepare(`SELECT ${C} FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_used_at DESC`),
      allForUser: db.prepare(`SELECT ${C} FROM sessions WHERE user_id = ? ORDER BY created_at DESC`),
      countActive: db.prepare(`SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NULL AND expires_at > ?`),
      removeAllForUser: db.prepare(`DELETE FROM sessions WHERE user_id = ?`),
      purge: db.prepare(`DELETE FROM sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)`),
    };
  }

  /**
   * Start a new family. Returns the plaintext refresh token exactly once.
   * @param {{ userId: string, ttlMs: number, ip?: string|null, userAgent?: string|null }} input
   * @param {number} [now]
   * @returns {{ session: SessionRow, refreshToken: string }}
   */
  create({ userId, ttlMs, ip = null, userAgent = null }, now = Date.now()) {
    const id = Ids.create('ses');
    const key = RefreshToken.newKey();
    const { token, hash } = RefreshToken.issue(id, key);
    this.stmt.insert.run(id, userId, hash, key, now, now, now + ttlMs, ip, userAgent);
    return { session: /** @type {SessionRow} */ (this.stmt.byId.get(id)), refreshToken: token };
  }

  /** @param {string} id */
  byId(id) {
    return /** @type {SessionRow|undefined} */ (this.stmt.byId.get(id));
  }

  /**
   * Look up by a presented refresh token: the current one or any the session handed out before. A token
   * that only names a session (ids are no secret) finds nothing.
   * @param {string} token
   * @returns {{ session: SessionRow, current: boolean }|undefined}
   */
  findByToken(token) {
    const hash = OpaqueToken.hash(token);
    const session = /** @type {SessionRow|undefined} */ (this.stmt.byTokenHash.get(hash));
    if (session) return { session, current: session.token_hash === hash };
    const id = RefreshToken.sessionId(token);
    const named = id === null ? undefined : this.byId(id);
    return named && RefreshToken.isGenuine(token, named.family_key) ? { session: named, current: false } : undefined;
  }

  /**
   * Replace the current refresh token. Returns the new plaintext token.
   * @param {string} id
   * @param {{ ip?: string|null, userAgent?: string|null, now?: number }} [o]
   * @returns {string}
   */
  rotate(id, { ip = null, userAgent = null, now = Date.now() } = {}) {
    const session = this.byId(id);
    if (!session) throw new Error('rotate: session missing or revoked');
    const { token, hash } = RefreshToken.issue(id, session.family_key);
    const res = this.stmt.rotate.run(hash, now, ip, userAgent, id);
    if (res.changes !== 1) throw new Error('rotate: session missing or revoked');
    return token;
  }

  /**
   * Sliding expiry: move `expires_at` forward, never back.
   * @param {string} id @param {number} expiresAt
   * @returns {boolean} whether the session was extended
   */
  extend(id, expiresAt) {
    return this.stmt.extend.run(expiresAt, id, expiresAt).changes === 1;
  }

  /**
   * @param {string} id
   * @param {number} [now]
   * @returns {boolean}
   */
  revoke(id, now = Date.now()) {
    return this.stmt.revoke.run(now, id).changes === 1;
  }

  /**
   * @param {string} userId
   * @param {number} [now]
   * @returns {number}
   */
  revokeAllForUser(userId, now = Date.now()) {
    return Number(this.stmt.revokeAllForUser.run(now, userId).changes);
  }

  /**
   * @param {string} userId
   * @param {number} [now]
   * @returns {SessionRow[]}
   */
  activeForUser(userId, now = Date.now()) {
    return /** @type {SessionRow[]} */ (this.stmt.activeForUser.all(userId, now));
  }

  /** Every stored session of a user, ended ones included until they are purged. @param {string} userId @returns {SessionRow[]} */
  allForUser(userId) {
    return /** @type {SessionRow[]} */ (this.stmt.allForUser.all(userId));
  }

  /** Delete a user's sessions with the addresses and agents they hold (erasure). @param {string} userId */
  removeAllForUser(userId) {
    return Number(this.stmt.removeAllForUser.run(userId).changes);
  }

  /** @param {number} [now] */
  countActive(now = Date.now()) {
    return /** @type {{ n: number }} */ (this.stmt.countActive.get(now)).n;
  }

  /**
   * Delete expired sessions and sessions revoked before `revokedBefore`.
   * @param {number} now
   * @param {number} revokedBefore
   */
  purge(now, revokedBefore) {
    return Number(this.stmt.purge.run(now, revokedBefore).changes);
  }
}
