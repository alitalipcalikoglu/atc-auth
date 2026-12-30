import { createHash } from 'node:crypto';
import { Ids } from '@atc-web/atc-service-core/ids';

/** @typedef {import('../db.js').Database} Database */
/** @typedef {import('../types.js').PasskeyRow} PasskeyRow */

/**
 * Persistence for passkeys (WebAuthn credentials) and the one-time challenges handed out before a
 * registration or a sign-in. Challenges are random 32-byte values, so a plain SHA-256 is enough to
 * store them; a challenge is spent the moment a response names it, right or wrong.
 */
export class PasskeyStore {
  static COLUMNS = 'id, user_id, credential_id, public_key, alg, sign_count, transports, name, backed_up, created_at, last_used_at';

  /** @param {Database} db */
  constructor(db) {
    const C = PasskeyStore.COLUMNS;
    this.stmt = {
      insert: db.prepare(`INSERT INTO passkeys (id, user_id, credential_id, public_key, alg, sign_count, transports, name, backed_up, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
      byId: db.prepare(`SELECT ${C} FROM passkeys WHERE id = ?`),
      byCredentialId: db.prepare(`SELECT ${C} FROM passkeys WHERE credential_id = ?`),
      forUser: db.prepare(`SELECT ${C} FROM passkeys WHERE user_id = ? ORDER BY created_at DESC`),
      used: db.prepare(`UPDATE passkeys SET sign_count = ?, backed_up = ?, last_used_at = ? WHERE id = ?`),
      remove: db.prepare(`DELETE FROM passkeys WHERE id = ? AND user_id = ?`),
      removeAll: db.prepare(`DELETE FROM passkeys WHERE user_id = ?`),
      count: db.prepare(`SELECT COUNT(*) AS n FROM passkeys`),
      challengeInsert: db.prepare(`INSERT INTO passkey_challenges (challenge_hash, user_id, kind, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`),
      challengeTake: db.prepare(`DELETE FROM passkey_challenges WHERE challenge_hash = ? AND kind = ? RETURNING user_id, expires_at`),
      challengesClear: db.prepare(`DELETE FROM passkey_challenges WHERE user_id = ?`),
      challengePurge: db.prepare(`DELETE FROM passkey_challenges WHERE expires_at < ?`),
    };
  }

  /** @param {Buffer} challenge */
  static hash(challenge) {
    return createHash('sha256').update(challenge).digest('hex');
  }

  /**
   * @param {{ userId: string, credentialId: string, publicKey: object, alg: number, signCount: number, transports: string[], name: string|null, backedUp: boolean }} p
   * @param {number} now
   * @returns {PasskeyRow}
   */
  create(p, now) {
    const id = Ids.create('pk');
    this.stmt.insert.run(id, p.userId, p.credentialId, JSON.stringify(p.publicKey), p.alg, p.signCount, JSON.stringify(p.transports), p.name, p.backedUp ? 1 : 0, now);
    return /** @type {PasskeyRow} */ (this.stmt.byId.get(id));
  }

  /** @param {string} id */
  byId(id) { return /** @type {PasskeyRow|undefined} */ (this.stmt.byId.get(id)); }
  /** @param {string} credentialId base64url */
  byCredentialId(credentialId) { return /** @type {PasskeyRow|undefined} */ (this.stmt.byCredentialId.get(credentialId)); }
  /** @param {string} userId @returns {PasskeyRow[]} */
  forUser(userId) { return /** @type {PasskeyRow[]} */ (this.stmt.forUser.all(userId)); }
  /** Record a successful assertion. @param {string} id @param {number} signCount @param {boolean} backedUp @param {number} now */
  used(id, signCount, backedUp, now) { this.stmt.used.run(signCount, backedUp ? 1 : 0, now, id); }
  /** @param {string} userId @param {string} id @returns {boolean} */
  remove(userId, id) { return Number(this.stmt.remove.run(id, userId).changes) === 1; }
  /** @param {string} userId @returns {number} */
  removeAll(userId) { return Number(this.stmt.removeAll.run(userId).changes); }
  count() { return Number(/** @type {{ n: number }} */ (this.stmt.count.get()).n); }

  /**
   * Hand out a challenge; `userId` is null for a discoverable (passwordless, no e-mail given) sign-in.
   * @param {{ challenge: Buffer, userId: string|null, kind: 'register'|'signin', ttlMs: number }} c @param {number} now
   */
  issueChallenge({ challenge, userId, kind, ttlMs }, now) {
    this.stmt.challengeInsert.run(PasskeyStore.hash(challenge), userId, kind, now + ttlMs, now);
  }

  /**
   * Spend a challenge. Returns its row only when it existed, is of the kind asked and has not expired.
   * @param {Buffer} challenge @param {'register'|'signin'} kind @param {number} now
   * @returns {{ user_id: string|null }|undefined}
   */
  takeChallenge(challenge, kind, now) {
    const row = /** @type {{ user_id: string|null, expires_at: number }|undefined} */ (this.stmt.challengeTake.get(PasskeyStore.hash(challenge), kind));
    return row && row.expires_at > now ? row : undefined;
  }

  /** Drop the open registration and second-factor challenges of a user. @param {string} userId */
  clearChallenges(userId) { this.stmt.challengesClear.run(userId); }
  /** @param {number} now */
  purgeChallenges(now) { return Number(this.stmt.challengePurge.run(now).changes); }
}
