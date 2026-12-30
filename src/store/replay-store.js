/** @typedef {import('../db.js').Database} Database */

/**
 * The stored `Idempotency-Key` answers (core's `service_idempotency` table) seen from this service:
 * an answer of `POST /v1/users` or `POST /v1/users/:id/unlock` carries the user's address and name,
 * so erasing a person must erase it too. The table is made by core when the API is built, not by a
 * migration, so it may not exist yet.
 */
export class ReplayStore {
  /** @param {Database} db */
  constructor(db) {
    this.db = db;
  }

  /** Delete every stored answer that mentions a user. @param {string} userId @returns {number} */
  forgetUser(userId) {
    if (!this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'service_idempotency'").get()) return 0;
    return Number(this.db.prepare('DELETE FROM service_idempotency WHERE instr(body, ?) > 0').run(userId).changes);
  }
}
