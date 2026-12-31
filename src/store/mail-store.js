/** @typedef {import('../db.js').Database} Database */
/** @typedef {import('../types.js').MailRow} MailRow */
/** @typedef {import('../types.js').MailKind} MailKind */

/**
 * The durable queue of requested link mails (password reset, verification resend, address change).
 * A row says what was asked and by which address, never a token: the token is made when the mail is
 * delivered, so the database holds no usable link. `user_id` is empty until a delivery looked the
 * address up, so queueing costs the same whether or not an account exists.
 */
export class MailStore {
  static COLUMNS = 'id, kind, user_id, email, ip, attempts, next_at, expires_at, created_at';

  /** @param {Database} db */
  constructor(db) {
    const C = MailStore.COLUMNS;
    this.stmt = {
      insert: db.prepare('INSERT INTO mail_queue (kind, user_id, email, ip, next_at, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'),
      byId: db.prepare(`SELECT ${C} FROM mail_queue WHERE id = ?`),
      due: db.prepare(`SELECT ${C} FROM mail_queue WHERE next_at <= ? ORDER BY next_at, id LIMIT ?`),
      next: db.prepare('SELECT MIN(next_at) AS at FROM mail_queue'),
      begin: db.prepare('UPDATE mail_queue SET user_id = ?, attempts = attempts + 1, next_at = ? WHERE id = ?'),
      postpone: db.prepare('UPDATE mail_queue SET next_at = ? WHERE id = ?'),
      remove: db.prepare('DELETE FROM mail_queue WHERE id = ?'),
      supersede: db.prepare('DELETE FROM mail_queue WHERE user_id = ? AND kind = ? AND id < ?'),
      supersedeOthers: db.prepare('DELETE FROM mail_queue WHERE user_id = ? AND kind = ? AND id < ? AND email <> ?'),
      cancel: db.prepare('DELETE FROM mail_queue WHERE user_id = ? AND kind = ?'),
      about: db.prepare(`SELECT ${C} FROM mail_queue WHERE user_id = ? OR (user_id IS NULL AND email = ?) ORDER BY id DESC`),
      forget: db.prepare('DELETE FROM mail_queue WHERE user_id = ? OR email = ?'),
      count: db.prepare('SELECT COUNT(*) AS n FROM mail_queue'),
    };
  }

  /** @param {{ kind: MailKind, email: string, userId: string|null, ip: string|null, ttlMs: number }} m @param {number} now */
  add({ kind, email, userId, ip, ttlMs }, now) {
    this.stmt.insert.run(kind, userId, email, ip, now, now + ttlMs, now);
  }

  /** @param {number} id */
  byId(id) { return /** @type {MailRow|undefined} */ (this.stmt.byId.get(id)); }
  /** Rows whose turn has come, oldest first. @param {number} now @param {number} limit @returns {MailRow[]} */
  due(now, limit) { return /** @type {MailRow[]} */ (this.stmt.due.all(now, limit)); }
  /** When the next row is due, or null for an empty queue. @returns {number|null} */
  nextAt() { return /** @type {{ at: number|null }} */ (this.stmt.next.get()).at; }
  /** Count an attempt for the account behind the row; `nextAt` is when it runs again unless it is removed. @param {number} id @param {string} userId @param {number} nextAt */
  begin(id, userId, nextAt) { this.stmt.begin.run(userId, nextAt, id); }
  /** Leave the row for later without counting an attempt. @param {number} id @param {number} nextAt */
  postpone(id, nextAt) { this.stmt.postpone.run(nextAt, id); }
  /** @param {number} id */
  remove(id) { this.stmt.remove.run(id); }
  /** Drop earlier rows of the same kind and account: a newer request replaces them. @param {string} userId @param {MailKind} kind @param {number} id */
  supersede(userId, kind, id) { this.stmt.supersede.run(userId, kind, id); }
  /** The same, but a mail to this very address stays: it is still being delivered. @param {string} userId @param {MailKind} kind @param {number} id @param {string} email */
  supersedeOthers(userId, kind, id, email) { this.stmt.supersedeOthers.run(userId, kind, id, email); }
  /** @param {string} userId @param {MailKind} kind */
  cancel(userId, kind) { this.stmt.cancel.run(userId, kind); }
  /** A person's rows; one another account asked for to this address is not theirs. @param {string} userId @param {string} email @returns {MailRow[]} */
  about(userId, email) { return /** @type {MailRow[]} */ (this.stmt.about.all(userId, email)); }
  /** Every row about a person, resolved or not (erasure). @param {string} userId @param {string} email */
  forget(userId, email) { this.stmt.forget.run(userId, email); }
  count() { return Number(/** @type {{ n: number }} */ (this.stmt.count.get()).n); }
}
