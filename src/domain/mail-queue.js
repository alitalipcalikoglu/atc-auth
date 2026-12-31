import { AsyncLocalStorage } from 'node:async_hooks';
import { MailerError } from './mailer.js';

/** @typedef {import('../types.js').MailRow} MailRow */
/** @typedef {import('../types.js').MailKind} MailKind */
/** @typedef {import('../types.js').UserRow} UserRow */

/**
 * @typedef {object} MailQueueOptions
 * @property {number} verifyTtlMs
 * @property {number} resetTtlMs
 * @property {number} resendCooldownMs
 * @property {string} verifyUrlTemplate
 * @property {string} resetUrlTemplate
 * @property {string} changeEmailUrlTemplate
 */

/**
 * Link mails a caller may ask for by naming an address. The request only stores a row, which is the
 * same work for a known and an unknown address, so neither the answer nor its time tells whether an
 * account exists. Everything that depends on the account (lookup, cooldown, token, event, mail)
 * happens here afterwards. The row survives a stop or crash and is removed only once notify accepted
 * the mail, so a mail is sent at least once; a retry carries a fresh token.
 */
export class MailQueue {
  /** Mails sent at the same time. */
  static CONCURRENCY = 4;
  static RETRY_MIN_MS = 5_000;
  static RETRY_MAX_MS = 300_000;
  /** Address changes of one account mailed within the cooldown; further ones wait for it to pass. */
  static MAX_CHANGES = 5;
  /** Answers of notify that will not change for this one mail. */
  static PERMANENT = new Set([400, 413, 422]);

  /** @type {Map<number, Promise<void>>} */
  #inFlight = new Map();
  #running = false;
  #scheduled = false;
  /** @type {NodeJS.Timeout|null} */
  #timer = null;
  // A delivery belongs to no request: without this it would carry the trace of whichever request woke the queue.
  #detached = AsyncLocalStorage.snapshot();

  /**
   * @param {object} deps
   * @param {import('../db.js').Database} deps.db
   * @param {import('../store/mail-store.js').MailStore} deps.mails
   * @param {import('../store/user-store.js').UserStore} deps.users
   * @param {import('../store/action-token-store.js').ActionTokenStore} deps.tokens
   * @param {import('../store/event-store.js').EventStore} deps.events
   * @param {import('./mailer.js').Mailer} deps.mailer
   * @param {import('../types.js').Logger} deps.log
   * @param {MailQueueOptions} deps.options
   * @param {() => number} [deps.now]
   */
  constructor({ db, mails, users, tokens, events, mailer, log, options, now = Date.now }) {
    this.db = db;
    this.mails = mails;
    this.users = users;
    this.tokens = tokens;
    this.events = events;
    this.mailer = mailer;
    this.log = log;
    this.options = options;
    this.now = now;
    this.stats = { sent: 0, failed: 0, dropped: 0 };
  }

  /**
   * Queue a mail. `email` is the address it would go to; `userId` is known only when the caller
   * already proved who they are (address change).
   * @param {{ kind: MailKind, email: string, userId?: string|null, ip: string|null }} m
   */
  request({ kind, email, userId = null, ip }) {
    this.mails.add({ kind, email, userId, ip, ttlMs: this.#ttlMs(kind) }, this.now());
    this.wake();
  }

  /** Forget the pending mails of a kind (their links would no longer be honoured). @param {string} userId @param {MailKind} kind */
  cancel(userId, kind) {
    this.mails.cancel(userId, kind);
  }

  /** Pending mails about a person. @param {string} userId @param {string} email */
  about(userId, email) {
    return this.mails.about(userId, email);
  }

  /** Forget every pending mail about a person. @param {string} userId @param {string} email */
  forget(userId, email) {
    this.mails.forget(userId, email);
  }

  /** Begin delivering, starting with what an earlier process left. */
  start() {
    this.#running = true;
    this.wake();
  }

  /** Look for due rows after the current request has been answered. */
  wake() {
    if (!this.#running || this.#scheduled) return;
    this.#scheduled = true;
    this.#detached(() => setImmediate(() => { this.#scheduled = false; this.#pump(); }));
  }

  /** Take no new rows; the ones left wait in the database for the next start. */
  stop() {
    this.#running = false;
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
  }

  /** Stop and wait for the mails being sent (each bounded by `NOTIFY_TIMEOUT_MS`). */
  async close() {
    this.stop();
    await Promise.all(this.#inFlight.values());
  }

  /** Resolves once nothing is due and nothing is being sent. */
  async idle() {
    while (this.#running && (this.#inFlight.size > 0 || this.mails.due(this.now(), 1).length > 0)) {
      if (this.#inFlight.size > 0) await Promise.race(this.#inFlight.values());
      else await new Promise((resolve) => setImmediate(resolve));
    }
  }

  /** Prometheus lines. */
  metricLines() {
    return [
      '# HELP auth_mail_pending Requested link mails not yet accepted by notify.',
      '# TYPE auth_mail_pending gauge',
      `auth_mail_pending ${this.mails.count()}`,
      '# HELP auth_mail_total Deliveries of requested link mails: sent, failed (retried) or dropped (refused by notify or expired).',
      '# TYPE auth_mail_total counter',
      ...Object.entries(this.stats).map(([result, n]) => `auth_mail_total{result="${result}"} ${n}`),
    ];
  }

  #pump() {
    if (!this.#running) return;
    try {
      const now = this.now();
      const free = MailQueue.CONCURRENCY - this.#inFlight.size;
      const rows = free > 0 ? this.mails.due(now, MailQueue.CONCURRENCY + free).filter((r) => !this.#inFlight.has(r.id)).slice(0, free) : [];
      for (const row of rows) {
        const run = this.#deliver(row).then(() => { this.#inFlight.delete(row.id); this.wake(); }, (err) => {
          this.#inFlight.delete(row.id);
          this.log.error({ err, mailId: row.id }, 'mail delivery failed unexpectedly');
          this.#later(MailQueue.RETRY_MIN_MS);
        });
        this.#inFlight.set(row.id, run);
      }
      if (this.#inFlight.size === 0) {
        const next = this.mails.nextAt();
        if (next !== null) this.#later(next - now);
      }
    } catch (err) {
      this.log.error({ err }, 'mail queue could not be read');
      this.#later(MailQueue.RETRY_MIN_MS);
    }
  }

  /** @param {number} ms */
  #later(ms) {
    if (!this.#running) return;
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = setTimeout(() => this.wake(), Math.min(Math.max(ms, 0), MailQueue.RETRY_MAX_MS));
    this.#timer.unref();
  }

  /** @param {MailRow} row */
  async #deliver(row) {
    const job = this.db.transaction(() => this.#prepare(row.id));
    if (!job) return;
    const { user, token } = job;
    try {
      await this.#send(row, user, token);
    } catch (err) {
      const status = err instanceof MailerError ? err.statusCode : undefined;
      if (status !== undefined && MailQueue.PERMANENT.has(status)) {
        this.stats.dropped += 1;
        this.mails.remove(row.id);
        this.log.error({ err, userId: user.id, kind: row.kind }, 'notify refused the mail; it is not retried');
        return;
      }
      this.stats.failed += 1;
      this.log.error({ err, userId: user.id, kind: row.kind }, 'mail failed; it stays queued');
      return;
    }
    this.stats.sent += 1;
    this.mails.remove(row.id);
  }

  /**
   * Decide, inside one transaction, whether the row still leads to a mail, and make its token. The
   * attempt is counted before the mail goes out, so a crash in between retries instead of losing it.
   * @param {number} id
   * @returns {{ user: UserRow, token: string }|null} null when the row was removed
   */
  #prepare(id) {
    const now = this.now();
    const row = this.mails.byId(id);
    if (!row) return null; // cancelled meanwhile by a credential change
    if (row.expires_at <= now) {
      this.stats.dropped += 1;
      this.mails.remove(id);
      this.log.warn({ kind: row.kind, userId: row.user_id }, 'mail could not be delivered before it expired');
      return null;
    }
    const user = this.#recipient(row);
    const turn = !user ? 'drop' : row.attempts === 0 ? this.#turn(user.id, row, now) : 'send';
    if (!user || turn === 'drop') {
      // The link of the address asked for now is open already; one still waiting to go elsewhere must not replace it.
      if (user && row.kind === 'change_email') this.mails.supersedeOthers(user.id, row.kind, id, row.email);
      this.mails.remove(id);
      return null;
    }
    if (row.attempts === 0) this.mails.supersede(user.id, row.kind, id);
    if (turn === 'wait') {
      this.mails.postpone(id, now + this.options.resendCooldownMs);
      return null;
    }
    if (row.attempts === 0) {
      this.events.record({ userId: user.id, type: MailQueue.#EVENTS[row.kind], ip: row.ip }, row.created_at);
    }
    this.mails.begin(id, user.id, now + Math.min(MailQueue.RETRY_MAX_MS, MailQueue.RETRY_MIN_MS * 2 ** Math.min(row.attempts, 10)));
    return { user, token: this.tokens.issue({ userId: user.id, purpose: row.kind, ttlMs: this.#ttlMs(row.kind), payload: row.kind === 'reset_password' ? null : row.email }, now) };
  }

  /** @type {Record<MailKind, string>} */
  static #EVENTS = { verify_email: 'email.verification_resent', reset_password: 'password.reset_requested', change_email: 'email.change_requested' };

  /** The account the mail is about, if it may still get one. @param {MailRow} row @returns {UserRow|undefined} */
  #recipient(row) {
    if (row.kind === 'change_email') {
      const user = row.user_id ? this.users.byId(row.user_id) : undefined;
      return user?.status === 'active' && !this.users.byEmail(row.email) ? user : undefined;
    }
    const user = this.users.byEmail(row.email);
    if (!user || (row.user_id !== null && row.user_id !== user.id)) return undefined;
    if (row.kind === 'verify_email') return user.email_verified_at === null ? user : undefined;
    return user.status === 'active' ? user : undefined;
  }

  /**
   * What the cooldown says about a request. A repeat is dropped: the mail it asks for just went out. An
   * address change is a repeat only while the link sent to that same address is the open one; a corrected
   * address gets its mail, and its link replaces the one sent to the wrong address. After a few of those
   * the latest waits instead, so an account cannot be used to mail many strangers at once.
   * @param {string} userId @param {MailRow} row @param {number} now
   * @returns {'send'|'wait'|'drop'}
   */
  #turn(userId, row, now) {
    const cooldown = this.options.resendCooldownMs;
    if (cooldown <= 0) return 'send';
    const issued = this.tokens.issuedSince(userId, row.kind, now - cooldown);
    if (row.kind !== 'change_email') return issued > 0 ? 'drop' : 'send';
    if (this.tokens.holdsSince(userId, row.kind, row.email, now - cooldown)) return 'drop';
    return issued >= MailQueue.MAX_CHANGES ? 'wait' : 'send';
  }

  /** @param {MailKind} kind */
  #ttlMs(kind) {
    return kind === 'reset_password' ? this.options.resetTtlMs : this.options.verifyTtlMs;
  }

  /** @param {MailRow} row @param {UserRow} user @param {string} token */
  async #send(row, user, token) {
    const url = (/** @type {string} */ template) => template.replace('{token}', encodeURIComponent(token));
    const mail = { to: row.email, name: user.name, expiresInMinutes: Math.round(this.#ttlMs(row.kind) / 60_000) };
    if (row.kind === 'reset_password') await this.mailer.sendPasswordReset({ ...mail, url: url(this.options.resetUrlTemplate), requestIp: row.ip });
    else if (row.kind === 'change_email') await this.mailer.sendEmailChange({ ...mail, url: url(this.options.changeEmailUrlTemplate) });
    else await this.mailer.sendEmailVerification({ ...mail, url: url(this.options.verifyUrlTemplate) });
  }
}
