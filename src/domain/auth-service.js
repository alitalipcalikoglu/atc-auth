import { createHash, randomBytes } from 'node:crypto';
import { PasswordHasher } from '../crypto/password.js';
import { Totp } from '../crypto/totp.js';
import { Cose, WebAuthn, WebAuthnError } from '../crypto/webauthn.js';
import { MfaStore } from '../store/mfa-store.js';
import { PasskeyStore } from '../store/passkey-store.js';
import { ReplayStore } from '../store/replay-store.js';
import { UserStore } from '../store/user-store.js';
import { AuthError, StaleAccount } from './errors.js';

/** @typedef {import('../types.js').UserRow} UserRow */
/** @typedef {import('../types.js').SessionRow} SessionRow */
/** @typedef {import('../types.js').DeviceRow} DeviceRow */
/** @typedef {import('../types.js').PasskeyRow} PasskeyRow */
/** @typedef {import('../types.js').Logger} Logger */
/** @typedef {import('../crypto/jwt.js').JwtSigner} JwtSigner */
/** @typedef {import('../store/session-store.js').SessionStore} SessionStore */
/** @typedef {import('../store/action-token-store.js').ActionTokenStore} ActionTokenStore */
/** @typedef {import('../store/event-store.js').EventStore} EventStore */
/** @typedef {import('../store/guard-store.js').GuardStore} GuardStore */
/** @typedef {import('./mailer.js').Mailer} Mailer */
/** @typedef {import('./password-policy.js').PasswordPolicy} PasswordPolicy */

/**
 * Request context recorded in the audit log and on sessions.
 * @typedef {object} Ctx
 * @property {string|null} ip
 * @property {string|null} userAgent
 */

/**
 * @typedef {object} TokenPair
 * @property {string} accessToken
 * @property {number} accessTokenExpiresAt   Epoch ms.
 * @property {string} refreshToken
 * @property {number} refreshTokenExpiresAt  Epoch ms.
 * @property {string} sessionId
 */

/**
 * A completed sign-in. `device` is present only when the client asked to be remembered after a
 * second factor: the plain token is shown once.
 * @typedef {object} SignIn
 * @property {UserRow} user
 * @property {TokenPair} tokens
 * @property {{ token: string, expiresAt: number }} [device]
 */

/**
 * The browser's `PublicKeyCredential` as `JSON.stringify` of its `toJSON()` form: every binary
 * field base64url. Registration carries `attestationObject`, sign-in `authenticatorData`,
 * `signature` and (for discoverable credentials) `userHandle`.
 * @typedef {object} PasskeyCredential
 * @property {string} id
 * @property {string} [rawId]
 * @property {'public-key'} [type]
 * @property {{ clientDataJSON: string, attestationObject?: string, authenticatorData?: string, signature?: string, userHandle?: string|null, transports?: string[] }} response
 */

/**
 * @typedef {object} AuthServiceOptions
 * @property {number} refreshTtlMs
 * @property {number} verifyTtlMs
 * @property {number} loginMaxFailures        Per account and client address.
 * @property {number} loginMaxFailuresTotal   Per account over every address.
 * @property {number} maxSessions             0 = unlimited.
 * @property {boolean} newDeviceEmail
 * @property {number} lockoutMs
 * @property {boolean} loginRequiresVerifiedEmail
 * @property {string} verifyUrlTemplate
 * @property {number} [passwordHistory]    Earlier passwords a new one may not repeat (0 = off).
 * @property {number} [mfaChallengeTtlMs]  Time between the password step and the code at sign-in.
 * @property {string} [mfaIssuer]          Shown in authenticator apps.
 * @property {number} [mfaRememberMs]      How long a remembered device skips the second factor (0 = off).
 * @property {boolean} [sessionSliding]    Refresh moves the session expiry forward (capped by `sessionMaxLifetimeMs`).
 * @property {number} [sessionMaxLifetimeMs]  Absolute cap of a sliding session from sign-in.
 * @property {number} [changeTokenTtlMs]   Life of the token a forced password change hands out at sign-in.
 * @property {string|null} [rpId]          WebAuthn relying-party id; null = passkeys unavailable.
 * @property {string[]} [rpOrigins]        Browser origins allowed in passkey ceremonies.
 * @property {boolean} [passkeyPasswordless]  A passkey with user verification signs in on its own.
 * @property {number} [passkeyChallengeTtlMs]
 */

/**
 * All authentication use-cases. Stores are synchronous SQLite wrappers; hashing, signing
 * and mail are async. Every state change is written to the audit log.
 *
 * Two rules hold for every method that waits (hashing, breach lookup) between reading an account and
 * writing to it. It runs through `#onCurrent` and calls `#assertCurrent` first inside the writing
 * transaction, so a decision made on an old password hash, status, address or MFA state is never
 * written: the method starts over on the account as it is now. And every change to a password, an
 * address, MFA or the right to sign in calls `#credentialsChanged` in that same transaction.
 */
export class AuthService {
  /**
   * @param {object} deps
   * @param {import('../db.js').Database} deps.db
   * @param {UserStore} deps.users
   * @param {SessionStore} deps.sessions
   * @param {ActionTokenStore} deps.tokens
   * @param {EventStore} deps.events
   * @param {GuardStore} deps.guard
   * @param {PasswordHasher} deps.hasher
   * @param {PasswordPolicy} deps.policy
   * @param {JwtSigner} deps.jwt
   * @param {Mailer} deps.mailer
   * @param {import('./mail-queue.js').MailQueue} deps.mails  Link mails asked for by address.
   * @param {Logger} deps.log
   * @param {AuthServiceOptions} deps.options
   * @param {{ publish: (type: string, data?: unknown) => boolean }} [deps.publisher]  Domain events for webhook-out; ids only, no personal data.
   * @param {MfaStore} [deps.mfa]
   * @param {PasskeyStore} [deps.passkeys]
   * @param {ReplayStore} [deps.replays]
   * @param {{ seal: (text: string) => string, open: (sealed: string) => string }|null} [deps.mfaBox]  Seals TOTP secrets; null = MFA unavailable.
   * @param {{ count: (password: string) => Promise<number|null> }|null} [deps.breach]  Optional breached-password check.
   * @param {() => number} [deps.now]
   */
  constructor({ db, users, sessions, tokens, events, guard, hasher, policy, jwt, mailer, mails, log, options, publisher, mfa, passkeys, replays, mfaBox = null, breach = null, now = Date.now }) {
    this.mfa = mfa ?? new MfaStore(db);
    this.passkeys = passkeys ?? new PasskeyStore(db);
    this.replays = replays ?? new ReplayStore(db);
    this.mfaBox = mfaBox;
    this.breach = breach;
    this.db = db;
    this.users = users;
    this.sessions = sessions;
    this.tokens = tokens;
    this.events = events;
    this.guard = guard;
    this.publisher = publisher ?? { publish: () => false };
    this.hasher = hasher;
    this.policy = policy;
    this.jwt = jwt;
    this.mailer = mailer;
    this.mails = mails;
    this.log = log;
    this.options = options;
    this.now = now;
    // Same cost as a real verification (logN/r/p from the configured hasher), so a login attempt
    // against an unknown e-mail takes the same time as one against a real, wrong password.
    this.#dummyHash = PasswordHasher.dummyHash(hasher.logN);
  }

  // ---------------------------------------------------------------- registration & verification

  /**
   * Create a user and send the verification email. Registration succeeds even if the mail
   * cannot be sent; `verificationEmailSent` tells the caller to offer a resend.
   * @param {{ email: string, password: string, name?: string|null }} input
   * @param {Ctx} ctx
   * @returns {Promise<{ user: UserRow, verificationEmailSent: boolean }>}
   */
  async register(input, ctx) {
    const email = UserStore.normalizeEmail(input.email);
    await this.#assertNewPassword(input.password, { email });
    if (this.users.byEmail(email)) throw new AuthError('EMAIL_TAKEN', 'an account with this email already exists');
    const passwordHash = await this.hasher.hash(input.password);
    if (this.users.byEmail(email)) throw new AuthError('EMAIL_TAKEN', 'an account with this email already exists'); // raced during hashing
    const now = this.now();
    const user = AuthService.#emailUnique(() => this.db.transaction(() => {
      const u = this.users.create({ email, name: input.name ?? null, passwordHash }, now);
      this.events.record({ userId: u.id, type: 'user.registered', ip: ctx.ip }, now);
      return u;
    }));
    this.publisher.publish('auth.user.created', { id: user.id });
    const verificationEmailSent = await this.#sendVerification(user);
    return { user, verificationEmailSent };
  }

  /**
   * @param {string} token
   * @param {Ctx} ctx
   * @returns {UserRow}
   */
  verifyEmail(token, ctx) {
    const now = this.now();
    const userId = this.db.transaction(() => {
      const row = this.tokens.consume(token, 'verify_email', now);
      // The link proves the mailbox it was sent to, nothing else.
      if (!row || row.payload !== this.users.byId(row.user_id)?.email) throw new AuthError('INVALID_TOKEN', 'verification link is invalid or expired');
      this.users.markVerified(row.user_id, now);
      this.events.record({ userId: row.user_id, type: 'email.verified', ip: ctx.ip }, now);
      return row.user_id;
    });
    return this.#requireUser(userId);
  }

  /**
   * Re-send the verification mail. The mail is queued whatever the address is; whether an account
   * exists, is already verified or is inside the per-user cooldown is only looked at afterwards by
   * the queue, so neither the answer nor its time reveals it.
   * @param {string} email
   * @param {Ctx} ctx
   */
  resendVerification(email, ctx) {
    this.mails.request({ kind: 'verify_email', email: UserStore.normalizeEmail(email), ip: ctx.ip });
  }

  // ---------------------------------------------------------------- login & sessions

  /**
   * Password step. Without MFA the session starts here. With MFA it throws `MFA_REQUIRED` carrying a
   * short-lived `mfaToken` in its details, and {@link loginMfa} finishes the sign-in with a code;
   * a valid `deviceToken` from an earlier "remember this device" skips that step. An account that
   * must change its password gets `PASSWORD_CHANGE_REQUIRED` (with a change token) once every
   * factor it has passed.
   * @param {{ email: string, password: string, deviceToken?: string }} input
   * @param {Ctx} ctx
   * @returns {Promise<SignIn>}
   */
  login(input, ctx) {
    return this.#onCurrent(() => this.users.byEmail(input.email), (found) => this.#passwordStep(found, input, ctx));
  }

  /** @param {UserRow|undefined} found @param {{ email: string, password: string, deviceToken?: string }} input @param {Ctx} ctx @returns {Promise<SignIn>} */
  async #passwordStep(found, input, ctx) {
    // Hash even when the user is missing so response time does not reveal existence.
    const user = await this.#verifyCredentials(found, input.password, ctx);
    this.#assertMaySignIn(user, ctx);
    // The rehash (needs the async hasher) happens before the transaction; everything else that
    // must commit together as one unit — success accounting, the new session, its audit event — is
    // synchronous and goes inside it.
    const rehash = this.hasher.needsRehash(user.password_hash) ? await this.hasher.hash(input.password) : null;
    const now = this.now();
    if (user.mfa_enabled_at !== null) {
      const device = input.deviceToken ? this.mfa.deviceByToken(input.deviceToken, now) : undefined;
      if (device && device.user_id === user.id) {
        this.db.transaction(() => {
          this.#assertCurrent(user);
          this.mfa.touchDevice(device.id, ctx.ip, now);
          this.events.record({ userId: user.id, type: 'login.mfa_skipped', ip: ctx.ip, meta: { deviceId: device.id } }, now);
        });
        return this.#startSession(user, ctx, rehash, { method: 'password+device' });
      }
      const ttl = this.options.mfaChallengeTtlMs ?? 300_000;
      const mfaToken = this.db.transaction(() => {
        this.#assertCurrent(user);
        if (rehash) this.users.rehash(user.id, user.password_hash, rehash);
        this.events.record({ userId: user.id, type: 'login.mfa_required', ip: ctx.ip }, now);
        return this.mfa.createChallenge(user.id, ttl, now);
      });
      throw new AuthError('MFA_REQUIRED', 'enter the code from your authenticator app or a recovery code', { mfaToken, mfaTokenExpiresAt: new Date(now + ttl).toISOString() });
    }
    return this.#startSession(user, ctx, rehash, { method: 'password' });
  }

  /**
   * Second step of a sign-in with MFA: the challenge from {@link login} and a TOTP or recovery code.
   * Wrong codes count toward the same lockouts as wrong passwords, per address and account-wide; a
   * challenge allows five tries. Only who knows the password gets this far.
   * With `rememberDevice` (and `MFA_REMEMBER_DAYS` > 0) the answer carries a device token that lets
   * this browser skip the code next time.
   * @param {{ mfaToken: string, code: string, rememberDevice?: boolean }} input
   * @param {Ctx} ctx
   * @returns {Promise<SignIn>}
   */
  async loginMfa(input, ctx) {
    const now = this.now();
    const challenge = this.mfa.challenge(input.mfaToken, now);
    if (!challenge) throw new AuthError('INVALID_TOKEN', 'sign-in step expired; start again with the password');
    const user = this.#requireUser(challenge.user_id);
    this.#assertNotLocked(user, ctx, 'login.mfa_failed');
    this.#assertMaySignIn(user, ctx);
    const method = this.#checkSecondFactor(user.id, input.code, now);
    if (!method) {
      this.db.transaction(() => {
        this.mfa.failChallenge(challenge.token_hash);
        this.#countFailure(user.id, ctx, 'login.mfa_failed', 'bad_code', now);
      });
      throw new AuthError('INVALID_MFA_CODE', 'the code is not valid');
    }
    this.db.transaction(() => {
      this.mfa.deleteChallenge(challenge.token_hash);
      this.guard.clear(user.id, ctx.ip ?? 'unknown');
      if (method === 'recovery') this.events.record({ userId: user.id, type: 'mfa.recovery_code_used', ip: ctx.ip, meta: { left: this.mfa.recoveryCodesLeft(user.id) } }, now);
    });
    return this.#startSession(user, ctx, null, { method: `password+${method}`, remember: input.rememberDevice === true });
  }

  /**
   * The session part of a sign-in (shared by the password-only, the MFA and the passkey paths). A
   * forced password change is answered here, after every factor, with a short-lived change token.
   * Every path passes the same gate (`#assertMaySignIn`), and the session is only written while the
   * account is still the one the factors were checked against.
   * @param {UserRow} user @param {Ctx} ctx @param {string|null} rehash
   * @param {{ method: string, remember?: boolean }} how  `method` goes into the audit event; `remember` issues a device token.
   * @returns {Promise<SignIn>}
   */
  async #startSession(user, ctx, rehash, how) {
    this.#assertMaySignIn(user, ctx);
    const now = this.now();
    if (user.must_change_password) {
      const ttl = this.options.changeTokenTtlMs ?? 600_000;
      const changeToken = this.db.transaction(() => {
        this.#assertCurrent(user);
        if (rehash) this.users.rehash(user.id, user.password_hash, rehash);
        this.events.record({ userId: user.id, type: 'login.password_change_required', ip: ctx.ip }, now);
        return this.tokens.issue({ userId: user.id, purpose: 'change_password', ttlMs: ttl }, now);
      });
      throw new AuthError('PASSWORD_CHANGE_REQUIRED', 'a new password must be set before signing in', { changeToken, changeTokenExpiresAt: new Date(now + ttl).toISOString() });
    }
    const device = createHash('sha256').update(ctx.userAgent ?? '').digest('hex').slice(0, 24);
    const rememberMs = how.remember ? this.options.mfaRememberMs ?? 0 : 0;
    const { session, refreshToken, newDevice, remembered } = this.db.transaction(() => {
      this.#assertCurrent(user);
      // The only place failure counters are cleared: every factor the account requires has passed.
      this.users.recordLoginSuccess(user.id, now);
      this.guard.clear(user.id, ctx.ip ?? 'unknown');
      if (rehash) this.users.rehash(user.id, user.password_hash, rehash);
      const created = this.sessions.create({ userId: user.id, ttlMs: this.options.refreshTtlMs, ip: ctx.ip, userAgent: ctx.userAgent }, now);
      this.events.record({ userId: user.id, type: 'login.succeeded', ip: ctx.ip, meta: { sessionId: created.session.id, method: how.method } }, now);
      /** @type {{ token: string, expiresAt: number }|undefined} */
      let rememberedDevice;
      if (rememberMs > 0) {
        const r = this.mfa.rememberDevice({ userId: user.id, ttlMs: rememberMs, ip: ctx.ip, userAgent: ctx.userAgent }, now);
        this.events.record({ userId: user.id, type: 'mfa.device_remembered', ip: ctx.ip, meta: { deviceId: r.device.id } }, now);
        rememberedDevice = { token: r.token, expiresAt: r.device.expires_at };
      }
      // Session cap: the least recently used sessions beyond MAX_SESSIONS are signed out.
      if (this.options.maxSessions > 0) {
        for (const old of this.sessions.activeForUser(user.id, now).slice(this.options.maxSessions)) {
          if (this.sessions.revoke(old.id, now)) this.events.record({ userId: user.id, type: 'session.revoked', ip: ctx.ip, meta: { sessionId: old.id, reason: 'session_limit' } }, now);
        }
      }
      const isNew = this.guard.seenDevice(user.id, device, now);
      if (isNew) this.events.record({ userId: user.id, type: 'login.new_device', ip: ctx.ip, meta: { sessionId: created.session.id } }, now);
      return { ...created, newDevice: isNew, remembered: rememberedDevice };
    });
    const fresh = this.#requireUser(user.id);
    const tokens = await this.#tokenPair(fresh, session, refreshToken);
    if (newDevice && this.options.newDeviceEmail) {
      try { await this.mailer.sendNotice({ to: user.email, name: user.name, kind: 'new_device', details: { ip: ctx.ip ?? '', userAgent: (ctx.userAgent ?? '').slice(0, 120) } }); } catch (err) { this.log.error({ err, userId: user.id }, 'new device notice failed'); }
    }
    return { user: fresh, tokens, ...(remembered ? { device: remembered } : {}) };
  }

  /**
   * Rotate a refresh token. A replayed token, any the session handed out
   * before the current one, revokes the whole session. With
   * `sessionSliding` the session's expiry moves to now + refresh TTL, never past sign-in +
   * `sessionMaxLifetimeMs`; otherwise it keeps the expiry set at sign-in (the default).
   * @param {string} refreshToken
   * @param {Ctx} ctx
   * @returns {Promise<{ user: UserRow, tokens: TokenPair }>}
   */
  async refresh(refreshToken, ctx) {
    const now = this.now();
    const found = this.sessions.findByToken(refreshToken);
    if (!found) throw new AuthError('INVALID_TOKEN', 'refresh token is invalid');
    const { session, current } = found;
    if (session.revoked_at !== null) throw new AuthError('INVALID_TOKEN', 'session has been revoked');
    if (!current) {
      this.db.transaction(() => {
        this.sessions.revoke(session.id, now);
        this.events.record({ userId: session.user_id, type: 'session.reuse_detected', ip: ctx.ip, meta: { sessionId: session.id } }, now);
      });
      this.log.warn({ userId: session.user_id, sessionId: session.id, ip: ctx.ip }, 'refresh token reuse detected, session revoked');
      throw new AuthError('TOKEN_REUSED', 'refresh token was already used; session revoked');
    }
    if (session.expires_at <= now) {
      this.sessions.revoke(session.id, now);
      throw new AuthError('INVALID_TOKEN', 'session expired');
    }
    const user = this.users.byId(session.user_id);
    if (!user || user.status === 'disabled') {
      this.sessions.revoke(session.id, now);
      throw new AuthError('ACCOUNT_DISABLED', 'account is disabled');
    }
    const { nextRefresh, updated } = this.db.transaction(() => {
      const refreshed = this.sessions.rotate(session.id, { ip: ctx.ip, userAgent: ctx.userAgent, now });
      if (this.options.sessionSliding) {
        const cap = session.created_at + (this.options.sessionMaxLifetimeMs ?? Number.MAX_SAFE_INTEGER);
        this.sessions.extend(session.id, Math.min(now + this.options.refreshTtlMs, cap));
      }
      const row = /** @type {SessionRow} */ (this.sessions.byId(session.id));
      this.events.record({ userId: user.id, type: 'session.refreshed', ip: ctx.ip, meta: { sessionId: session.id } }, now);
      return { nextRefresh: refreshed, updated: row };
    });
    return { user, tokens: await this.#tokenPair(user, updated, nextRefresh) };
  }

  /**
   * Revoke the session that owns this refresh token. Idempotent.
   * @param {string} refreshToken
   * @param {Ctx} ctx
   */
  logout(refreshToken, ctx) {
    const found = this.sessions.findByToken(refreshToken);
    if (!found) return;
    const now = this.now();
    this.db.transaction(() => {
      if (this.sessions.revoke(found.session.id, now)) {
        this.events.record({ userId: found.session.user_id, type: 'logout', ip: ctx.ip, meta: { sessionId: found.session.id } }, now);
      }
    });
  }

  /**
   * Validate an access token and confirm its session and user are still live.
   * @param {string} accessToken
   * @returns {Promise<{ active: boolean, claims?: Awaited<ReturnType<JwtSigner['verify']>>, reason?: string }>}
   */
  async introspect(accessToken) {
    let claims;
    try {
      claims = await this.jwt.verify(accessToken);
    } catch (err) {
      return { active: false, reason: /** @type {{ code?: string }} */ (err).code ?? 'INVALID' };
    }
    const session = this.sessions.byId(claims.sid);
    if (!session || session.revoked_at !== null) return { active: false, claims, reason: 'SESSION_REVOKED' };
    const user = this.users.byId(claims.sub);
    if (!user || user.status !== 'active') return { active: false, claims, reason: 'ACCOUNT_DISABLED' };
    return { active: true, claims };
  }

  /**
   * @param {string} userId
   * @returns {SessionRow[]}
   */
  listSessions(userId) {
    this.#requireUser(userId);
    return this.sessions.activeForUser(userId, this.now());
  }

  /**
   * @param {string} userId
   * @param {string} sessionId
   * @param {Ctx} ctx
   */
  revokeSession(userId, sessionId, ctx) {
    const s = this.sessions.byId(sessionId);
    if (!s || s.user_id !== userId) throw new AuthError('SESSION_NOT_FOUND', 'session not found');
    const now = this.now();
    this.db.transaction(() => {
      if (this.sessions.revoke(sessionId, now)) {
        this.events.record({ userId, type: 'session.revoked', ip: ctx.ip, meta: { sessionId } }, now);
      }
    });
  }

  /**
   * @param {string} userId
   * @param {Ctx} ctx
   * @returns {number} sessions revoked
   */
  revokeAllSessions(userId, ctx) {
    this.#requireUser(userId);
    const now = this.now();
    return this.db.transaction(() => {
      const n = this.sessions.revokeAllForUser(userId, now);
      this.events.record({ userId, type: 'sessions.revoked_all', ip: ctx.ip, meta: { count: n } }, now);
      return n;
    });
  }

  // ---------------------------------------------------------------- passwords

  /**
   * Queue a reset link. Always the same work and the same answer: the queue looks the account up
   * afterwards (see {@link resendVerification}).
   * @param {string} email
   * @param {Ctx} ctx
   */
  forgotPassword(email, ctx) {
    this.mails.request({ kind: 'reset_password', email: UserStore.normalizeEmail(email), ip: ctx.ip });
  }

  /**
   * Set a new password with the mailed link; proves the mailbox, signs out everywhere.
   * @param {{ token: string, password: string }} input
   * @param {Ctx} ctx
   * @returns {Promise<UserRow>}
   */
  resetPassword(input, ctx) {
    return this.#passwordByToken({ purpose: 'reset_password', token: input.token, password: input.password, invalid: 'reset link is invalid or expired' }, (user, now) => {
      this.users.markVerified(user.id, now); // proved control of the mailbox
      this.events.record({ userId: user.id, type: 'password.reset', ip: ctx.ip }, now);
    });
  }

  /**
   * Change password with the current one; revokes every other session and forgets remembered devices.
   * @param {{ userId: string, sessionId: string, currentPassword: string, newPassword: string }} input
   * @param {Ctx} ctx
   * @returns {Promise<void>}
   */
  changePassword(input, ctx) {
    return this.#onCurrent(() => this.#requireUser(input.userId), async (user) => {
      await this.#verifyCredentials(user, input.currentPassword, ctx, { failedEvent: 'password.change_failed' });
      await this.#assertNewPassword(input.newPassword, { email: user.email, user });
      const hash = await this.hasher.hash(input.newPassword);
      const now = this.now();
      this.db.transaction(() => {
        this.#assertCurrent(user);
        // Signed out everywhere while the hashes ran: that decision stands.
        const own = this.sessions.byId(input.sessionId);
        if (!own || own.user_id !== user.id || own.revoked_at !== null) throw new AuthError('INVALID_TOKEN', 'session has been revoked');
        this.#replacePassword(user, hash, now);
        this.#credentialsChanged(user.id, { sessions: 'others', sessionId: own.id }, now);
        this.events.record({ userId: user.id, type: 'password.changed', ip: ctx.ip }, now);
      });
    });
  }

  /**
   * The forced change: the token from `PASSWORD_CHANGE_REQUIRED` and the new password. Clears the
   * requirement; the user then signs in normally.
   * @param {{ changeToken: string, newPassword: string }} input @param {Ctx} ctx
   * @returns {Promise<UserRow>}
   */
  changePasswordWithToken(input, ctx) {
    return this.#passwordByToken({ purpose: 'change_password', token: input.changeToken, password: input.newPassword, invalid: 'change token is invalid or expired; sign in again' }, (user, now) => {
      this.events.record({ userId: user.id, type: 'password.changed', ip: ctx.ip, meta: { via: 'change_token' } }, now);
    });
  }

  /**
   * A new password on the strength of a one-time token. The password is validated before the token is
   * spent, so a typo does not burn the link. Whatever else changed the account's credentials meanwhile
   * has also spent the token.
   * @param {{ purpose: 'reset_password'|'change_password', token: string, password: string, invalid: string }} o
   * @param {(user: UserRow, now: number) => void} record  Runs in the same transaction.
   * @returns {Promise<UserRow>}
   */
  #passwordByToken({ purpose, token, password, invalid }, record) {
    return this.#onCurrent(() => {
      const row = this.tokens.peek(token, purpose, this.now());
      if (!row) throw new AuthError('INVALID_TOKEN', invalid);
      return this.#requireUser(row.user_id);
    }, async (user) => {
      await this.#assertNewPassword(password, { email: user.email, user });
      const hash = await this.hasher.hash(password);
      const now = this.now();
      this.db.transaction(() => {
        this.#assertCurrent(user);
        if (!this.tokens.consume(token, purpose, now)) throw new AuthError('INVALID_TOKEN', invalid);
        this.#replacePassword(user, hash, now);
        this.#credentialsChanged(user.id, { sessions: 'all' }, now);
        record(user, now);
      });
      return this.#requireUser(user.id);
    });
  }

  /** Store a new password the user chose: the replaced hash goes into the history, a forced change is satisfied. @param {UserRow} user @param {string} hash @param {number} now */
  #replacePassword(user, hash, now) {
    this.mfa.rememberPassword(user.id, user.password_hash, this.options.passwordHistory ?? 0, now);
    this.users.setPassword(user.id, hash, now);
    this.users.setMustChangePassword(user.id, false, now);
  }

  // ---------------------------------------------------------------- email address

  /**
   * The signed-out flow: the user proves the password and gets a link at the NEW address. Always
   * resolves quietly: an address already in use gets no mail and no hint, found out only by the queue.
   * @param {{ email: string, password: string, newEmail: string }} input
   * @param {Ctx} ctx
   * @returns {Promise<void>}
   */
  requestEmailChange(input, ctx) {
    return this.#onCurrent(() => this.users.byEmail(input.email), async (found) => {
      const user = await this.#verifyCredentials(found, input.password, ctx, { failedEvent: 'email.change_failed' });
      if (user.status === 'disabled') throw new AuthError('INVALID_CREDENTIALS', 'email or password is incorrect');
      const next = UserStore.normalizeEmail(input.newEmail);
      if (next === user.email) throw new AuthError('INVALID_ARGUMENT', 'that is already the email address of this account');
      this.db.transaction(() => {
        this.#assertCurrent(user);
        this.mails.request({ kind: 'change_email', email: next, userId: user.id, ip: ctx.ip });
      });
    });
  }

  /**
   * The link in that mail: the address changes and counts as verified (the mailbox was proven). The old address is told.
   * @param {string} token
   * @param {Ctx} ctx
   * @returns {Promise<UserRow>}
   */
  async confirmEmailChange(token, ctx) {
    const now = this.now();
    const peek = this.tokens.peek(token, 'change_email', now);
    if (!peek?.payload) throw new AuthError('INVALID_TOKEN', 'confirmation link is invalid or expired');
    const user = this.#requireUser(peek.user_id);
    const next = peek.payload;
    if (this.users.byEmail(next)) throw new AuthError('EMAIL_TAKEN', 'an account with this email already exists');
    const previous = user.email;
    AuthService.#emailUnique(() => this.db.transaction(() => {
      if (!this.tokens.consume(token, 'change_email', now)) throw new AuthError('INVALID_TOKEN', 'confirmation link is invalid or expired');
      this.users.setEmail(user.id, next, now, now);
      this.#credentialsChanged(user.id, { sessions: 'keep', email: true }, now);
      this.events.record({ userId: user.id, type: 'email.changed', ip: ctx.ip }, now);
    }));
    try { await this.mailer.sendNotice({ to: previous, name: user.name, kind: 'email_changed', details: { ip: ctx.ip ?? '' } }); } catch (err) { this.log.error({ err, userId: user.id }, 'email change notice failed'); }
    return this.#requireUser(user.id);
  }

  /**
   * One administrative PATCH: name, status, e-mail, a forced password change and a temporary
   * password change together or not at all (an `EMAIL_TAKEN` on the address leaves the rest
   * untouched). `mustChangePassword: true` and `password` (an administrator-set temporary password,
   * which forces a change automatically) both sign the user out everywhere; the user is mailed. A new
   * address starts unverified and gets a verification mail.
   * Side effects (lifecycle event, mails) follow the commit.
   * @param {string} userId @param {{ name?: string|null, status?: 'active'|'disabled', email?: string, mustChangePassword?: boolean, password?: string }} patch @param {Ctx} ctx
   * @returns {Promise<UserRow>}
   */
  adminPatch(userId, patch, ctx) {
    return this.#onCurrent(() => this.#requireUser(userId), (user) => this.#applyPatch(user, patch, ctx));
  }

  /** @param {UserRow} user @param {{ name?: string|null, status?: 'active'|'disabled', email?: string, mustChangePassword?: boolean, password?: string }} patch @param {Ctx} ctx @returns {Promise<UserRow>} */
  async #applyPatch(user, patch, ctx) {
    const userId = user.id;
    const next = patch.email !== undefined ? UserStore.normalizeEmail(patch.email) : undefined;
    const emailChanged = next !== undefined && next !== user.email;
    if (emailChanged && this.users.byEmail(next)) throw new AuthError('EMAIL_TAKEN', 'an account with this email already exists');
    const statusChanged = patch.status !== undefined && patch.status !== user.status;
    if (patch.password !== undefined) await this.#assertNewPassword(patch.password, { email: next ?? user.email, user });
    const tempHash = patch.password !== undefined ? await this.hasher.hash(patch.password) : null;
    const forceChange = patch.mustChangePassword === true || tempHash !== null;
    const waived = !forceChange && patch.mustChangePassword === false && user.must_change_password === 1;
    const disabled = statusChanged && patch.status === 'disabled';
    const now = this.now();
    AuthService.#emailUnique(() => this.db.transaction(() => {
      this.#assertCurrent(user);
      if (patch.name !== undefined) this.users.setName(userId, patch.name, now);
      if (tempHash !== null) {
        this.#replacePassword(user, tempHash, now);
        this.events.record({ userId, type: 'password.reset', ip: ctx.ip, meta: { by: 'admin' } }, now);
      }
      if (forceChange) {
        this.users.setMustChangePassword(userId, true, now);
        this.events.record({ userId, type: 'password.change_required', ip: ctx.ip, meta: { by: 'admin' } }, now);
      } else if (waived) {
        this.users.setMustChangePassword(userId, false, now);
        this.events.record({ userId, type: 'password.change_waived', ip: ctx.ip, meta: { by: 'admin' } }, now);
      }
      if (statusChanged && patch.status) {
        this.users.setStatus(userId, patch.status, now);
        this.events.record({ userId, type: disabled ? 'account.disabled' : 'account.enabled', ip: ctx.ip }, now);
      }
      if (emailChanged) {
        this.users.setEmail(userId, next, null, now);
        this.events.record({ userId, type: 'email.changed', ip: ctx.ip, meta: { by: 'admin' } }, now);
      }
      // The new address is unverified: where that bars a sign-in, open sessions may not outlive it either.
      const signOut = forceChange || disabled || (emailChanged && this.options.loginRequiresVerifiedEmail);
      if (signOut || waived || emailChanged) this.#credentialsChanged(userId, { sessions: signOut ? 'all' : 'keep', email: emailChanged }, now);
    }));
    if (statusChanged) this.publisher.publish(disabled ? 'auth.user.disabled' : 'auth.user.enabled', { id: userId });
    if (emailChanged) await this.#sendVerification(this.#requireUser(userId));
    if (forceChange) await this.#notice(this.#requireUser(userId), 'password_change_required', ctx);
    return this.#requireUser(userId);
  }

  /**
   * Administration: clear the account-wide lock and failure counter and every per-address lock, so
   * the owner can try again now instead of waiting out `LOGIN_LOCKOUT_MIN`.
   * @param {string} userId @param {Ctx} ctx @returns {UserRow}
   */
  adminUnlock(userId, ctx) {
    const user = this.#requireUser(userId);
    const now = this.now();
    this.db.transaction(() => {
      this.users.unlock(userId, now);
      this.guard.clearUser(userId);
      this.events.record({ userId, type: 'user.unlocked', ip: ctx.ip, meta: { by: 'admin', wasLocked: user.locked_until !== null && user.locked_until > now } }, now);
    });
    return this.#requireUser(userId);
  }

  // ---------------------------------------------------------------- remembered devices

  /** @param {string} userId @returns {DeviceRow[]} */
  listDevices(userId) {
    this.#requireUser(userId);
    return this.mfa.devicesForUser(userId, this.now());
  }

  /** @param {string} userId @param {string} deviceId @param {Ctx} ctx */
  forgetDevice(userId, deviceId, ctx) {
    this.#requireUser(userId);
    const now = this.now();
    this.db.transaction(() => {
      if (!this.mfa.forgetDevice(userId, deviceId)) throw new AuthError('DEVICE_NOT_FOUND', 'remembered device not found');
      this.events.record({ userId, type: 'mfa.device_forgotten', ip: ctx.ip, meta: { deviceId } }, now);
    });
  }

  /** @param {string} userId @param {Ctx} ctx @returns {number} devices forgotten */
  forgetAllDevices(userId, ctx) {
    this.#requireUser(userId);
    const now = this.now();
    return this.db.transaction(() => {
      const n = this.mfa.forgetAllDevices(userId);
      this.events.record({ userId, type: 'mfa.devices_forgotten', ip: ctx.ip, meta: { count: n } }, now);
      return n;
    });
  }

  /**
   * Run a write that may hit `users.email`'s UNIQUE index when two requests race past the `byEmail`
   * check; the constraint error becomes the same `409 EMAIL_TAKEN` the check would have given.
   * @template T @param {() => T} fn @returns {T}
   */
  static #emailUnique(fn) {
    try {
      return fn();
    } catch (err) {
      if (err instanceof Error && /UNIQUE constraint failed: users\.email/.test(err.message)) throw new AuthError('EMAIL_TAKEN', 'an account with this email already exists');
      throw err;
    }
  }

  // ---------------------------------------------------------------- personal data

  /**
   * Everything stored about one person, for a data-subject request: the profile and every table that names
   * them, ended sessions included as long as they are kept. Left out are the secrets that prove who they
   * are (password hashes, the TOTP secret, recovery codes, token hashes and keys), which are no
   * information about them, and copies of what is listed here (audit outbox, stored idempotent answers).
   * @param {string} userId
   */
  exportUser(userId) {
    const user = this.#requireUser(userId);
    const iso = (/** @type {number|null} */ ms) => (ms === null ? null : new Date(ms).toISOString());
    const ip = (/** @type {string|null} */ addr) => (addr === 'unknown' ? null : addr);
    return {
      exportedAt: new Date(this.now()).toISOString(),
      user: { id: user.id, email: user.email, name: user.name, status: user.status, emailVerifiedAt: iso(user.email_verified_at), passwordChangedAt: iso(user.password_changed_at), mustChangePassword: user.must_change_password === 1, failedLogins: user.failed_logins, lockedUntil: iso(user.locked_until), createdAt: iso(user.created_at), updatedAt: iso(user.updated_at), mfaEnabled: user.mfa_enabled_at !== null, mfaEnabledAt: iso(user.mfa_enabled_at), recoveryCodesLeft: this.mfa.recoveryCodesLeft(userId) },
      sessions: this.sessions.allForUser(userId).map((x) => ({ id: x.id, ip: x.ip, userAgent: x.user_agent, createdAt: iso(x.created_at), lastUsedAt: iso(x.last_used_at), expiresAt: iso(x.expires_at), revokedAt: iso(x.revoked_at) })),
      passkeys: this.passkeys.forUser(userId).map((p) => ({ id: p.id, name: p.name, credentialId: p.credential_id, publicKey: JSON.parse(p.public_key), transports: JSON.parse(p.transports), signCount: p.sign_count, backedUp: p.backed_up === 1, createdAt: iso(p.created_at), lastUsedAt: iso(p.last_used_at) })),
      rememberedDevices: this.mfa.allDevicesForUser(userId).map((d) => ({ id: d.id, ip: d.ip, userAgent: d.user_agent, createdAt: iso(d.created_at), lastUsedAt: iso(d.last_used_at), expiresAt: iso(d.expires_at) })),
      knownDevices: this.guard.devicesForUser(userId).map((d) => ({ userAgentHash: d.device, firstAt: iso(d.first_at), lastAt: iso(d.last_at) })),
      failedSignIns: this.guard.failuresForUser(userId).map((f) => ({ ip: ip(f.ip), failures: f.failures, lockouts: f.lockouts, lockedUntil: iso(f.locked_until), lastAt: iso(f.last_at) })),
      links: this.tokens.forUser(userId).map((l) => ({ purpose: l.purpose, email: l.payload, createdAt: iso(l.created_at), expiresAt: iso(l.expires_at), usedAt: iso(l.used_at) })),
      pendingMails: this.mails.about(userId, user.email).map((m) => ({ kind: m.kind, email: m.email, ip: m.ip, createdAt: iso(m.created_at), expiresAt: iso(m.expires_at) })),
      events: this.#allEvents(userId).map((e) => ({ type: e.type, ip: e.ip, meta: e.meta ? JSON.parse(e.meta) : null, at: iso(e.at) })),
    };
  }

  /** Every stored event of a user, newest first, paged so a long history is complete, not capped. @param {string} userId */
  #allEvents(userId) {
    /** @type {import('../store/event-store.js').EventRow[]} */
    const out = [];
    let beforeId = Number.MAX_SAFE_INTEGER;
    for (;;) {
      const page = this.events.forUser(userId, { limit: 1_000, beforeId });
      out.push(...page);
      const last = page.at(-1);
      if (page.length < 1_000 || !last) return out;
      beforeId = last.id;
    }
  }

  /**
   * Erase the person but keep the account row: the address becomes an unusable placeholder, the name,
   * password, sessions, tokens, queued mails, stored idempotent answers and recorded addresses go. The id stays so events and other services'
   * references still resolve. Irreversible.
   * @param {string} userId @param {Ctx} ctx
   */
  async anonymize(userId, ctx) {
    this.#requireUser(userId);
    const unusable = await this.hasher.hash(randomBytes(32).toString('hex'));
    // The random part keeps the placeholder free: nobody can register it beforehand for a known id.
    const placeholder = `anonymized-${userId}-${randomBytes(6).toString('hex')}@anonymized.invalid`;
    const now = this.now();
    this.db.transaction(() => {
      const { email } = this.#requireUser(userId);
      this.users.anonymize(userId, placeholder, unusable, now);
      this.sessions.removeAllForUser(userId);
      this.tokens.removeAll(userId);
      this.mails.forget(userId, email);
      this.replays.forgetUser(userId);
      this.events.scrub(userId);
      this.guard.purgeUser(userId);
      this.mfa.purgeUser(userId);
      this.passkeys.removeAll(userId);
      this.passkeys.clearChallenges(userId);
      this.events.record({ userId, type: 'account.anonymized', ip: ctx.ip }, now);
    });
    this.publisher.publish('auth.user.anonymized', { id: userId });
  }

  // ---------------------------------------------------------------- MFA

  /**
   * Start (or restart) enrolment: a new secret, stored sealed and not yet active. The password is
   * checked first (through the sign-in lockout): a stolen access token alone must not be able to
   * bind the account to an attacker's authenticator.
   * @param {string} userId @param {string} password @param {Ctx} ctx
   * @returns {Promise<{ secret: string, otpauthUrl: string }>}
   */
  async mfaSetup(userId, password, ctx) {
    const box = this.#requireMfaBox();
    return this.#onCurrent(() => this.#requireUser(userId), async (user) => {
      await this.#verifyCredentials(user, password, ctx, { failedEvent: 'mfa.setup_failed' });
      if (user.mfa_enabled_at !== null) throw new AuthError('MFA_ALREADY_ENABLED', 'MFA is already on; turn it off first to enrol a new device');
      const secret = Totp.generateSecret();
      const now = this.now();
      this.db.transaction(() => {
        this.#assertCurrent(user); // a pending secret written over an enabled one would turn MFA off
        this.mfa.setPending(userId, box.seal(secret), now);
        this.events.record({ userId, type: 'mfa.setup_started', ip: ctx.ip }, now);
      });
      return { secret, otpauthUrl: Totp.uri({ secret, account: user.email, issuer: this.options.mfaIssuer ?? 'atc-auth' }) };
    });
  }

  /**
   * Finish enrolment with the password and a code from the app; answers the recovery codes (shown once).
   * @param {string} userId @param {{ password: string, code: string }} input @param {Ctx} ctx
   * @returns {Promise<string[]>}
   */
  async mfaEnable(userId, input, ctx) {
    const box = this.#requireMfaBox();
    return this.#onCurrent(() => this.#requireUser(userId), async (user) => {
      await this.#verifyCredentials(user, input.password, ctx, { failedEvent: 'mfa.enable_failed' });
      if (user.mfa_enabled_at !== null) throw new AuthError('MFA_ALREADY_ENABLED', 'MFA is already on');
      const now = this.now();
      const codes = this.db.transaction(() => {
        this.#assertCurrent(user);
        const row = this.mfa.get(userId);
        if (!row) throw new AuthError('MFA_SETUP_REQUIRED', 'start the setup first');
        const step = Totp.verify(box.open(row.secret), input.code, now);
        if (step === null) return null;
        this.mfa.enable(userId, step, now);
        this.#credentialsChanged(userId, { sessions: 'keep' }, now);
        this.events.record({ userId, type: 'mfa.enabled', ip: ctx.ip }, now);
        return this.mfa.replaceRecoveryCodes(userId);
      });
      if (!codes) this.#failSecondFactor(user, ctx, 'mfa.enable_failed', now);
      await this.#notice(user, 'mfa_enabled', ctx);
      return codes;
    });
  }

  /**
   * Turn MFA off: the password (through the shared lockout) and a current code or a recovery code.
   * @param {string} userId @param {{ password: string, code: string }} input @param {Ctx} ctx
   * @returns {Promise<void>}
   */
  mfaDisable(userId, input, ctx) {
    return this.#onCurrent(() => this.#requireUser(userId), async (user) => {
      await this.#verifyCredentials(user, input.password, ctx, { failedEvent: 'mfa.disable_failed' });
      if (user.mfa_enabled_at === null) throw new AuthError('MFA_NOT_ENABLED', 'MFA is not on');
      const now = this.now();
      const done = this.db.transaction(() => {
        this.#assertCurrent(user);
        if (!this.#checkSecondFactor(userId, input.code, now)) return false;
        this.mfa.remove(userId);
        this.#credentialsChanged(userId, { sessions: 'keep' }, now);
        this.events.record({ userId, type: 'mfa.disabled', ip: ctx.ip }, now);
        return true;
      });
      if (!done) this.#failSecondFactor(user, ctx, 'mfa.disable_failed', now);
      await this.#notice(user, 'mfa_disabled', ctx);
    });
  }

  /**
   * New recovery codes (the old ones stop working), confirmed with the password and a current TOTP code.
   * @param {string} userId @param {{ password: string, code: string }} input @param {Ctx} ctx
   * @returns {Promise<string[]>}
   */
  async mfaRecoveryCodes(userId, input, ctx) {
    const box = this.#requireMfaBox();
    return this.#onCurrent(() => this.#requireUser(userId), async (user) => {
      await this.#verifyCredentials(user, input.password, ctx, { failedEvent: 'mfa.recovery_codes_failed' });
      if (user.mfa_enabled_at === null) throw new AuthError('MFA_NOT_ENABLED', 'MFA is not on');
      const now = this.now();
      const codes = this.db.transaction(() => {
        this.#assertCurrent(user);
        const row = this.mfa.get(userId);
        const step = row ? Totp.verify(box.open(row.secret), input.code, now) : null;
        if (step === null || !this.mfa.useStep(userId, step)) return null;
        this.#credentialsChanged(userId, { sessions: 'keep' }, now);
        this.events.record({ userId, type: 'mfa.recovery_codes_replaced', ip: ctx.ip }, now);
        return this.mfa.replaceRecoveryCodes(userId);
      });
      return codes ?? this.#failSecondFactor(user, ctx, 'mfa.recovery_codes_failed', now);
    });
  }

  /**
   * Administration: remove a user's MFA (lost device, no recovery codes left). The user is told by mail.
   * @param {string} userId @param {Ctx} ctx
   */
  async adminResetMfa(userId, ctx) {
    const user = this.#requireUser(userId);
    if (user.mfa_enabled_at === null && !this.mfa.get(userId)) throw new AuthError('MFA_NOT_ENABLED', 'MFA is not on');
    const now = this.now();
    this.db.transaction(() => {
      this.mfa.remove(userId);
      this.#credentialsChanged(userId, { sessions: 'keep' }, now);
      this.events.record({ userId, type: 'mfa.reset', ip: ctx.ip, meta: { by: 'admin' } }, now);
    });
    await this.#notice(user, 'mfa_reset', ctx);
  }

  // ---------------------------------------------------------------- passkeys (WebAuthn)

  /**
   * Start registering a passkey for the signed-in user: the password is checked first (a leaked
   * access token must not be able to bind an attacker's authenticator), then a one-time challenge
   * is handed out inside `PublicKeyCredentialCreationOptions` (binary fields base64url, ready for
   * `PublicKeyCredential.parseCreationOptionsFromJSON`).
   * @param {string} userId @param {string} password @param {Ctx} ctx
   */
  async passkeyRegistrationOptions(userId, password, ctx) {
    const rp = this.#requireRp();
    const ttlMs = this.options.passkeyChallengeTtlMs ?? 300_000;
    const challenge = randomBytes(WebAuthn.CHALLENGE_BYTES);
    const user = await this.#onCurrent(() => this.#requireUser(userId), async (current) => {
      await this.#verifyCredentials(current, password, ctx, { failedEvent: 'passkey.failed' });
      this.db.transaction(() => {
        this.#assertCurrent(current);
        this.passkeys.issueChallenge({ challenge, userId, kind: 'register', ttlMs }, this.now());
      });
      return current;
    });
    return {
      rp: { id: rp.rpId, name: this.options.mfaIssuer ?? 'atc-auth' },
      user: { id: Buffer.from(user.id).toString('base64url'), name: user.email, displayName: user.name ?? user.email },
      challenge: challenge.toString('base64url'),
      pubKeyCredParams: [{ type: 'public-key', alg: Cose.ES256 }, { type: 'public-key', alg: Cose.RS256 }],
      timeout: ttlMs,
      excludeCredentials: this.passkeys.forUser(userId).map((p) => ({ type: 'public-key', id: p.credential_id, transports: JSON.parse(p.transports) })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      attestation: 'none',
    };
  }

  /**
   * Finish registering: verify the attestation response against the challenge and store the credential.
   * @param {string} userId @param {{ name?: string|null, credential: PasskeyCredential }} input @param {Ctx} ctx
   * @returns {Promise<PasskeyRow>}
   */
  async registerPasskey(userId, input, ctx) {
    const rp = this.#requireRp();
    const user = this.#requireUser(userId);
    const now = this.now();
    const reg = this.#webauthn(userId, ctx, () => {
      const clientDataJSON = AuthService.#b64(input.credential.response.clientDataJSON, 'clientDataJSON');
      const attestationObject = AuthService.#b64(input.credential.response.attestationObject, 'attestationObject');
      const client = WebAuthn.clientData(clientDataJSON, 'webauthn.create', rp.rpOrigins);
      const ch = this.passkeys.takeChallenge(client.challenge, 'register', now);
      if (!ch || ch.user_id !== userId) throw new WebAuthnError('challenge', 'challenge unknown, expired or issued to another user');
      const r = WebAuthn.verifyRegistration({ clientDataJSON, attestationObject, rpId: rp.rpId, requireUv: false });
      if (r.credentialId !== input.credential.id || (input.credential.rawId !== undefined && input.credential.rawId !== r.credentialId)) throw new WebAuthnError('credential_id', 'credential id does not match the attested credential');
      return r;
    });
    if (this.passkeys.byCredentialId(reg.credentialId)) throw new AuthError('PASSKEY_EXISTS', 'this authenticator is already registered');
    const transports = (input.credential.response.transports ?? []).filter((t) => typeof t === 'string' && t.length <= 32).slice(0, 8);
    const name = input.name?.trim() || null;
    const row = this.db.transaction(() => {
      const created = this.passkeys.create({ userId, credentialId: reg.credentialId, publicKey: reg.publicKey, alg: reg.alg, signCount: reg.signCount, transports, name, backedUp: reg.backedUp }, now);
      this.events.record({ userId, type: 'passkey.added', ip: ctx.ip, meta: { passkeyId: created.id, alg: reg.alg, format: reg.format, aaguid: reg.aaguid, userVerified: reg.userVerified } }, now);
      return created;
    });
    await this.#notice(user, 'passkey_added', ctx, name ? { name } : {});
    return row;
  }

  /**
   * Challenge for a passkey sign-in. With `mfaToken` (the password step passed) the passkey is the
   * second factor and the user's own credentials are listed; without it the browser must offer a
   * discoverable credential and `PASSKEY_PASSWORDLESS` must be on.
   * @param {{ mfaToken?: string }} input @param {Ctx} ctx
   */
  passkeySigninOptions(input, ctx) {
    const rp = this.#requireRp();
    const now = this.now();
    /** @type {string|null} */
    let userId = null;
    /** @type {PasskeyRow[]} */
    let allow = [];
    if (input.mfaToken) {
      const challenge = this.mfa.challenge(input.mfaToken, now);
      if (!challenge) throw new AuthError('INVALID_TOKEN', 'sign-in step expired; start again with the password');
      userId = challenge.user_id;
      allow = this.passkeys.forUser(userId);
      if (allow.length === 0) throw new AuthError('PASSKEY_NOT_FOUND', 'this account has no passkey; use a code');
    } else if (!this.options.passkeyPasswordless) {
      throw new AuthError('PASSKEY_NOT_ALLOWED', 'passwordless sign-in is off on this server (PASSKEY_PASSWORDLESS)');
    }
    void ctx;
    const ttlMs = this.options.passkeyChallengeTtlMs ?? 300_000;
    const challenge = randomBytes(WebAuthn.CHALLENGE_BYTES);
    this.passkeys.issueChallenge({ challenge, userId, kind: 'signin', ttlMs }, now);
    return {
      challenge: challenge.toString('base64url'),
      rpId: rp.rpId,
      timeout: ttlMs,
      userVerification: userId ? 'preferred' : 'required',
      allowCredentials: allow.map((p) => ({ type: 'public-key', id: p.credential_id, transports: JSON.parse(p.transports) })),
    };
  }

  /**
   * Sign in with a passkey assertion: as the second factor after the password (`mfaToken`) or, when
   * allowed, on its own with user verification. A signature counter that did not move forward is
   * treated as a cloned authenticator: the sign-in is refused and recorded.
   * @param {{ credential: PasskeyCredential, mfaToken?: string, rememberDevice?: boolean }} input @param {Ctx} ctx
   * @returns {Promise<SignIn>}
   */
  async loginPasskey(input, ctx) {
    const rp = this.#requireRp();
    const now = this.now();
    const clientDataJSON = AuthService.#b64(input.credential.response.clientDataJSON, 'clientDataJSON');
    const authenticatorData = AuthService.#b64(input.credential.response.authenticatorData, 'authenticatorData');
    const signature = AuthService.#b64(input.credential.response.signature, 'signature');
    const client = this.#webauthn(null, ctx, () => WebAuthn.clientData(clientDataJSON, 'webauthn.get', rp.rpOrigins));
    const ch = this.passkeys.takeChallenge(client.challenge, 'signin', now);
    const passkey = this.passkeys.byCredentialId(input.credential.id);
    if (!ch || !passkey) {
      this.events.record({ userId: passkey?.user_id ?? null, type: 'passkey.failed', ip: ctx.ip, meta: { reason: ch ? 'unknown_credential' : 'challenge' } }, now);
      throw new AuthError('PASSKEY_INVALID', ch ? 'unknown credential' : 'challenge unknown or expired; start again', { reason: ch ? 'unknown_credential' : 'challenge' });
    }
    const user = this.#requireUser(passkey.user_id);
    /** @type {string|null} */
    let mfaChallengeHash = null;
    let method = 'passkey';
    if (input.mfaToken) {
      const challenge = this.mfa.challenge(input.mfaToken, now);
      if (!challenge) throw new AuthError('INVALID_TOKEN', 'sign-in step expired; start again with the password');
      if (challenge.user_id !== user.id || ch.user_id !== user.id) throw new AuthError('PASSKEY_INVALID', 'this passkey belongs to another account', { reason: 'user_mismatch' });
      mfaChallengeHash = challenge.token_hash;
      method = 'password+passkey';
    } else {
      if (!this.options.passkeyPasswordless) throw new AuthError('PASSKEY_NOT_ALLOWED', 'passwordless sign-in is off on this server (PASSKEY_PASSWORDLESS)');
      if (ch.user_id !== null) throw new AuthError('PASSKEY_INVALID', 'this challenge was issued for a second-factor sign-in', { reason: 'challenge_kind' });
      const handle = input.credential.response.userHandle;
      if (handle && Buffer.from(handle, 'base64url').toString() !== user.id) throw new AuthError('PASSKEY_INVALID', 'user handle does not match the credential', { reason: 'user_handle' });
    }
    this.#assertNotLocked(user, ctx, 'passkey.failed');
    const result = this.#webauthn(user.id, ctx, () => WebAuthn.verifyAssertion({
      clientDataJSON, authenticatorData, signature, publicKey: JSON.parse(passkey.public_key), alg: passkey.alg, rpId: rp.rpId, requireUv: mfaChallengeHash === null,
    }), { passkeyId: passkey.id });
    if (result.signCount <= passkey.sign_count && !(result.signCount === 0 && passkey.sign_count === 0)) {
      this.events.record({ userId: user.id, type: 'passkey.counter_regressed', ip: ctx.ip, meta: { passkeyId: passkey.id, stored: passkey.sign_count, presented: result.signCount } }, now);
      throw new AuthError('PASSKEY_INVALID', 'signature counter did not increase; the authenticator may have been cloned', { reason: 'counter' });
    }
    this.db.transaction(() => {
      this.passkeys.used(passkey.id, result.signCount, result.backedUp, now);
      if (mfaChallengeHash) this.mfa.deleteChallenge(mfaChallengeHash);
      this.events.record({ userId: user.id, type: 'passkey.used', ip: ctx.ip, meta: { passkeyId: passkey.id, userVerified: result.userVerified } }, now);
    });
    return this.#startSession(user, ctx, null, { method, remember: mfaChallengeHash !== null && input.rememberDevice === true });
  }

  /** @param {string} userId @returns {PasskeyRow[]} */
  listPasskeys(userId) {
    this.#requireUser(userId);
    return this.passkeys.forUser(userId);
  }

  /** Remove a passkey (the user's own request through the backend, or administration). The user is mailed. @param {string} userId @param {string} passkeyId @param {Ctx} ctx */
  async removePasskey(userId, passkeyId, ctx) {
    const user = this.#requireUser(userId);
    const row = this.passkeys.byId(passkeyId);
    if (!row || row.user_id !== userId) throw new AuthError('PASSKEY_NOT_FOUND', 'passkey not found');
    const now = this.now();
    this.db.transaction(() => {
      this.passkeys.remove(userId, passkeyId);
      this.events.record({ userId, type: 'passkey.removed', ip: ctx.ip, meta: { passkeyId } }, now);
    });
    await this.#notice(user, 'passkey_removed', ctx, row.name ? { name: row.name } : {});
  }

  #requireRp() {
    const { rpId, rpOrigins } = this.options;
    if (!rpId || !rpOrigins?.length) throw new AuthError('PASSKEY_UNAVAILABLE', 'passkeys are not configured on this server (RP_ID, RP_ORIGINS)');
    return { rpId, rpOrigins };
  }

  /**
   * Run a WebAuthn parse/verify step; a {@link WebAuthnError} is recorded as `passkey.failed` and
   * becomes `400 PASSKEY_INVALID` with its reason. Signature failures are not guessable, so they do
   * not count toward the lockout.
   * @template T @param {string|null} userId @param {Ctx} ctx @param {() => T} fn @param {Record<string, unknown>} [meta] @returns {T}
   */
  #webauthn(userId, ctx, fn, meta = {}) {
    try {
      return fn();
    } catch (err) {
      if (!(err instanceof WebAuthnError)) throw err;
      this.events.record({ userId, type: 'passkey.failed', ip: ctx.ip, meta: { ...meta, reason: err.reason } }, this.now());
      throw new AuthError('PASSKEY_INVALID', err.message, { reason: err.reason });
    }
  }

  /** @param {unknown} value @param {string} field */
  static #b64(value, field) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new AuthError('INVALID_ARGUMENT', `credential.response.${field} must be base64url`);
    return Buffer.from(value, 'base64url');
  }

  // ---------------------------------------------------------------- administration

  /**
   * @param {string} userId
   * @param {Ctx} ctx
   */
  deleteUser(userId, ctx) {
    const { email } = this.#requireUser(userId);
    this.db.transaction(() => {
      this.mails.forget(userId, email);
      this.replays.forgetUser(userId);
      this.users.remove(userId);
      this.events.record({ userId, type: 'account.deleted', ip: ctx.ip }, this.now());
    });
    this.publisher.publish('auth.user.deleted', { id: userId });
  }

  // ---------------------------------------------------------------- internals

  /**
   * Run `work` on an account and, when `#assertCurrent` finds inside its transaction that the account
   * changed while a hash ran, start over on the account as it is now. So a password that a reset just
   * replaced is refused, a sign-in that raced MFA being turned on asks for the code, and two sign-ins
   * that rehash the same password both succeed.
   * @template {UserRow|undefined} U @template T
   * @param {() => U} load  Reads the account; may refuse (unknown user, spent token).
   * @param {(user: U) => Promise<T>} work
   * @returns {Promise<T>}
   */
  async #onCurrent(load, work) {
    for (let round = 0; round < AuthService.MAX_ROUNDS; round += 1) {
      try {
        return await work(load());
      } catch (err) {
        if (!(err instanceof StaleAccount)) throw err;
      }
    }
    throw new AuthError('ACCOUNT_CHANGED', 'the account kept changing while the request ran; try again');
  }

  /**
   * First statement of a transaction that writes on the strength of an earlier read: the account must
   * still have the password hash, status, address and flags the caller decided on.
   * @param {UserRow} user
   */
  #assertCurrent(user) {
    const row = this.users.byId(user.id);
    if (!row || AuthService.#DECIDING.some((c) => row[c] !== user[c])) throw new StaleAccount();
  }

  static MAX_ROUNDS = 3;
  static #DECIDING = /** @type {const} */ (['password_hash', 'status', 'must_change_password', 'email', 'email_verified_at', 'mfa_enabled_at']);

  /**
   * Called in the transaction of every change to a password, an address, MFA or the right to sign in.
   * What was handed out on the strength of the old credentials stops working: reset, change and
   * address-change links (also the ones still queued), half-finished sign-ins, open passkey challenges
   * and remembered devices. A verification link only proves the address it was sent to, so it goes with
   * the address (`email`), not with the password. Sessions depend on the path: a replaced password or
   * a disabled account ends them, a new address or an MFA change by itself does not.
   * @param {string} userId
   * @param {{ sessions: 'all'|'keep', email?: boolean } | { sessions: 'others', sessionId: string, email?: boolean }} o
   * @param {number} now
   */
  #credentialsChanged(userId, o, now) {
    this.tokens.invalidate(userId, 'change_password', now);
    /** @type {import('../types.js').MailKind[]} */
    const kinds = o.email ? ['reset_password', 'change_email', 'verify_email'] : ['reset_password', 'change_email'];
    for (const kind of kinds) {
      this.tokens.invalidate(userId, kind, now);
      this.mails.cancel(userId, kind);
    }
    this.mfa.clearChallenges(userId);
    this.mfa.forgetAllDevices(userId);
    this.passkeys.clearChallenges(userId);
    if (o.sessions === 'all') this.sessions.revokeAllForUser(userId, now);
    if (o.sessions === 'others') for (const s of this.sessions.activeForUser(userId, now)) if (s.id !== o.sessionId) this.sessions.revoke(s.id, now);
  }

  /**
   * The account rules every sign-in path must pass once its factors are proven, the passkey ones
   * included: not disabled, and verified when `LOGIN_REQUIRES_VERIFIED_EMAIL` says so.
   * @param {UserRow} user @param {Ctx} ctx
   */
  #assertMaySignIn(user, ctx) {
    const refuse = (/** @type {string} */ reason, /** @type {AuthError} */ err) => {
      this.events.record({ userId: user.id, type: 'login.failed', ip: ctx.ip, meta: { reason } }, this.now());
      throw err;
    };
    if (user.status === 'disabled') refuse('disabled', new AuthError('ACCOUNT_DISABLED', 'account is disabled'));
    if (this.options.loginRequiresVerifiedEmail && user.email_verified_at === null) refuse('unverified', new AuthError('EMAIL_NOT_VERIFIED', 'verify your email before signing in'));
  }

  /** Refuse while the account or this address is locked. @param {UserRow} user @param {Ctx} ctx @param {string} failedEvent */
  #assertNotLocked(user, ctx, failedEvent) {
    const now = this.now();
    const until = Math.max(user.locked_until ?? 0, this.guard.lockedUntil(user.id, ctx.ip ?? 'unknown', now) ?? 0);
    if (until <= now) return;
    this.events.record({ userId: user.id, type: failedEvent, ip: ctx.ip, meta: { reason: 'locked' } }, now);
    throw new AuthError('ACCOUNT_LOCKED', 'too many failed attempts, try again later', { retryAfterSec: Math.ceil((until - now) / 1000) });
  }

  /**
   * Signing takes a moment; a session revoked meanwhile gets no access token, which would stay valid
   * for resource servers that only check the signature.
   * @param {UserRow} user
   * @param {SessionRow} session
   * @param {string} refreshToken
   * @returns {Promise<TokenPair>}
   */
  async #tokenPair(user, session, refreshToken) {
    const access = await this.jwt.sign({ sub: user.id, sid: session.id, email: user.email, email_verified: user.email_verified_at !== null }, this.now());
    if (this.sessions.byId(session.id)?.revoked_at !== null) throw new AuthError('INVALID_TOKEN', 'session has been revoked');
    return { accessToken: access.token, accessTokenExpiresAt: access.expiresAt, refreshToken, refreshTokenExpiresAt: session.expires_at, sessionId: session.id };
  }

  /**
   * @param {UserRow} user
   * @returns {Promise<boolean>} whether the mail was accepted by notify
   */
  async #sendVerification(user) {
    const token = this.tokens.issue({ userId: user.id, purpose: 'verify_email', ttlMs: this.options.verifyTtlMs, payload: user.email }, this.now());
    try {
      await this.mailer.sendEmailVerification({
        to: user.email, name: user.name, url: this.options.verifyUrlTemplate.replace('{token}', encodeURIComponent(token)),
        expiresInMinutes: Math.round(this.options.verifyTtlMs / 60_000),
      });
      return true;
    } catch (err) {
      this.log.error({ err, userId: user.id }, 'verification email failed');
      return false;
    }
  }

  /**
   * Every rule a new password must pass: the policy, not one of the account's recent passwords
   * (current included), and, when the check is on, not in a known breach.
   * @param {string} password
   * @param {{ email: string, user?: UserRow }} o
   */
  async #assertNewPassword(password, { email, user }) {
    const problems = this.policy.problems(password, { email });
    if (!problems.length && user) {
      const keep = this.options.passwordHistory ?? 0;
      const previous = keep > 0 ? [user.password_hash, ...this.mfa.recentPasswords(user.id, keep - 1)] : [];
      for (const h of previous) {
        if (await this.hasher.verify(password, h)) { problems.push(`must not be one of your last ${keep} passwords`); break; }
      }
    }
    if (!problems.length && this.breach) {
      const n = await this.breach.count(password);
      if (n) problems.push('appears in known data breaches; choose another');
    }
    if (problems.length) throw new AuthError('WEAK_PASSWORD', `password ${problems.join('; ')}`, { problems });
  }

  /**
   * A TOTP code (each time step once) or an unused recovery code. Returns which one matched.
   * @param {string} userId @param {string} code @param {number} now
   * @returns {'totp'|'recovery'|null}
   */
  #checkSecondFactor(userId, code, now) {
    const row = this.mfa.get(userId);
    if (!row || row.enabled_at === null || !this.mfaBox) return null;
    const typed = code.trim();
    if (/^\d{6}$/.test(typed)) {
      const step = Totp.verify(this.mfaBox.open(row.secret), typed, now);
      return step !== null && this.mfa.useStep(userId, step) ? 'totp' : null;
    }
    return this.mfa.useRecoveryCode(userId, typed, now) ? 'recovery' : null;
  }

  #requireMfaBox() {
    if (!this.mfaBox) throw new AuthError('MFA_UNAVAILABLE', 'MFA is not configured on this server (MFA_SECRETS_KEY)');
    return this.mfaBox;
  }

  /** @param {UserRow} user @param {import('./mailer.js').NoticeKind} kind @param {Ctx} ctx @param {Record<string, string>} [details] */
  async #notice(user, kind, ctx, details = {}) {
    try { await this.mailer.sendNotice({ to: user.email, name: user.name, kind, details: { ip: ctx.ip ?? '', ...details } }); } catch (err) { this.log.error({ err, userId: user.id }, `${kind} notice failed`); }
  }

  /**
   * Count a wrong password or code toward both lockouts, the one of this address and the account-wide
   * one, and record it. Call it inside a transaction.
   * @param {string} userId @param {Ctx} ctx @param {string} type @param {'bad_password'|'bad_code'} reason @param {number} now
   */
  #countFailure(userId, ctx, type, reason, now) {
    const { loginMaxFailures, loginMaxFailuresTotal, lockoutMs } = this.options;
    const pair = this.guard.fail(userId, ctx.ip ?? 'unknown', { maxFailures: loginMaxFailures, lockoutMs }, now);
    const total = this.users.recordLoginFailure(userId, { maxFailures: loginMaxFailuresTotal, lockoutMs, now });
    this.events.record({ userId, type, ip: ctx.ip, meta: { reason, failures: pair.failures } }, now);
    if (pair.lockedUntil) this.events.record({ userId, type: 'account.locked', ip: ctx.ip, meta: { scope: 'address' } }, now);
    if (total.locked_until) this.events.record({ userId, type: 'account.locked', ip: ctx.ip, meta: { scope: 'account' } }, now);
  }

  /** A wrong second factor outside sign-in (the password was right) counts like one at sign-in. @param {UserRow} user @param {Ctx} ctx @param {string} type @param {number} now @returns {never} */
  #failSecondFactor(user, ctx, type, now) {
    this.db.transaction(() => this.#countFailure(user.id, ctx, type, 'bad_code', now));
    throw new AuthError('INVALID_MFA_CODE', 'the code is not valid');
  }

  /**
   * The one place a password is checked (sign-in, email change, password change): constant work for
   * unknown accounts, lockout per account and client address (with the account-wide backstop), every
   * failure counted and recorded. A success here clears nothing: the counters are reset only when a
   * sign-in completes (`#startSession`), so a second factor cannot be guessed five codes at a time
   * behind a known password. Throws `ACCOUNT_LOCKED` while locked, `INVALID_CREDENTIALS` otherwise;
   * never reveals which part was wrong. Call it inside `#onCurrent`.
   * @param {UserRow|undefined} user
   * @param {string} password
   * @param {Ctx} ctx
   * @param {{ failedEvent?: string }} [o]
   * @returns {Promise<UserRow>}
   */
  async #verifyCredentials(user, password, ctx, { failedEvent = 'login.failed' } = {}) {
    if (!user) {
      await this.#burnHash(password);
      this.events.record({ type: failedEvent, ip: ctx.ip, meta: { reason: 'unknown_email' } }, this.now());
      throw new AuthError('INVALID_CREDENTIALS', 'email or password is incorrect');
    }
    // Locks are checked before the hash: a locked account must not be a free scrypt amplifier.
    this.#assertNotLocked(user, ctx, failedEvent);
    const ok = await this.hasher.verify(password, user.password_hash);
    const current = this.users.byId(user.id);
    if (!current || current.password_hash !== user.password_hash) throw new StaleAccount();
    // Again after the hash: guesses sent at the same time all passed the first check, and the ones
    // that finish after the lock must learn nothing.
    this.#assertNotLocked(current, ctx, failedEvent);
    const now = this.now();
    if (!ok) {
      this.db.transaction(() => this.#countFailure(user.id, ctx, failedEvent, 'bad_password', now));
      throw new AuthError('INVALID_CREDENTIALS', 'email or password is incorrect');
    }
    return user;
  }

  /** @param {string} id */
  #requireUser(id) {
    const user = this.users.byId(id);
    if (!user) throw new AuthError('USER_NOT_FOUND', 'user not found');
    return user;
  }

  /**
   * Spend the same CPU as a real verification so a missing account is not detectable by timing.
   * @param {string} password
   */
  async #burnHash(password) {
    await this.hasher.verify(password, this.#dummyHash);
    return false;
  }

  /** @type {string} */
  #dummyHash;
}
