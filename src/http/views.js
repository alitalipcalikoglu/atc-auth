/** @typedef {import('../types.js').UserRow} UserRow */
/** @typedef {import('../types.js').SessionRow} SessionRow */
/** @typedef {import('../types.js').EventRow} EventRow */
/** @typedef {import('../types.js').DeviceRow} DeviceRow */
/** @typedef {import('../types.js').PasskeyRow} PasskeyRow */

/** @param {number|null} ms */
const iso = (ms) => (ms === null ? null : new Date(ms).toISOString());

/** Public shapes returned by the API. Password hashes and token hashes never leave the store. */
export class Views {
  /** @param {UserRow} u */
  static user(u) {
    return {
      id: u.id,
      email: u.email,
      name: u.name,
      status: u.status,
      emailVerified: u.email_verified_at !== null,
      emailVerifiedAt: iso(u.email_verified_at),
      lockedUntil: u.locked_until !== null && u.locked_until > Date.now() ? iso(u.locked_until) : null,
      mustChangePassword: u.must_change_password === 1,
      passwordChangedAt: iso(u.password_changed_at),
      mfaEnabled: u.mfa_enabled_at !== null,
      mfaEnabledAt: iso(u.mfa_enabled_at),
      passkeys: Number(u.passkey_count),
      createdAt: iso(u.created_at),
      updatedAt: iso(u.updated_at),
    };
  }

  /** @param {SessionRow} s */
  static session(s) {
    return { id: s.id, createdAt: iso(s.created_at), lastUsedAt: iso(s.last_used_at), expiresAt: iso(s.expires_at), ip: s.ip, userAgent: s.user_agent };
  }

  /** @param {DeviceRow} d */
  static device(d) {
    return { id: d.id, ip: d.ip, userAgent: d.user_agent, createdAt: iso(d.created_at), lastUsedAt: iso(d.last_used_at), expiresAt: iso(d.expires_at) };
  }

  /** @param {PasskeyRow} p */
  static passkey(p) {
    return { id: p.id, name: p.name, credentialId: p.credential_id, alg: p.alg === -7 ? 'ES256' : 'RS256', transports: /** @type {string[]} */ (JSON.parse(p.transports)), signCount: p.sign_count, backedUp: p.backed_up === 1, createdAt: iso(p.created_at), lastUsedAt: iso(p.last_used_at) };
  }

  /**
   * A completed sign-in as the API answers it; the device token (if any) is shown once.
   * @param {import('../domain/auth-service.js').SignIn} r
   */
  static signIn(r) {
    return { user: Views.user(r.user), tokens: Views.tokens(r.tokens), ...(r.device ? { deviceToken: r.device.token, deviceTokenExpiresAt: iso(r.device.expiresAt) } : {}) };
  }

  /** @param {EventRow} e */
  static event(e) {
    return { seq: Number(e.id), type: e.type, ip: e.ip, meta: e.meta ? JSON.parse(e.meta) : null, at: iso(e.at) };
  }

  /** @param {import('../domain/auth-service.js').TokenPair} t */
  static tokens(t) {
    return {
      tokenType: 'Bearer',
      accessToken: t.accessToken,
      accessTokenExpiresAt: iso(t.accessTokenExpiresAt),
      refreshToken: t.refreshToken,
      refreshTokenExpiresAt: iso(t.refreshTokenExpiresAt),
      sessionId: t.sessionId,
    };
  }
}
