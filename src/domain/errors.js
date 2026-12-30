/**
 * Domain error with a stable machine-readable code and the HTTP status the API maps it to.
 */
export class AuthError extends Error {
  /** @type {Record<string, number>} */
  static STATUS = {
    EMAIL_TAKEN: 409,
    WEAK_PASSWORD: 400,
    INVALID_CREDENTIALS: 401,
    ACCOUNT_LOCKED: 423,
    ACCOUNT_DISABLED: 403,
    EMAIL_NOT_VERIFIED: 403,
    FORBIDDEN: 403,
    INVALID_TOKEN: 401,
    TOKEN_REUSED: 401,
    INVALID_ARGUMENT: 400,
    ACCOUNT_CHANGED: 409,
    USER_NOT_FOUND: 404,
    SESSION_NOT_FOUND: 404,
    INVALID_MFA_CODE: 401,
    MFA_REQUIRED: 401,
    MFA_ALREADY_ENABLED: 409,
    MFA_NOT_ENABLED: 409,
    MFA_SETUP_REQUIRED: 409,
    MFA_UNAVAILABLE: 503,
    PASSWORD_CHANGE_REQUIRED: 403,
    DEVICE_NOT_FOUND: 404,
    PASSKEY_NOT_FOUND: 404,
    PASSKEY_INVALID: 400,
    PASSKEY_EXISTS: 409,
    PASSKEY_NOT_ALLOWED: 403,
    PASSKEY_UNAVAILABLE: 503,
  };

  /**
   * @param {keyof typeof AuthError.STATUS} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details) {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    this.statusCode = AuthError.STATUS[code];
    this.details = details;
  }
}

/**
 * Internal: the account changed between the read a decision was based on and the transaction that
 * would write it. `AuthService` starts over on the current row; it never reaches a caller.
 */
export class StaleAccount extends Error {
  constructor() {
    super('account changed during the request');
    this.name = 'StaleAccount';
  }
}
