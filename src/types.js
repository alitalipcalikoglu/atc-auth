/**
 * Shared JSDoc typedefs for the auth service. No runtime exports.
 */

/**
 * @typedef {object} ApiKey
 * @property {string} id
 * @property {string} secret
 * @property {string} [role]      `read`, `write`, or `readwrite` (default when omitted).
 * @property {string[]|null} [scopes]  `null` (no `:proxy` given) or `['proxy']`.
 */

/**
 * Plain values accepted by the `Config` constructor.
 * @typedef {object} ConfigValues
 * @property {number} port
 * @property {string} host
 * @property {string} logLevel
 * @property {string[]} trustedProxies  Reverse proxies whose forwarding headers count (`TRUSTED_PROXIES`); [] = none.
 * @property {{ certPath: string, keyPath: string }|null} tls
 * @property {{ url: string, apiKey: string }|null} audit   Audit service to forward events to; null = off.
 * @property {{ url: string, apiKey: string, timeoutMs: number }|null} webhookOut  atc-webhook-out target for events; null = off.
 * @property {number} bodyLimit
 * @property {string} dbPath
 * @property {string} [dbBackupDir]
 * @property {ApiKey[]} apiKeys
 * @property {number} rateLimitMax
 * @property {string} jwtPrivateKeyPath       PEM, PKCS#8, EC P-256.
 * @property {string|null} jwtPreviousPublicKeyPath  PEM SPKI of the key being rotated out.
 * @property {string} jwtIssuer
 * @property {string} jwtAudience
 * @property {number} accessTokenTtlSec
 * @property {number} refreshTokenTtlDays
 * @property {number} verifyTokenTtlMin
 * @property {number} resetTokenTtlMin
 * @property {number} passwordMinLength
 * @property {number} scryptLogN
 * @property {number} loginMaxFailures        Failed sign-ins from one address for one account before that address is locked out.
 * @property {string} changeEmailUrlTemplate  Link in the confirmation mail for a new address; defaults to VERIFY_URL_TEMPLATE.
 * @property {number} loginMaxFailuresTotal   Failed sign-ins for one account from every address together before the account is locked.
 * @property {number} maxSessions             Active sessions per user; the oldest is revoked on the next sign-in. 0 = unlimited.
 * @property {boolean} newDeviceEmail         Mail the user when a sign-in comes from a device not seen before.
 * @property {number} loginLockoutMin
 * @property {boolean} loginRequiresVerifiedEmail
 * @property {number} resendCooldownSec
 * @property {string} notifyUrl
 * @property {string} notifyApiKey
 * @property {number} notifyTimeoutMs
 * @property {number} auditDrainMs  Budget for delivering the audit backlog at shutdown (`AUDIT_DRAIN_MS`).
 * @property {string} appName
 * @property {'tr'|'en'} emailLocale
 * @property {string} verifyUrlTemplate     Contains `{token}`.
 * @property {string} resetUrlTemplate      Contains `{token}`.
 * @property {number} eventRetentionDays
 * @property {number} auditOutboxRetentionDays  Sent outbox rows older than this are purged.
 * @property {Buffer|null} mfaSecretsKey  Seals end-user TOTP secrets; null = MFA unavailable.
 * @property {number} mfaChallengeTtlSec
 * @property {number} passwordHistory       Earlier passwords a new one may not repeat (0 = off).
 * @property {boolean} passwordBreachCheck
 * @property {string} passwordBreachUrl
 * @property {number} passwordBreachTimeoutMs
 * @property {number} mfaRememberDays        How long "remember this device" skips the second factor; 0 = the option is off.
 * @property {boolean} sessionSliding        Refresh renews the session's expiry (up to `sessionMaxLifetimeMs`) instead of keeping the one set at sign-in.
 * @property {number} sessionMaxLifetimeMs   Absolute cap of a sliding session, counted from sign-in.
 * @property {string|null} rpId              WebAuthn relying-party id (a registrable domain); null = passkeys unavailable.
 * @property {string[]} rpOrigins            Browser origins allowed to make passkey ceremonies.
 * @property {boolean} passkeyPasswordless    A passkey with user verification may sign in on its own.
 * @property {number} passkeyChallengeTtlSec
 */

/** @typedef {import('./config.js').Config} Config */

/** @typedef {'active'|'disabled'} UserStatus */

/**
 * @typedef {object} UserRow
 * @property {string} id
 * @property {string} email
 * @property {string|null} name
 * @property {string} password_hash
 * @property {UserStatus} status
 * @property {number|null} email_verified_at
 * @property {number} failed_logins
 * @property {number|null} locked_until
 * @property {number} must_change_password  1 when the next sign-in must set a new password first.
 * @property {number} password_changed_at
 * @property {number} created_at
 * @property {number} updated_at
 * @property {number|null} mfa_enabled_at  From `user_mfa`; null while MFA is off or only being set up.
 * @property {number} passkey_count  From `passkeys`.
 */

/**
 * A browser remembered after a successful second factor; `token_hash` is what the client presents.
 * @typedef {object} DeviceRow
 * @property {string} id
 * @property {string} user_id
 * @property {string} token_hash
 * @property {string|null} ip
 * @property {string|null} user_agent
 * @property {number} created_at
 * @property {number} last_used_at
 * @property {number} expires_at
 */

/**
 * A WebAuthn credential.
 * @typedef {object} PasskeyRow
 * @property {string} id
 * @property {string} user_id
 * @property {string} credential_id  base64url.
 * @property {string} public_key     JWK as JSON.
 * @property {number} alg            COSE algorithm: -7 ES256, -257 RS256.
 * @property {number} sign_count
 * @property {string} transports     JSON array of strings.
 * @property {string|null} name
 * @property {number} backed_up
 * @property {number} created_at
 * @property {number|null} last_used_at
 */

/**
 * A refresh-token family. `token_hash` is the currently valid refresh token, `family_key` recognises the
 * earlier ones, `legacy_token_hash` is the last token issued before tokens carried a MAC (`previous_token_hash`, looked
 * up but not read, the one before it).
 * @typedef {object} SessionRow
 * @property {string} id
 * @property {string} user_id
 * @property {string} token_hash
 * @property {string|null} legacy_token_hash
 * @property {string} family_key
 * @property {number} created_at
 * @property {number} last_used_at
 * @property {number} expires_at
 * @property {number|null} revoked_at
 * @property {string|null} ip
 * @property {string|null} user_agent
 */

/** @typedef {'verify_email'|'reset_password'|'change_email'|'change_password'} TokenPurpose */

/** Link mails that go through the durable queue; each is also the purpose of the token it carries. @typedef {'verify_email'|'reset_password'|'change_email'} MailKind */

/**
 * A requested link mail waiting for delivery.
 * @typedef {object} MailRow
 * @property {number} id
 * @property {MailKind} kind
 * @property {string|null} user_id  Set at once for change_email, otherwise by the first delivery attempt.
 * @property {string} email         Where the mail goes; change_email: the new address.
 * @property {string|null} ip       Who asked.
 * @property {number} attempts
 * @property {number} next_at
 * @property {number} expires_at
 * @property {number} created_at
 */

/**
 * @typedef {object} ActionTokenRow
 * @property {string} token_hash
 * @property {string} user_id
 * @property {TokenPurpose} purpose
 * @property {string|null} payload  verify_email: the address it was sent to; change_email: the new address; otherwise none.
 * @property {number} expires_at
 * @property {number|null} used_at
 * @property {number} created_at
 */

/**
 * @typedef {object} EventRow
 * @property {number} id
 * @property {string|null} user_id
 * @property {string} type
 * @property {string|null} ip
 * @property {string|null} meta   JSON.
 * @property {number} at
 */

/**
 * Claims embedded in an access token.
 * @typedef {object} AccessClaims
 * @property {string} sub            User id.
 * @property {string} sid            Session id.
 * @property {string} email
 * @property {boolean} email_verified
 */

/** @typedef {import('fastify').FastifyBaseLogger} Logger */

export {};
