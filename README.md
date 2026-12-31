# atc-auth

Authentication service for application backends: user accounts, scrypt passwords, short-lived ES256 access tokens, rotating refresh tokens with reuse detection, email verification and password reset, TOTP second factor with remembered devices, passkeys (WebAuthn, `node:crypto` only), audit log. Talks to other services over HTTP only; sends email through the [atc-notify](https://github.com/alitalipcalikoglu/atc-notify) service.

Runtime dependencies: `fastify`, `@fastify/rate-limit`, `jose`. Storage is SQLite via `node:sqlite` (built into Node 22.13+). The folder is self-contained: copy it to any host with Node 22 and run.

## Run

```bash
cp .env.example .env        # fill in keys, issuer, notify settings
npm ci
npm run keygen              # writes keys/jwt-private.pem and keys/jwt-public.pem
npm run dev
```

Production with PM2 (reads `./.env` through Node's `--env-file`):

```bash
npm ci --omit=dev
pm2 start ecosystem.config.cjs
pm2 save && pm2 startup
```

Production with Docker (mount the database and key directories):

```bash
docker build -t atc-auth .
docker run -p 3002:3002 -v atc-auth-data:/data -v ./keys:/keys:ro --env-file .env atc-auth
```

Tests and type check:

```bash
npm test
npm run typecheck
```

## Model

- **Callers are trusted backends.** Every `/v1` request carries `Authorization: Bearer <API key>` from `AUTH_API_KEYS`. Browsers never talk to this service directly; your backend does. A key optionally carries a role (`read` | `write` | `readwrite` | `admin`, default `readwrite`; the platform's one scheme, `admin` may do everything `readwrite` may) — only `POST /v1/users`, `PATCH /v1/users/:id`, `DELETE /v1/users/:id/sessions[/:sid]`, `DELETE /v1/users/:id/devices[/:did]` and `DELETE /v1/users/:id/passkeys/:pkid` require `write`; `DELETE /v1/users/:id` and `POST /v1/users/:id/anonymize`, which cannot be undone, and `POST /v1/users/:id/unlock`, `DELETE /v1/users/:id/mfa` and the `email`/`mustChangePassword`/`password` fields of the PATCH, each of which can hand an account to someone else, require `admin`; everything else (login, refresh, password flows, …) is available to any valid key regardless of role, since those proxy an end user's own action rather than being back-office administration. Only a key carrying the `proxy` flag may forward the end user's address via `X-Client-IP` (and agent via `X-Client-User-Agent`) for the audit log; every other key gets the socket's own peer address regardless of what it sends in that header — a key minted before this option existed has neither flag nor role restriction, i.e. full `readwrite` access and no IP-forwarding trust, until you opt it in.
- **Access token**: JWT, ES256, `ACCESS_TOKEN_TTL_SEC` (default 15 min). Claims: `iss`, `aud`, `sub` (user id), `sid` (session id), `email`, `email_verified`, `iat`, `exp`, `jti`. Other services verify it locally with `GET /.well-known/jwks.json`, no call to auth needed. Use `POST /v1/auth/introspect` when you also need to know that the session has not been revoked.
- **Refresh token**: opaque to callers (up to 128 characters), stored hashed, `REFRESH_TOKEN_TTL_DAYS` lifetime. By default the lifetime is absolute: the expiry set at sign-in stays whatever happens. With `SESSION_SLIDING=true` every refresh renews it to now + `REFRESH_TOKEN_TTL_DAYS`, never past sign-in + `SESSION_MAX_LIFETIME` (default 90 days). Each refresh rotates the token. Presenting any earlier token of a session, however many refreshes ago it was handed out, revokes that session (`TOKEN_REUSED`): a token names its session and carries a MAC made with a key of that session, so earlier ones are recognised without being stored and a made-up one has no effect. There is no grace period: of two refreshes with the same token the second one is a replay.
- **One-time links** for verification and reset are opaque tokens that expire and are single use. The service never builds pages; it puts `{token}` into `VERIFY_URL_TEMPLATE` / `RESET_URL_TEMPLATE`, which point at your frontend, and your backend forwards the token here.

## Boundaries

**Purpose:** the platform's identity provider — accounts, sessions, tokens, and the audit trail of who did what to them.

**Responsibilities:** user CRUD; password hashing and reset; session issuance and rotating refresh tokens; JWT signing and JWKS publication; email verification; per-key rate limiting on its own endpoints; forwarding auth security events to audit.

**Non-responsibilities:** auth ≠ general notification delivery — it triggers notify for verification/reset emails (always with `transactional: true`, so an address that unsubscribed from other mail or complained still gets its account mail; bounced addresses still do not), it does not send them itself; auth does not decide what a caller may do once identified (that's each service's own API-key roles/scopes); it does not store business/profile data beyond what identity and session state require.

## API

Errors are JSON: `{ "error": { "code", "message", "details?" } }`. `423` and `429` carry `Retry-After`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health`, `/ready`, `/v1/info` | Liveness; readiness (database + notify reachable, cached 30 s); service identity (version, API version, capabilities, schema version, service-core version). No auth. |
| GET | `/.well-known/jwks.json` | Public keys for local JWT verification. No auth. |
| POST | `/v1/users` | Register `{ email, password, name? }`. `201` with `user` and `verificationEmailSent`. |
| GET | `/v1/users` | List (`limit`, `cursor`), look up `?email=`, or search `?q=` (name or e-mail prefix/substring, case-insensitive, 3+ characters, same cursor). |
| GET / PATCH / DELETE | `/v1/users/:id` | Read; update `{ name?, email?, status?, mustChangePassword?, password? }` (disabling revokes sessions; `email`, `mustChangePassword` and `password` need `admin`: a new `email` is unverified until confirmed, `mustChangePassword: true` or a temporary `password` sign the user out everywhere and mail them); hard delete (`admin`). |
| POST | `/v1/users/:id/unlock` | `admin`: clear the account lock and every address lock now. Event `user.unlocked`, audit `atc-auth.user.unlock`. |
| GET | `/v1/users/:id/export` | Everything stored about the person: profile, every stored session (ended ones too), passkeys, remembered and known devices, failed sign-ins per address, links, pending mails and events with their addresses. No secrets (password, tokens, TOTP, recovery codes). |
| POST | `/v1/users/:id/anonymize` | `admin`: erase the person from every table, keep the row and id. Irreversible. |
| GET / DELETE | `/v1/users/:id/sessions` | Active sessions; revoke all. |
| DELETE | `/v1/users/:id/sessions/:sid` | Revoke one session. |
| GET / DELETE | `/v1/users/:id/devices` | Remembered devices (browsers that may skip the second factor); forget all → `{ forgotten }`. |
| DELETE | `/v1/users/:id/devices/:did` | Forget one device. |
| GET | `/v1/users/:id/passkeys` | A user's passkeys (no public keys). |
| DELETE | `/v1/users/:id/passkeys/:pkid` | Remove a passkey; the user is mailed. |
| GET | `/v1/users/:id/events` | Audit log, newest first (`limit`, `cursor`). |
| POST | `/v1/auth/login` | `{ email, password, deviceToken? }` → `{ user, tokens }`. With MFA on: `401 MFA_REQUIRED` with `details.mfaToken` (a valid `deviceToken` skips it). Forced change: `403 PASSWORD_CHANGE_REQUIRED` with `details.changeToken` once every factor passed. |
| POST | `/v1/auth/login/mfa` | `{ mfaToken, code, rememberDevice? }` (TOTP or recovery code) → `{ user, tokens, deviceToken?, deviceTokenExpiresAt? }`. |
| POST | `/v1/auth/login/passkey/options` | `{ mfaToken? }` → `{ options }` for `navigator.credentials.get`. With `mfaToken` the passkey is the second factor; without it passwordless (`PASSKEY_PASSWORDLESS`). |
| POST | `/v1/auth/login/passkey` | `{ credential, mfaToken?, rememberDevice? }` (the browser's `PublicKeyCredential.toJSON()`) → `{ user, tokens, … }`. |
| POST | `/v1/auth/refresh` | `{ refreshToken }` → new `{ user, tokens }`. |
| POST | `/v1/auth/logout` | `{ refreshToken }` → `204`. Idempotent. |
| POST | `/v1/auth/introspect` | `{ accessToken }` → `{ active, claims?, reason? }`. |
| POST | `/v1/auth/verify-email` | `{ token }` → `{ user }`. |
| POST | `/v1/auth/verify-email/resend` | `{ email }` → `202`. The mail follows in the background; nothing is sent for unknown or verified emails or inside the per-user cooldown. |
| POST | `/v1/auth/email/change` | `{ email, password, newEmail }` → `202`. The link goes to the new address. A repeat to the same address inside `RESEND_COOLDOWN_SEC` sends nothing; another address gets its mail and the earlier link stops working. |
| POST | `/v1/auth/email/confirm` | `{ token }` → `{ user }`. The address changes and counts as verified; the old address is told. |
| POST | `/v1/auth/password/forgot` | `{ email }` → `202`. Always accepted; the mail follows in the background, none for unknown, disabled or throttled accounts. |
| POST | `/v1/auth/password/reset` | `{ token, password }` → `{ user }`. Revokes all sessions, marks email verified. |
| POST | `/v1/auth/password/change` | Header `X-Access-Token: <jwt>`, body `{ currentPassword, newPassword }` → `204`. Keeps the current session, revokes the others. Or, after `PASSWORD_CHANGE_REQUIRED`: `{ changeToken, newPassword }` without a token → `204`, then sign in again. |
| POST | `/v1/auth/passkeys/options` | Header `X-Access-Token`, `{ password }` → `{ options }` for `navigator.credentials.create`. |
| POST | `/v1/auth/passkeys` | Header `X-Access-Token`, `{ name?, credential }` → `201 { passkey }`. |
| POST | `/v1/auth/mfa/setup` | Header `X-Access-Token`, `{ password }`. → `{ secret, otpauthUrl }`; MFA stays off until enabled. |
| POST | `/v1/auth/mfa/enable` | Header `X-Access-Token`, `{ password, code }` → `{ recoveryCodes }` (ten, shown once). |
| POST | `/v1/auth/mfa/disable` | Header `X-Access-Token`, `{ password, code }` → `204`. |
| POST | `/v1/auth/mfa/recovery-codes` | Header `X-Access-Token`, `{ password, code }` → new `{ recoveryCodes }`. |
| DELETE | `/v1/users/:id/mfa` | `admin`: remove a user's MFA (lost device). The user is mailed. |
| GET | `/metrics` | Prometheus text: users by status, active sessions, passkeys, queued and delivered link mails, uptime. API key required. |

Error codes: `EMAIL_TAKEN`, `ACCOUNT_CHANGED` (the account kept changing while the request ran; try again), `MFA_ALREADY_ENABLED`, `MFA_NOT_ENABLED`, `MFA_SETUP_REQUIRED`, `PASSKEY_EXISTS`, `IDEMPOTENCY_MISMATCH`, `IDEMPOTENCY_IN_PROGRESS` (409); `WEAK_PASSWORD`, `INVALID_ARGUMENT`, `INVALID_CURSOR`, `PASSKEY_INVALID` (with `details.reason`), `VALIDATION_FAILED`, `REQUEST_ERROR` (400); `INVALID_CREDENTIALS`, `INVALID_TOKEN`, `TOKEN_REUSED`, `MFA_REQUIRED`, `INVALID_MFA_CODE`, `UNAUTHORIZED` (401); `ACCOUNT_DISABLED`, `EMAIL_NOT_VERIFIED`, `PASSWORD_CHANGE_REQUIRED`, `PASSKEY_NOT_ALLOWED`, `FORBIDDEN` (403); `USER_NOT_FOUND`, `SESSION_NOT_FOUND`, `DEVICE_NOT_FOUND`, `PASSKEY_NOT_FOUND`, `NOT_FOUND` (404); `ACCOUNT_LOCKED` (423); `RATE_LIMITED` (429); `INTERNAL_ERROR` (500); `MFA_UNAVAILABLE`, `PASSKEY_UNAVAILABLE` (503). Full contract: [openapi.yaml](openapi.yaml).

### Typical flow from your backend

1. `POST /v1/users` with the sign-up form. Show "check your inbox".
2. User clicks the link in the email, lands on your frontend, which posts the token to your backend; your backend calls `POST /v1/auth/verify-email`.
3. `POST /v1/auth/login`; hand the access token to the client, keep the refresh token in an httpOnly cookie or secure storage.
4. Verify access tokens locally with the JWKS on every request. Refresh through `POST /v1/auth/refresh` before expiry.
5. On logout call `POST /v1/auth/logout` with the refresh token.

### Verifying tokens in another Node service

```js
import { createRemoteJWKSet, jwtVerify } from 'jose';
const jwks = createRemoteJWKSet(new URL('https://auth.example.com/.well-known/jwks.json'));
const { payload } = await jwtVerify(token, jwks, { issuer: 'https://auth.example.com', audience: 'shop' });
```


## Conventions

- Ids: users are `usr_<time><random>`, sessions `ses_…` (the platform's one id format); event log rows carry `seq`.
- Lists answer `{ items, nextCursor }`; pass `nextCursor` back as `cursor`. Cursors are opaque; one that does not decode is `400 INVALID_CURSOR`.
- `Idempotency-Key` is honoured on `POST /v1/users`, `POST /v1/users/{id}/anonymize` and `POST /v1/users/{id}/unlock` only: the first 2xx answer is replayed for 24 h to the same API key and the same caller (`X-Actor`, end-user token). Routes that take passwords or codes or answer with tokens, TOTP secrets or recovery codes (`/v1/auth/*`, MFA, exports) never take part, so nothing secret is stored for replay.

## Examples

Scenario walkthroughs for every feature live in [examples/](examples/README.md).

## Configuration

All settings come from environment variables and are validated at startup. See [.env.example](.env.example).

Required: `AUTH_API_KEYS`, `JWT_PRIVATE_KEY_PATH`, `JWT_ISSUER`, `JWT_AUDIENCE`, `NOTIFY_URL`, `NOTIFY_API_KEY`, `APP_NAME`, `VERIFY_URL_TEMPLATE`, `RESET_URL_TEMPLATE`.

Optional features and their switches: `SESSION_SLIDING` + `SESSION_MAX_LIFETIME` (sliding sessions, default off/absolute, `90d` cap); `MFA_REMEMBER_DAYS` (remembered devices, default `30`, `0` off); `RP_ID` + `RP_ORIGINS` (passkeys; both or neither, origins https and on the `RP_ID` domain) with `PASSKEY_PASSWORDLESS` (default `false`) and `PASSKEY_CHALLENGE_TTL_SEC` (default `300`). None of them changes the shutdown budget: passkey verification is CPU-only and no new outbound call was added.

Shutdown budget: `AUDIT_DRAIN_MS` (default `5000`; `30s` and the other duration forms are accepted) is how long the audit backlog may keep being delivered after SIGTERM. `Config.forceExitMs` = `NOTIFY_TIMEOUT_MS` + `PASSWORD_BREACH_TIMEOUT_MS` + `AUDIT_DRAIN_MS` + 5 000 (17 000 ms by default); PM2's `kill_timeout` in `ecosystem.config.cjs` is 20 000 ms and must stay above it when you raise those variables. See [docs/READINESS.md](docs/READINESS.md).

`TRUSTED_PROXIES` (default empty) lists the reverse proxies whose `X-Forwarded-*` headers count: addresses and CIDR ranges, IPv4 and IPv6, comma separated, no host names. From a listed peer the client is the first address in `X-Forwarded-For`, from the right, that is not listed; the forwarding headers of any other peer are ignored and its socket address counts, so the service may be reachable directly and through a proxy. Behind atc-gateway list the address the gateway connects from (`127.0.0.1,::1` on one host, the container's fixed address in a Compose network), nothing in front of it, and never a range clients connect from. An unusable entry, or a leftover `TRUST_PROXY` or `TRUST_PROXY_HOPS`, stops the start.

Key rotation: run `npm run keygen -- keys/jwt-2027`, point `JWT_PRIVATE_KEY_PATH` at the new private key and `JWT_PREVIOUS_PUBLIC_KEY_PATH` at the old public key, restart. Tokens signed by the old key stay valid until they expire; JWKS publishes both. Remove the previous key after `ACCESS_TOKEN_TTL_SEC` has passed.

## Security notes

- Passwords: scrypt (`SCRYPT_LOG_N`, default 2^15, r=8, p=1), 32-byte salt, NFKC normalised. Hashes are upgraded transparently at next login when the cost is raised. Policy: minimum length, common-password denylist including "word + digits" variants, no email-derived passwords, none of the last `PASSWORD_HISTORY` passwords (default 5, current included). With `PASSWORD_BREACH_CHECK=true` new passwords are also checked against the Have I Been Pwned range API (`PASSWORD_BREACH_URL`): only the first five hex characters of the SHA-1 leave the process, the response is padded, and a network failure lets the password through.
- Login: constant-time hash comparison; unknown emails cost the same as a wrong password; lockout per account **and client address** after `LOGIN_MAX_FAILURES` for `LOGIN_LOCKOUT_MIN`, doubling for every repeat of the same address (up to a day), so one address cannot lock the owner out elsewhere; `LOGIN_MAX_FAILURES_TOTAL` over all addresses together is the backstop: it locks the account for `LOGIN_LOCKOUT_MIN`, then counting starts over. `MAX_SESSIONS` caps active sessions per user (the least recently used is signed out); `NEW_DEVICE_EMAIL` mails the user when a sign-in comes from a device not seen before. Optional `LOGIN_REQUIRES_VERIFIED_EMAIL`.
- MFA (end users): TOTP (RFC 6238, 30 s, ±1 step), each code accepted once; ten one-time recovery codes stored as SHA-256. Secrets are sealed with AES-256-GCM under `MFA_SECRETS_KEY` (64 hex; without it the MFA routes answer `503 MFA_UNAVAILABLE`). The sign-in challenge lives `MFA_CHALLENGE_TTL_SEC` and allows five codes; a new password step replaces the open challenge. Wrong codes count toward the same lockouts as wrong passwords, per address and account-wide (nobody gets to enter a code without the password), and a correct password clears nothing: the failure counters reset only when a sign-in completes, so `LOGIN_MAX_FAILURES` bounds code guesses across challenges too. Locks are checked before the password hash is computed. Turning MFA off needs the password and a code; enabling, disabling and an administrator reset are mailed to the user.
- Remembered devices: after a second factor, `rememberDevice: true` answers a 256-bit device token (stored as SHA-256, `MFA_REMEMBER_DAYS`, default 30; `0` turns the option off). A sign-in that presents it with the right password skips the code and is recorded as `login.mfa_skipped`; the token never replaces the password. Devices are listed and forgotten per user, and all of them are dropped when the account's credentials change (see below).
- Passkeys (WebAuthn Level 2, `node:crypto` only, no WebAuthn library): registration needs the access token *and* the password, like MFA enrolment. The attestation object is CBOR-decoded (definite lengths only; indefinite lengths, floats, deep nesting and trailing bytes are refused), `rpIdHash` must be SHA-256 of `RP_ID`, the origin must be one of `RP_ORIGINS`, the challenge is 32 random bytes handed out for `PASSKEY_CHALLENGE_TTL_SEC` and spent by the first response that names it. Credential keys: COSE EC2/P-256 (ES256) or RSA 2048–4096 (RS256), stored as JWK. Attestation formats `none` and `packed` (self attestation verified with the credential key; a statement with `x5c` verified against its leaf certificate, which is **not** chained to a vendor root: this is a well-formedness check, not a hardware-trust decision). Assertions are verified over `authenticatorData || SHA-256(clientDataJSON)`; a signature counter that does not increase refuses the sign-in and records `passkey.counter_regressed`. A passkey is a second factor after the password (`mfaToken`) or, with `PASSKEY_PASSWORDLESS=true`, a passwordless sign-in that requires user verification (UV flag) and a discoverable credential whose `userHandle` is the user id. Signature failures do not count toward the lockout (they are not guessable) but are recorded as `passkey.failed` with a reason. Adding and removing a passkey mails the user.
- Forced password change: an administrator sets `mustChangePassword: true` or a temporary `password` (which sets the flag by itself). Every session and remembered device goes at once and the user is mailed. At the next sign-in the password step and the second factor still run; only then does the service answer `403 PASSWORD_CHANGE_REQUIRED` with a ten-minute single-use change token, and `POST /v1/auth/password/change { changeToken, newPassword }` clears the flag (so does a reset through the e-mail link). No session exists until the user signs in again with the new password.
- Administrative unlock (`admin` role) clears the account counter and every per-address lock at once; it is recorded as `user.unlocked` (audit `atc-auth.user.unlock`) with whether the account was actually locked.
- Tokens: only SHA-256 hashes of refresh, verification and reset tokens are stored. Reset validates the new password before spending the link.
- Credential changes: any change to a password, an address, MFA or the right to sign in (by the user or an administrator, disabling and waiving a forced change included) spends in the same transaction every reset, change-password and change-address link (queued ones too), every half-finished sign-in, open passkey challenge and remembered device. A verification link proves only the address it was sent to and goes with that address. Sessions: a reset, a forced change, a temporary password and disabling end all of them, the user's own password change all but the current one; a new address or an MFA change ends none, except that an address set by an administrator ends all when `LOGIN_REQUIRES_VERIFIED_EMAIL=true`.
- Races: a password check takes about 100 ms. The transaction that follows re-reads the account and compares its password hash, status, address, verification, forced-change and MFA state with what the check was made on; when anything differs the request starts over on the current account, so an old password never opens a session after a reset. Locks are checked again after the hash, so guesses sent in parallel do not get past `LOGIN_MAX_FAILURES`.
- Every sign-in path, passkeys included, ends in the same gate: account active, address verified when `LOGIN_REQUIRES_VERIFIED_EMAIL=true`, forced change answered first.
- API keys compared in constant time; per-key rate limit (requests with a missing or wrong key are counted per client address, so refused keys cannot probe without limit); request bodies capped at `BODY_LIMIT`; unknown fields rejected; `Cache-Control: no-store` on every response except JWKS.
- **Upgrading to a role-aware `AUTH_API_KEYS`:** a key already deployed without a role keeps full `readwrite` access — no `write` route starts rejecting it. It does *not* keep `X-Client-IP` trust automatically, though: that requires the explicit `proxy` flag (`id:secret:readwrite:proxy`). If your backend forwarded the end user's real address and you relied on it appearing in the audit log, add `proxy` to that key when you upgrade — otherwise every session/event records the socket's own peer address (your backend's, not the end user's) instead.
- Enumeration resistance: `forgot`, `resend` and a change to an address already in use always return `202`, after exactly the same work: the request stores one row in `mail_queue` and does not look the account up. A background queue decides afterwards whether a mail goes out, makes the token at that moment (the queue holds no usable link) and keeps the row until notify accepted the mail, across restarts: failed deliveries are retried after 5 s, doubling to 5 min, until the link's own lifetime has passed. The same mail may arrive twice after a crash; only the newest link works.
- Audit log: registration, verification, login success/failure with reason and method (`password`, `password+totp`, `password+recovery`, `password+device`, `password+passkey`, `passkey`), lockout and unlock, refresh, reuse detection, logout, password events (incl. `password.change_required`, `password.change_waived`), remembered-device events, passkey events (`passkey.added`, `passkey.used`, `passkey.removed`, `passkey.failed`, `passkey.counter_regressed`), session and account changes. Retained `EVENT_RETENTION_DAYS`.
- Container runs as the unprivileged `node` user; keys mounted read-only.

## Code layout

Class-based; dependencies are injected through constructors, `src/application.js` is the composition root.

| Class | File | Role |
|---|---|---|
| `Application` | `src/application.js` | Wiring, startup, graceful shutdown |
| `Config` | `src/config.js` | Validated environment |
| `Database` | `src/db.js` | SQLite connection, migrations, transactions |
| `PasswordHasher`, `OpaqueToken`, `JwtSigner` | `src/crypto/` | Hashing, random secrets, ES256 JWT + JWKS |
| `UserStore`, `SessionStore`, `ActionTokenStore`, `EventStore`, `GuardStore`, `MfaStore`, `PasskeyStore` | `src/store/` | Persistence (users with the trigram search index, sessions, one-time tokens, audit log and outbox, lockouts and known devices, TOTP and remembered devices, passkeys and their challenges) |
| `Totp`, `Cbor`, `Cose`, `WebAuthn` | `src/crypto/totp.js`, `src/crypto/webauthn.js` | TOTP; CBOR decoding, COSE → JWK, WebAuthn registration and assertion checks |
| `AuthService` | `src/domain/auth-service.js` | All use-cases |
| `MailQueue`, `MailStore` | `src/domain/mail-queue.js`, `src/store/mail-store.js` | Durable background delivery of the link mails asked for by address |
| `PasswordPolicy`, `AuthError`, `Mailer` → `NotifyMailer` | `src/domain/` | Rules, errors, outbound mail |
| `AuthApi`, `ApiKeyAuth`, `Schemas`, `Views` | `src/http/` | Fastify routes and shapes |
| `Maintenance` | `src/maintenance.js` | Hourly retention purge |
| `KeyGenerator` | `scripts/keygen.js` | Signing key pair |

## Out of scope by design

- Social login (OAuth/OIDC providers), **end-user** roles and permissions: add as separate modules when a product needs them; the session and audit model already supports them. Passkeys are in; what is not is attestation trust (chaining `x5c` to vendor metadata) — the service checks the response, it does not vouch for the hardware. (The `read`/`write`/`readwrite` role on an *API key* is a different, narrower thing — it gates which backend integration may call which route, not what an end user of your product can do.)
- Multi-tenant user pools: one deployment serves one user pool. Run another instance for another product.
- Multiple processes on one SQLite file: intended deployment is one instance per database.

## Events

With `WEBHOOK_OUT_URL` (https; http only with `ALLOW_INSECURE_URLS=true`) set, the service publishes `auth.user.created`, `auth.user.disabled`, `auth.user.enabled`, `auth.user.anonymized` and `auth.user.deleted` with the user id only (no e-mail address). Best effort: unlike the audit trail, events wait in memory (at most 500; the oldest is dropped when full) and a crash before delivery loses them, which `events_publish_total{outcome="dropped"}` counts. See [examples/events.md](examples/events.md).

## Audit events

With `AUDIT_URL` and `AUDIT_API_KEY` set, every security event this service records per user (registration, verification, login success and failure with the reason, lockout, refresh, logout, session revocation, password reset and change, account disable/enable/delete) is also forwarded to the audit service as `atc-auth.<event type>` with the user as actor and target, the client IP and the event's metadata. Attempts that did not succeed carry `outcome: "failure"`. Details: [examples/audit-events.md](examples/audit-events.md).

**Durability:** forwarding does not use an in-memory buffer but a transactional outbox. `EventStore.record()` writes the event into this service's own `events` table *and* a row in `outbox` in the same SQLite transaction as whatever business mutation the event describes (password change, login, …): the two commit or roll back together, so an event is never forwarded before its mutation has durably committed, and never exists at all if that mutation's transaction rolled back. A background loop drains `outbox` and posts to the audit service, marking a row settled only once it was delivered, or once the audit service found that one event invalid (`400`, `413` or `422` for the event alone, after a retry without its metadata; it is then logged with its id and counted as `dropped`). A `401`, `403`, `404`, a redirect or an outage settles nothing: every row stays, the drain backs off (5 s doubling to 5 min) and `audit_forward_refused_status` shows the status until the audit service accepts events again; one bad row never holds back or takes down the others. A crash at any point before a row is marked (including a crash *after* a successful response) is safe, not silent data loss or a duplicate audit record — delivery resumes on the next start from whatever is still unmarked, using the same row id every attempt, and the audit service's own `UNIQUE(source, client_id)` on that id makes a resend a no-op there. Delivery is at-least-once, and never (from audit's perspective) more than once. Events are cut to the field limits of the audit service before they are stored. Sent rows are kept `AUDIT_OUTBOX_RETENTION_DAYS` (default 7) before being purged; undelivered rows are never purged regardless of age while `AUDIT_URL` is set, so alert on `audit_forward_pending`. Without `AUDIT_URL` no outbox row is written, the security log in `events` stays the only record, and rows left from an earlier configuration are deleted after `EVENT_RETENTION_DAYS`; events from that time are not forwarded when an audit service is configured later. None of this touches the response time or success of the business request itself — an unreachable audit service delays only when its event is *eventually* forwarded, never whether `POST /v1/auth/login` (etc.) succeeds.

## Scaling model

**B — single-node stateful.** One process, one SQLite file. `UNIQUE` constraints (email, token hashes) keep
the data correct under concurrent requests within that process; two processes against the same
file is not the supported or tested deployment model.

## Observability

Accepts an inbound `X-Request-Id` of up to 128 characters (a longer one is replaced by a fresh id) and logs it via Fastify's default request
logging. Also parses an inbound `traceparent`, trusted only from one of the `TRUSTED_PROXIES` — the caller's
trace-id is continued with a fresh span-id for this hop, both logged as `traceId`/`spanId` via
`@atc-web/atc-service-core`'s `registerRequestContext`. Its own call to `atc-notify`
(`src/domain/mailer.js`) explicitly propagates the active trace (`RequestContext#propagationHeaders()`), except for mails from the background queue, which belong to no request;
no other outbound call does. The security events this service forwards to
audit do not yet carry a request id of their own — only auth's own log line for the causing request
does. See [OBSERVABILITY.md](../atc-stack/docs/OBSERVABILITY.md).

Event publishing is observable as `events_publish_enabled`, `events_publish_total{result="published|sent|dropped|failed"}` and `events_publish_pending`.

Audit forwarding is observable too: `audit_forward_enabled`, `audit_forward_events_total{result="recorded|sent|dropped|failed"}`, `audit_forward_pending` and `audit_forward_refused_status` (the HTTP status with which the audit service currently refuses this one, for example 401 for a wrong key; 0 = none). A rising `dropped`, a `pending` that does not drain or a non-zero `refused_status` means audit events are being lost or delayed; alert on it.

## Backup / restore

Back up the database and the JWT signing key files (`keys/`) together; restoring the database with
a different signing key invalidates every outstanding access token immediately. `stack backup`/
`stack restore` from the workspace root (see `atc-stack/docs/UPGRADE.md`) captures the database and
`keys/` together for exactly this reason. On every start, before applying a pending migration to an
existing database, the service itself also snapshots the database file to
`DB_PATH.pre-v<N>-<timestamp>` (directory overridable with `DB_BACKUP_DIR`) — a manual last resort
that still needs `keys/` restored alongside it.

**Rollback limitations:** none of the migrations are reversible; to roll back, restore the database
and `keys/` from the same `stack backup` snapshot (or the pre-migration database copy plus a
same-time copy of `keys/`) and run the previous version of this service against it.

See [docs/READINESS.md](docs/READINESS.md) for the full contract.

## License

MIT, see [LICENSE](LICENSE).
