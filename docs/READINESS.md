# auth readiness contract

## Purpose

Identity and session authority for end users of the platform's applications: registration and
email verification, scrypt password login, ES256 access tokens plus rotating refresh tokens with
reuse detection, password reset, and a per-user security-event history. Out of scope by design:
MFA/WebAuthn/OIDC federation, authorization/roles (callers own that).

## Dependencies

- notify (`NOTIFY_URL`/`NOTIFY_API_KEY`), required at startup. The verification mail of a
  registration or an administrator's address change and the security notices are sent inside the
  request; a failure does not fail it (`verificationEmailSent: false` at registration, logged). The
  link mails anybody may ask for by address (forgot, resend, address change) are stored in
  `mail_queue` and sent in the background. notify's own `/health` is part of `/ready`.
- audit (`AUDIT_URL`/`AUDIT_API_KEY`), optional, both-or-neither: forwards every recorded security
  event as `atc-auth.<type>` (Stage 0/on).
- `atc-webhook-out` (`WEBHOOK_OUT_URL`, https unless `ALLOW_INSECURE_URLS=true`, + `WEBHOOK_OUT_API_KEY`, a publish-role key): optional,
  both-or-neither. Account, session and MFA events are published best effort from a bounded in-memory queue (500
  events, three retries, an idempotency key each) in the background; the request path never waits
  on it, and events still queued at a restart are lost (atc-stack `docs/EVENTS.md`).
- Have I Been Pwned range API (`PASSWORD_BREACH_CHECK=true`, `PASSWORD_BREACH_URL`,
  `PASSWORD_BREACH_TIMEOUT_MS`): optional external lookup when a password is set or changed
  (k-anonymity, only the first 5 hex characters of the SHA-1 leave the host). A failed or slow
  lookup lets the password through, so it never gates a request. Default off.

## Persistence

SQLite (`DB_PATH`): `users` (email `UNIQUE`), `sessions` (refresh-token hash `UNIQUE`, the key
that recognises earlier tokens of the session), `action_tokens` (verify/reset, hashed, single-use), `events` (per-user
security log, append-only within this service; not the same table as the central `atc-audit` service),
`outbox` (Stage 4: `id`/`at`/`payload`/`sent_at` — with `AUDIT_URL` set, every row `EventStore.record()`
writes into `events` gets a matching row here, in the same transaction; a background loop drains it to
the audit service, see "Audit events" in README.md. Without `AUDIT_URL` nothing is written here and rows
left from an earlier configuration go after `EVENT_RETENTION_DAYS`), `mail_queue` (requested link mails:
kind, address, requester, attempts; never a token, which is made at delivery and stored hashed). Standard migration mechanism (`user_version`, WAL); 8 migrations
(v1 base schema, v2 the `outbox` table, v3 email change, per-address lockouts and sign-in devices, v4 MFA and password history, v5 forced
change, search, remembered devices and passkeys, v6 the `mail_queue` table, v7 the refresh-token family key, v8 indexes for the user and event lists), applied in order on start; a
database with data is snapshotted (`<path>.pre-v<n>-<timestamp>`) before the first pending one.

## Health endpoint

`GET /health`: static `{"status":"ok"}`.

## Readiness endpoint

`GET /ready`: `db.ping()` **and** a live call to notify's `GET /health` (5 s timeout). Cached 30 s.
`503` with the generic body `{ "status": "unavailable", "error": "a dependency is not ready" }` when either fails; the cause goes to the log only, since the route needs no credentials. Read-only.

## Graceful shutdown

SIGTERM/SIGINT → stop the hourly maintenance purge → stop taking mails from the queue → `app.close()` →
wait for the mails being sent (at most `NOTIFY_TIMEOUT_MS` from the stop, so inside the request budget;
queued ones stay in the database) → close the event publisher →
`audit.drain({ timeoutMs: AUDIT_DRAIN_MS })` (keeps delivering the outbox with backoff until it is empty
or the budget is spent) → `audit.close()` (one last request per pending batch, no backoff) → close the
database → exit 0. Unlike a buffered forwarder, a drain that fails or times out here loses nothing —
every undelivered event is already durable in `outbox` and is picked up again by the next process's
drain loop on start. The force-exit budget is derived, not fixed: `Config.forceExitMs` =
`NOTIFY_TIMEOUT_MS` (5 000) + `PASSWORD_BREACH_TIMEOUT_MS` (2 000) + `AUDIT_DRAIN_MS` (5 000) + 5 000 margin
= 17 000 ms by default; PM2 `kill_timeout` is 20 000 ms and must stay above it (`test/shutdown.test.js`
checks the default). An unhandled rejection runs the same steps and exits 1.

## Resource limits

`BODY_LIMIT` (default from env). `max_memory_restart`: 300M.

## Timeouts

`NOTIFY_TIMEOUT_MS` (default 5000): each call to notify, inside a request or from the mail queue. No other outbound timeouts besides the shared `AuditClient`'s (5 s per
attempt, see below).

## Retry policy

None for a notify call inside a request (one attempt; failure degrades gracefully as described above).
A mail in `mail_queue` is retried after 5 s, doubling to 5 min, each time with a fresh token, until notify
accepts it, refuses it as invalid (400, 413, 422) or the link's lifetime has passed. The audit-forwarding outbox drain retries a batch up to 6 times with
backoff to 30 s per drain tick (same `AuditClient` retry policy every service uses), and — unlike a
buffered forwarder — an undelivered row is retried again on every future tick and every future
process start until it is acknowledged, not just within one drain attempt. A refusal of the service as
a whole (401, 403, 404, a redirect) keeps every row and pauses the drain (5 s doubling to 5 min); an
event the audit service finds invalid (400, 413, 422) is isolated by halving the batch, logged and
settled alone. Delivery is
at-least-once: a crash between a successful response and marking the row sent resends it, with the
same id, next tick; the audit service's `UNIQUE(source, client_id)` makes that resend a no-op there.

## Idempotency

Registration is guarded by the `users.email` `UNIQUE` constraint (a race between two concurrent
registrations for the same email is resolved by the database, not by an application-level check —
the TOCTOU check before hashing is a fast-path only). Refresh-token rotation is the safety-critical
idempotency case: presenting any earlier token of a session is treated as **reuse**, not
retried as if idempotent — it revokes the whole session and is recorded as a
`session.reuse_detected` failure event. Action tokens (verify/reset) are single-use, enforced by a
conditional `UPDATE ... WHERE used_at IS NULL`.

`POST /v1/users`, `POST /v1/users/:id/anonymize` and `POST /v1/users/:id/unlock` accept an optional `Idempotency-Key` header
(`@atc-web/atc-service-core/idempotency`, v1.30): a repeat with the same key, caller and body replays
the stored 2xx answer with `Idempotent-Replayed: true`; the same key with another body is
`409 IDEMPOTENCY_MISMATCH`. Routes that answer with tokens, TOTP secrets or recovery codes never
opt in, so a stored answer can never leak a secret.

## Backup

Users, sessions (for controlled revocation on restore — an old backup's sessions are still valid
tokens until their natural expiry), the per-user event history, and `outbox` (an in-flight backup
can catch undelivered rows mid-flight; restoring them just means they get (re-)delivered after
restore, which is safe — see "Audit events" in README.md for why a resend is a no-op on the audit
side).

## Restore

Restore the database and the JWT signing key files (`JWT_PRIVATE_KEY_PATH`, and
`JWT_PREVIOUS_PUBLIC_KEY_PATH` if a rotation was in progress) together — restoring the database with
a different signing key invalidates every outstanding access token immediately (all `kid`s become
unknown).

## Metrics

`GET /metrics`: `auth_users{status}`, `auth_sessions_active` and `auth_passkeys` are computed from the database at
request time (durable); process uptime is, unavoidably, process-local. `auth_mail_pending` counts
`mail_queue` (durable), `auth_mail_total{result="sent|failed|dropped"}` the deliveries of this process:
alert on a `pending` that does not fall and on a rising `dropped`.

`audit_forward_enabled`, `audit_forward_events_total{result}`, `audit_forward_pending` and
`audit_forward_refused_status` cover audit forwarding (process-local; `pending` counts the durable outbox):
alert on a rising `dropped`, a `pending` that does not drain or a non-zero `refused_status`.

## Logging

Request lines name the route (`req.url` is its pattern, with generated ids filled in), never the URL: no query string,
address, search term or token. Error texts lose credentials, path and query of URLs, e-mail addresses and quoted JSON
input (service-core `LogFields`).

Fastify's default request logging (an inbound `X-Request-Id` of up to 128 characters is taken
over from any caller — see OBSERVABILITY.md's trust-boundary note: this is an internal
service, reached only from the gateway, console, or another backend). Redacts `authorization`.

## Tracing

Accepts an inbound `X-Request-Id` of up to 128 characters (a longer one is replaced by a fresh id) and logs it on every line via Fastify's default
request logging. Also parses an inbound `traceparent` via `@atc-web/atc-service-core`'s
`registerRequestContext`, trust-gated on `TRUSTED_PROXIES` (same boundary as `X-Forwarded-*`): trusted,
the caller's trace-id is continued with a fresh span-id; untrusted or malformed, a fresh trace is
started. Both `traceId`/`spanId` are logged on every request line. Its own call to `atc-notify`
(`src/domain/mailer.js`) explicitly propagates the active trace
(`RequestContext#propagationHeaders()`); this is the one internal call site that does — see
[OBSERVABILITY.md](../../atc-stack/docs/OBSERVABILITY.md). The audit events this service forwards do
**not** carry a request id — `EventStore`'s per-user security-event schema has no such column today
(`src/store/event-store.js`), so correlating a forwarded audit event back to the specific inbound
HTTP request that caused it is not yet possible; only auth's own log line for that request carries
the id.

## Security model

Passwords: scrypt, cost configurable (`SCRYPT_LOG_N`, default 15, min 14). Login against an unknown
email burns CPU at the **same** configured cost as a real check, since Stage 0
(`PasswordHasher.dummyHash(logN)`), closing a timing side-channel that previously used a hardcoded
lower cost regardless of configuration. Refresh tokens: opaque, only their SHA-256 hash stored,
rotated on every use, reuse of any superseded token revokes the whole session (each carries a MAC under a
key of its session; that key is stored and only recognises past tokens, it does not make a valid one). Action tokens: hashed,
single-use, issuing a new one invalidates earlier ones of the same purpose, and every change to a password,
address, MFA or the right to sign in spends the outstanding ones in its own transaction. Decisions made on
a slow password hash are re-checked against the account inside the writing transaction. Account lockout after
`LOGIN_MAX_FAILURES` (default 10) within `LOGIN_LOCKOUT_MIN` (default 15). JWT: ES256, `kid` from
the key's own RFC 7638 thumbprint; `JWT_PREVIOUS_PUBLIC_KEY_PATH` lets a rotated signing key's
tokens keep verifying during the overlap window while new tokens are signed with the current key.
API keys (`id:secret[:role[:proxy]]`) compared in constant time. Stage 4 narrowed two things that
were previously unconditional for any valid key: a `role` (`read`/`write`/`readwrite`/`admin`, default
`readwrite`) gates the administration routes (`write`; `admin` for delete, anonymize, unlock, MFA reset and the PATCH fields
`email`, `mustChangePassword`, `password`) — every other route needs no particular role, since it proxies an end user's own action rather than being
back-office administration; and `X-Client-IP` is now trusted only from a key carrying the `proxy`
flag (`ApiKeyAuth.isProxyTrusted`) — every other key gets the socket's own peer address regardless
of what it sends in that header, closing the "any caller with a valid key can assert an arbitrary
client IP" gap this section used to document as a known limitation. A key deployed before Stage 4
(plain `id:secret`) keeps its full `readwrite` access unchanged, but does *not* gain `proxy` trust
automatically — see README.md's upgrade note.

## Scaling model

**B — single-node stateful.** One process, one SQLite file; the audit-forwarding drain and the
Fastify rate limiter are per-instance.

## Single-node / multi-node guarantees

One process per database file. `UNIQUE` constraints (email, token hashes) make the *data* correct
even under concurrent requests within that one process; running two processes against the same
file is not the supported or tested deployment model.

## Known failure modes

- notify down at registration time: the user account is still created, verification email is not
  sent, the response says so explicitly; `/ready` goes red so an operator notices notify is down
  even though auth itself is otherwise fine. Reset, resend and address-change mails wait in `mail_queue`.
- audit down, or refusing the key or URL, while forwarding is configured: security events stay in the
  `outbox` table until they are delivered, across restarts; the table grows meanwhile (alert on
  `audit_forward_pending` and `audit_forward_refused_status`). Login and session behaviour is unaffected.
- Process killed without SIGTERM mid-transaction: SQLite's own transaction guarantee prevents a
  half-written row; the `events` and `outbox` rows of a security event are part of the same transaction
  as the state change, so they are durable once it committed and the next start delivers them.
- Signing-key file lost without a backup: every previously issued access token becomes
  unverifiable; refresh tokens still work once a new key is provisioned (they are opaque, not JWTs).
