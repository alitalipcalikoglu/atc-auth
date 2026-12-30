# User administration

All under `/v1/users`, API key required. Intended for your backend's admin features and support tooling.

## Look up

```bash
authcurl "$AUTH/v1/users?email=ali@example.com"      # {"items":[{…}],"nextCursor":null}
authcurl $AUTH/v1/users/usr_mgx1k2ab…                     # {"user":{…}}
```

## List, newest first

```bash
authcurl "$AUTH/v1/users?limit=50"
authcurl "$AUTH/v1/users?limit=50&cursor=<nextCursor>"
```

## Search by name or e-mail

```bash
authcurl "$AUTH/v1/users?q=tali&limit=20"          # "Ali Talip", "talip.c@example.com", …
authcurl "$AUTH/v1/users?q=%40example.org"          # everyone at example.org
```

`q` is at least three characters and matches a prefix or a substring of the name or the address, case-insensitively (`AYŞ` finds `Ayşe`), through a trigram index that triggers keep in step with renames, address changes and deletes. Paging is the same `nextCursor` as the plain list. A shorter `q` is `400 VALIDATION_FAILED`; `email=` (exact) wins when both are given.

## Rename or disable

```bash
authcurl -X PATCH $AUTH/v1/users/usr_mgx1k2ab… -d '{ "name": "Ali T." }'
authcurl -X PATCH $AUTH/v1/users/usr_mgx1k2ab… -d '{ "status": "disabled" }'
```

Disabling revokes every session and every outstanding link and token at once (re-enabling does not bring them back); further logins answer `403 ACCOUNT_DISABLED`, refreshes fail, introspection reports `ACCOUNT_DISABLED`. `{ "status": "active" }` re-enables. An empty patch is `400`.

## Delete

```bash
authcurl -X DELETE $AUTH/v1/users/usr_mgx1k2ab…
```

`204`. Hard delete: sessions, pending tokens, queued mails and stored `Idempotency-Key` answers go with the user; the audit events keep the user id for the retention period.

## Sessions

```bash
authcurl $AUTH/v1/users/usr_mgx1k2ab…/sessions
```

```json
{ "items": [ { "id": "ses_mgx1k3cd…", "createdAt": "…", "lastUsedAt": "…", "expiresAt": "…", "ip": "203.0.113.9", "userAgent": "Mozilla/5.0" } ], "nextCursor": null }
```

Revoke one device or all:

```bash
authcurl -X DELETE $AUTH/v1/users/usr_mgx1k2ab…/sessions/ses_mgx1k3cd…    # 204
authcurl -X DELETE $AUTH/v1/users/usr_mgx1k2ab…/sessions          # {"revoked":3}
```

## Audit log

```bash
authcurl "$AUTH/v1/users/usr_mgx1k2ab…/events?limit=20"
```

```json
{ "items": [
    { "seq": 812, "type": "login.succeeded", "ip": "203.0.113.9", "meta": { "sessionId": "ses_mgx1k3cd…" }, "at": "…" },
    { "seq": 811, "type": "login.failed", "ip": "198.51.100.4", "meta": { "reason": "bad_password", "failures": 1 }, "at": "…" } ],
  "nextCursor": "eyJpZCI6ODExfQ" }
```

Older page: `?cursor=eyJpZCI6ODExfQ` (opaque: pass `nextCursor` back as it is; anything else is `400 INVALID_CURSOR`). Event types: `user.registered`, `email.verified`, `email.verification_resent`, `login.succeeded` (meta `method`: `password`, `password+totp`, `password+recovery`, `password+device`, `password+passkey`, `passkey`), `login.failed`, `login.mfa_required`, `login.mfa_failed`, `login.mfa_skipped`, `login.new_device`, `login.password_change_required`, `account.locked`, `user.unlocked`, `session.refreshed`, `session.reuse_detected`, `session.revoked`, `sessions.revoked_all`, `logout`, `password.reset_requested`, `password.reset`, `password.changed`, `password.change_failed`, `password.change_required`, `password.change_waived`, `mfa.*`, `mfa.device_remembered`, `mfa.device_forgotten`, `mfa.devices_forgotten`, `passkey.added`, `passkey.used`, `passkey.removed`, `passkey.failed`, `passkey.counter_regressed`, `email.*`, `account.disabled`, `account.enabled`, `account.anonymized`, `account.deleted`.

## Unlock an account (`admin` key)

```bash
authcurl -X POST $AUTH/v1/users/usr_mgx1k2ab…/unlock           # {"user":{…,"lockedUntil":null}}
```

Clears the account-wide counter and every per-address lock at once (the normal path is to wait out `LOGIN_LOCKOUT_MIN`). Recorded as `user.unlocked` with `meta.wasLocked`; forwarded to the audit service as `atc-auth.user.unlock`. A `readwrite` key gets `403 FORBIDDEN`. See [Forced password change and unlock](forced-password-change.md) for the matching "make them set a new password" action. Events older than `EVENT_RETENTION_DAYS` (default 90) are purged hourly.
