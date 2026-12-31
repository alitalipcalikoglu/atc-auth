# Forced password change and unlock

Two administrative actions for support and security teams. Both need an API key with the `admin` role (`id:secret:admin`); a `readwrite` key gets `403 FORBIDDEN`.

## Require a new password

```bash
authcurl -X PATCH $AUTH/v1/users/usr_mgx1k2ab… -d '{ "mustChangePassword": true }'
```

```json
{ "user": { "id": "usr_mgx1k2ab…", "mustChangePassword": true, "…": "…" } }
```

In the same transaction every session and every remembered device of the user is revoked (`sessions.revoked_all` is not emitted; the flag event `password.change_required` with `meta.by: "admin"` is). The user gets a "password change required" mail. Nothing else about the account changes: the current password still works for the password step.

### Or hand out a temporary password

```bash
authcurl -X PATCH $AUTH/v1/users/usr_mgx1k2ab… -d '{ "password": "Welcome-2026-Change-Me" }'
```

The policy applies (`400 WEAK_PASSWORD` otherwise), the old hash goes into the password history, sessions and devices are revoked, and `mustChangePassword` is set automatically: the temporary password gets the user through the password step exactly once. Events: `password.reset` (`by: "admin"`) then `password.change_required`.

### What the user sees

```bash
authcurl -X POST $AUTH/v1/auth/login -d '{"email":"ada@example.com","password":"Welcome-2026-Change-Me"}'
```

With MFA on, this is still `401 MFA_REQUIRED` first; the code (or a passkey) is still checked. Only when every factor has passed does the service answer:

```json
HTTP 403
{ "error": { "code": "PASSWORD_CHANGE_REQUIRED", "message": "a new password must be set before signing in",
             "details": { "changeToken": "Zx8…", "changeTokenExpiresAt": "2026-10-16T10:10:00.000Z" } } }
```

No session was started. Your frontend shows a "set a new password" form and your backend posts:

```bash
authcurl -X POST $AUTH/v1/auth/password/change -d '{"changeToken":"Zx8…","newPassword":"a brand new long passphrase"}'
```

`204`: the flag is cleared, the password replaced (history and breach checks apply; a refused password leaves the token usable), every session revoked once more, `password.changed` recorded with `meta.via: "change_token"`. The user now signs in normally. The change token is single use and lives ten minutes; `401 INVALID_TOKEN` afterwards, start again at the password step. No `X-Access-Token` is involved: the two forms of this route are `{ currentPassword, newPassword }` with a token or `{ changeToken, newPassword }` without, never both (`400`).

A reset through the e-mail link (`POST /v1/auth/password/forgot` → `reset`) clears the requirement too.

### Waive it

```bash
authcurl -X PATCH $AUTH/v1/users/usr_mgx1k2ab… -d '{ "mustChangePassword": false }'
```

`password.change_waived`. Sessions revoked earlier stay revoked, and a change token already handed out stops working.

## Unlock

An account that hit `LOGIN_MAX_FAILURES_TOTAL`, or whose owner is locked out from their own address, normally waits `LOGIN_LOCKOUT_MIN` (doubling per repeat for an address, always the same for the account). Support can clear it now:

```bash
authcurl -X POST $AUTH/v1/users/usr_mgx1k2ab…/unlock
```

```json
{ "user": { "id": "usr_mgx1k2ab…", "lockedUntil": null, "…": "…" } }
```

Clears the account counter and lock and every per-address counter and lock. Known sign-in devices (for the "new device" mail) are kept. The event is `user.unlocked` with `meta.wasLocked` (true when a lock was actually in force), forwarded to the audit service as `atc-auth.user.unlock`. Idempotent: unlocking an unlocked account is a `200` and still recorded, so the audit trail shows who pressed the button.

## Pitfalls

- `mustChangePassword` and `password` in a PATCH need `admin`; as does `email`; a `readwrite` key may still change `name` and `status` with the same route.
- Setting `status: "disabled"` together with `mustChangePassword: true` is allowed; the user is told to change the password but cannot sign in until re-enabled.
- The change token is **not** an access token: it opens exactly one route (`password/change`) and nothing else.
