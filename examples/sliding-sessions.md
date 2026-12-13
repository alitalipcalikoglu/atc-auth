# Sliding sessions

Every session (refresh-token family) has an expiry. How it moves is a deployment choice.

## Default: absolute

`SESSION_SLIDING=false` (default). The expiry is set once at sign-in to now + `REFRESH_TOKEN_TTL_DAYS` (default 30) and never changes: `refresh` rotates the token and keeps `refreshTokenExpiresAt` exactly as it was. After 30 days the user signs in again, however active they were. Simple to reason about and the right default for anything with money in it.

```bash
authcurl -X POST $AUTH/v1/auth/refresh -d '{"refreshToken":"…"}'
# tokens.refreshTokenExpiresAt is the same value the sign-in returned
```

## Sliding

```ini
SESSION_SLIDING=true
SESSION_MAX_LIFETIME=90d
```

Now every successful `refresh` moves the expiry to now + `REFRESH_TOKEN_TTL_DAYS`, but never past sign-in + `SESSION_MAX_LIFETIME` (a duration: `90d`, `2160h`, …; must be at least `REFRESH_TOKEN_TTL_DAYS`, default 90 days). An active user stays signed in; an idle one drops out after 30 days; nobody keeps one session longer than 90 days.

| Event | `refreshTokenExpiresAt` (TTL 30 d, cap 90 d) |
|---|---|
| sign-in on day 0 | day 30 |
| refresh on day 20 | day 50 |
| refresh on day 45 | day 75 |
| refresh on day 70 | day 90 (capped) |
| refresh on day 89 | day 90 (still capped) |
| refresh on day 91 | `401 INVALID_TOKEN` |

The expiry only moves forward: a refresh never shortens a session. Revocation, reuse detection and the per-user `MAX_SESSIONS` cap behave the same in both modes.

## Pitfalls

- Switching from absolute to sliding does not touch existing sessions until their next refresh; switching back leaves already-extended expiries where they are.
- `SESSION_MAX_LIFETIME` below `REFRESH_TOKEN_TTL_DAYS` is a configuration error at start, not a silent clamp.
- Access tokens are unaffected: they live `ACCESS_TOKEN_TTL_SEC` whatever the session mode.
