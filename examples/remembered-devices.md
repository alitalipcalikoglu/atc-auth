# Remembered devices

A user with two-step verification normally types a code at every sign-in. With `MFA_REMEMBER_DAYS` above 0 (default 30) the second step can answer a **device token** that this browser presents next time, so the code is asked once per device per month. The password is always required; the token only replaces the second factor.

## Remember this browser

The second step (TOTP, recovery code **or a passkey**) takes `rememberDevice: true`:

```bash
authcurl -X POST $AUTH/v1/auth/login/mfa -d '{"mfaToken":"q3V…","code":"492039","rememberDevice":true}'
```

```json
{
  "user": { "…": "…" },
  "tokens": { "…": "…" },
  "deviceToken": "k9sT…43 characters…",
  "deviceTokenExpiresAt": "2027-01-12T10:05:00.000Z"
}
```

Store `deviceToken` on the device only (an `HttpOnly` cookie scoped to your sign-in page, or local storage behind your own policy). It is shown once; the service keeps a SHA-256 of it, the address and agent of the sign-in, and the expiry. Without `rememberDevice` (or with `MFA_REMEMBER_DAYS=0`) the answer has no `deviceToken`.

## Sign in with it

```bash
authcurl -X POST $AUTH/v1/auth/login -d '{"email":"ada@example.com","password":"correct horse battery staple","deviceToken":"k9sT…"}'
```

Right password + valid token → `200 { user, tokens }` straight away; the audit log gets `login.mfa_skipped` with the device id, and the device's `lastUsedAt`/`ip` move. Right password + unknown, expired or someone else's token → the normal `401 MFA_REQUIRED` (the token is simply ignored, nothing is revealed about it). Wrong password → `401 INVALID_CREDENTIALS` as always; the device token does not soften the lockout.

## List and forget

```bash
authcurl $AUTH/v1/users/usr_mgx1k2ab…/devices
```

```json
{ "items": [ { "id": "dev_mgx1k9…", "ip": "203.0.113.9", "userAgent": "Mozilla/5.0 …", "createdAt": "…", "lastUsedAt": "…", "expiresAt": "…" } ], "nextCursor": null }
```

Expired devices are not listed (the maintenance job purges them hourly).

```bash
authcurl -X DELETE $AUTH/v1/users/usr_mgx1k2ab…/devices/dev_mgx1k9…    # 204; 404 DEVICE_NOT_FOUND afterwards
authcurl -X DELETE $AUTH/v1/users/usr_mgx1k2ab…/devices               # {"forgotten":2}
```

`write` role. Show the list on the user's security page through your backend so the owner can drop a device they do not recognise.

## When devices are dropped automatically

Every remembered device is forgotten when the password changes (by the user, by the reset link, by the forced-change flow, by an administrator's temporary password), when the email address changes, when MFA is turned on or off, reset by an administrator or gets new recovery codes, and when the account is disabled. The next sign-in on every browser asks for the code again.

## Pitfalls

- The device token is a bearer secret worth one factor. Treat it like a refresh token: never log it, never put it in a URL.
- `MFA_REMEMBER_DAYS` caps the life; the service does not extend it on use. After expiry the user is asked for a code and may tick "remember" again.
- A passwordless passkey sign-in never answers a device token (there is no second step to skip).
