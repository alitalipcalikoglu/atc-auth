# Forgot and reset password

## 1. Request a reset link

```bash
authcurl -X POST $AUTH/v1/auth/password/forgot -d '{ "email": "ali@example.com" }'
```

Always `202 {"accepted":true}`, even for unknown or disabled accounts, so the endpoint cannot be used to discover users. If the account exists, notify sends the `password-reset` template with `RESET_URL_TEMPLATE` filled in and the requester's IP (from `X-Client-IP`) shown in the mail.

The answer does not wait for the mail. The request is stored and answered in the same time whatever the address is; a background queue then looks the account up and hands the mail to notify. When notify is down the mail is retried (5 s, doubling to 5 min) until `RESET_TOKEN_TTL_MIN` has passed, also after a restart. `auth_mail_pending` and `auth_mail_total` on `/metrics` show the queue.

Throttled per user by `RESEND_COOLDOWN_SEC`; a second request inside the window still answers `202` but sends nothing.

## 2. Reset

The user lands on your frontend with `?token=…` and types a new password. Your backend calls:

```bash
authcurl -X POST $AUTH/v1/auth/password/reset -d '{ "token": "Zx9k…", "password": "a brand new strong password" }'
```

`200` with the user. Side effects:

- every session of the user is revoked (all devices logged out)
- other reset links, change tokens, a pending address change, half-finished sign-ins and remembered devices stop working
- the email is marked verified (the user proved they own the mailbox)
- `password.reset` is recorded in the audit log

## Weak password does not burn the link

```bash
authcurl -X POST $AUTH/v1/auth/password/reset -d '{ "token": "Zx9k…", "password": "short" }'
```

`400 WEAK_PASSWORD` and the token stays valid, so the user can try again with a better password. Only a successful reset consumes it.

## Expired or used link

`401 INVALID_TOKEN` "reset link is invalid or expired". Tokens last `RESET_TOKEN_TTL_MIN` (default 60). Requesting a new link invalidates any earlier one, and so does any other change to the password, the address or MFA, or disabling the account.
