# Email change and personal data

## A user changes their email address

```bash
curl -s -X POST $AUTH/v1/auth/email/change -H "authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{ "email": "ali@example.com", "password": "the current password", "newEmail": "ali@new.example" }'   # 202
```

A mail with a link (`CHANGE_EMAIL_URL_TEMPLATE`, default `VERIFY_URL_TEMPLATE`) goes to the **new** address; nothing changes yet. Your frontend posts the token it finds in the link:

```bash
curl -s -X POST $AUTH/v1/auth/email/confirm -H "authorization: Bearer $KEY" -H 'content-type: application/json' -d '{ "token": "<token>" }'
```

The address changes and counts as verified (the mailbox was proven), the old address gets a notice, sessions stay. Reset and verification links sent to the old address, half-finished sign-ins and remembered devices stop working. Always `202` for the request, also when the new address belongs to someone else: no hint, no mail (the queue finds out afterwards, so the answer takes the same time). Wrong password: `401 INVALID_CREDENTIALS`; the same address: `400 INVALID_ARGUMENT`; the link is single use and expires after `VERIFY_TOKEN_TTL_MIN`.

A mistyped address can be corrected at once: ask again with the right one. It gets its own mail and the link sent to the wrong address stops working. A repeat to the same address within `RESEND_COOLDOWN_SEC` (default 60) sends nothing. After five mails to different addresses within that time the latest request waits until it has passed; earlier waiting ones are dropped.

An operator can set it directly: `PATCH /v1/users/:id { "email": "..." }` (an `admin` key; whoever owns the address can reset the password, so `readwrite` answers `403 FORBIDDEN`). The address starts unverified and a verification mail goes to it; `409 EMAIL_TAKEN` if it is in use. With `LOGIN_REQUIRES_VERIFIED_EMAIL=true` the open sessions end too, because the new address is not verified yet.

## A data-subject request

```bash
curl -s -H "authorization: Bearer $KEY" $AUTH/v1/users/$ID/export      # everything stored about the person
curl -s -X POST -H "authorization: Bearer $KEY" $AUTH/v1/users/$ID/anonymize   # 204, irreversible; an admin key, readwrite answers 403
```

The export has `user`, `sessions` (ended ones too, with `revokedAt`, until the cleanup removes them), `passkeys`, `rememberedDevices`, `knownDevices` (a hash of the user agent, first and last seen), `failedSignIns` (counters per address), `links` (verification, reset and address-change links with the address they were for), `pendingMails` and `events`. It never holds password hashes, the TOTP secret, recovery codes or tokens.

Anonymizing keeps the row and its id (events and other services still resolve it) but removes the person: the address becomes `anonymized-<id>-<random>@anonymized.invalid`, the name, password, sessions, one-time links (with the new address of a pending change), queued mails, known devices and stored `Idempotency-Key` answers go, the account is disabled and the addresses and details in its events are cleared, also in audit events not yet forwarded. It publishes `auth.user.anonymized` (see [events](events.md)). `DELETE /v1/users/:id` (also `admin`) removes the row and all of that too, but the security events stay with their addresses until `EVENT_RETENTION_DAYS`; anonymize first when they must go at once.

Pitfalls:
- Anonymizing does not reach other services (orders, payments, support tools): subscribe to `auth.user.anonymized` and erase there too. atc-payments has its own anonymize endpoint for customer data.
- Copies in the audit service are not rewritten: that log is append-only by design and the events carry the user id, not the address.
