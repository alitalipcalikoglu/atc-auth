# Passkeys (WebAuthn)

Users can sign in with the platform authenticator of their device (Touch ID, Windows Hello, Android, a security key) instead of a code, and, when the deployment allows it, instead of the password too. The service implements the relying-party side of WebAuthn Level 2 with `node:crypto` alone: CBOR decoding, COSE keys, ES256 and RS256 signatures, `none` and `packed` attestation.

## Configure

```ini
RP_ID=shop.example.com
RP_ORIGINS=https://shop.example.com,https://www.shop.example.com
PASSKEY_PASSWORDLESS=false
PASSKEY_CHALLENGE_TTL_SEC=300
```

`RP_ID` is the registrable domain your pages live on; browsers refuse a credential whose RP id is not the page host or a parent of it. Every origin that runs the ceremony is listed in `RP_ORIGINS` (https; `http://localhost:5173` only with `ALLOW_INSECURE_URLS=true` for a local install). Both or neither: without them every passkey route answers `503 PASSKEY_UNAVAILABLE`.

## Register (signed-in user)

Your backend asks for creation options with the user's access token **and current password** (an access token that leaked must not be enough to bind an attacker's authenticator; a wrong password is `401 INVALID_CREDENTIALS` and counts toward the lockout):

```bash
authcurl -X POST $AUTH/v1/auth/passkeys/options -H "X-Access-Token: $ACCESS" -d '{"password":"correct horse battery staple"}'
```

```json
{ "options": {
    "rp": { "id": "shop.example.com", "name": "Shop" },
    "user": { "id": "dXNyX21neDFrMmFi…", "name": "ada@example.com", "displayName": "Ada" },
    "challenge": "r9Qk…43 chars…",
    "pubKeyCredParams": [ { "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 } ],
    "timeout": 300000,
    "excludeCredentials": [],
    "authenticatorSelection": { "residentKey": "preferred", "userVerification": "preferred" },
    "attestation": "none" } }
```

In the browser:

```js
const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
const credential = await navigator.credentials.create({ publicKey });
await fetch('/account/passkeys', { method: 'POST', body: JSON.stringify({ name: 'MacBook', credential: credential.toJSON() }) });
```

Your backend forwards it:

```bash
authcurl -X POST $AUTH/v1/auth/passkeys -H "X-Access-Token: $ACCESS" -d '{"name":"MacBook","credential":{"id":"…","rawId":"…","type":"public-key","response":{"clientDataJSON":"…","attestationObject":"…","transports":["internal","hybrid"]}}}'
```

```json
HTTP 201
{ "passkey": { "id": "pk_mgx1k9…", "name": "MacBook", "credentialId": "…", "alg": "ES256", "transports": ["internal","hybrid"], "signCount": 0, "backedUp": true, "createdAt": "…", "lastUsedAt": null } }
```

What was checked: `clientDataJSON.type` is `webauthn.create`, its `challenge` is one this service issued to this user in the last `PASSKEY_CHALLENGE_TTL_SEC` (and is now spent), its `origin` is in `RP_ORIGINS`; the attestation object decodes as CBOR; `authData.rpIdHash` is SHA-256 of `RP_ID`; the user-presence flag is set; the attested credential's COSE key is EC2/P-256 with ES256 or RSA 2048–4096 with RS256; the credential id matches `credential.id`; the format is `none` (empty statement) or `packed` (self attestation verified with the credential key, or a statement verified against the leaf certificate in `x5c`; the certificate is **not** chained to a vendor root, so this proves well-formedness, not which hardware signed). Anything else is `400 PASSKEY_INVALID` with `details.reason` (`challenge`, `origin`, `rp_id`, `attestation`, `cose`, `cbor`, `credential_id`, `user_presence`), recorded as `passkey.failed`. An authenticator already registered (to anyone) is `409 PASSKEY_EXISTS`. The user is mailed "a passkey was added"; `user.passkeys` counts them.

## Sign in: passkey as the second factor

The password step is unchanged. With `MFA_REQUIRED` in hand, ask for request options with the `mfaToken`:

```bash
authcurl -X POST $AUTH/v1/auth/login/passkey/options -d '{"mfaToken":"q3V…"}'
```

```json
{ "options": { "challenge": "…", "rpId": "shop.example.com", "timeout": 300000, "userVerification": "preferred",
               "allowCredentials": [ { "type": "public-key", "id": "…", "transports": ["internal","hybrid"] } ] } }
```

`404 PASSKEY_NOT_FOUND` when the account has no passkey (offer the code field instead). Browser:

```js
const assertion = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
```

Backend:

```bash
authcurl -X POST $AUTH/v1/auth/login/passkey -d '{"mfaToken":"q3V…","rememberDevice":true,"credential":{"id":"…","rawId":"…","type":"public-key","response":{"clientDataJSON":"…","authenticatorData":"…","signature":"…","userHandle":null}}}'
```

`200 { user, tokens, deviceToken?, deviceTokenExpiresAt? }`: the same answer as `login/mfa`, `rememberDevice` included. The MFA challenge is spent; a wrong signature (`400 PASSKEY_INVALID`, reason `signature`) leaves it open for a retry with a fresh options call. The audit log gets `passkey.used` and `login.succeeded` with `method: "password+passkey"`.

## Sign in: passwordless

With `PASSKEY_PASSWORDLESS=true` the same two routes work without `mfaToken`:

```bash
authcurl -X POST $AUTH/v1/auth/login/passkey/options -d '{}'
# options.allowCredentials is [] (the browser offers the discoverable credentials it has for RP_ID), options.userVerification is "required"
authcurl -X POST $AUTH/v1/auth/login/passkey -d '{"credential":{…,"response":{…,"userHandle":"dXNyX21neDFrMmFi…"}}}'
```

The credential must be a discoverable one (the authenticator returns `userHandle`, which must be the user's id as the options encoded it), user verification must have happened (UV flag; a biometric or PIN), and the account must be active and not locked. A passkey with UV is possession plus knowledge/biometric, so an account with TOTP on is signed in without a code; `login.succeeded` says `method: "passkey"`. With the option off the options call is `403 PASSKEY_NOT_ALLOWED`. No `deviceToken` is ever answered on this path.

## Clone detection

Authenticators keep a signature counter. If an assertion arrives with a counter that is not larger than the stored one (and the authenticator does count: both values 0 means it does not), the sign-in is refused with reason `counter` and `passkey.counter_regressed` is recorded with both values. Show it to the user and suggest removing that passkey.

## List and remove

```bash
authcurl $AUTH/v1/users/usr_mgx1k2ab…/passkeys                      # {"items":[{…}],"nextCursor":null}
authcurl -X DELETE $AUTH/v1/users/usr_mgx1k2ab…/passkeys/pk_mgx1k9…  # 204, user is mailed; 404 PASSKEY_NOT_FOUND afterwards
```

`write` role. Use the list for the user's own security page (through your backend) and for support. Anonymising a user removes their passkeys; deleting cascades.

## Pitfalls

- Everything binary is base64url, as `PublicKeyCredential.toJSON()` produces; `INVALID_ARGUMENT` names the field when it is not.
- A challenge is spent by the first response that names it, right or wrong: after any `PASSKEY_INVALID`, call the options route again.
- `rp.name` is `APP_NAME`; the browser shows it in the prompt.
- Attestation is requested as `none`, so most authenticators send no statement; the `packed` support is for those that send one anyway. Formats such as `fido-u2f`, `tpm`, `android-key` and `apple` are refused: ask for `none`.
- A forced password change (`PASSWORD_CHANGE_REQUIRED`), a disabled account and, with `LOGIN_REQUIRES_VERIFIED_EMAIL=true`, an unverified address (`EMAIL_NOT_VERIFIED`) still stop a passkey sign-in; a passkey does not bypass administrative state.
