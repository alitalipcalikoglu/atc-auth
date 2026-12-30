# Operations

## Probes

```bash
curl -s $AUTH/health   # {"status":"ok"}
curl -s $AUTH/ready    # {"status":"ok"} when SQLite answers and notify's /health responds; 503 otherwise (cached 30 s)
```

## Metrics

```bash
curl -s $AUTH/metrics -H "Authorization: Bearer $KEY"
```

```
auth_users{status="active"} 1204
auth_users{status="disabled"} 3
auth_sessions_active 857
auth_mail_pending 0
auth_mail_total{result="sent"} 412
auth_mail_total{result="failed"} 3
auth_mail_total{result="dropped"} 0
auth_process_uptime_seconds 86400
```

`auth_mail_*` counts the link mails asked for by address (forgot, resend, address change). A `pending` that does not fall means notify refuses or cannot be reached; `dropped` are mails notify called invalid or that outlived their link.

## Environment

Required: `AUTH_API_KEYS`, `JWT_PRIVATE_KEY_PATH`, `JWT_ISSUER`, `JWT_AUDIENCE`, `NOTIFY_URL`, `NOTIFY_API_KEY`, `APP_NAME`, `VERIFY_URL_TEMPLATE`, `RESET_URL_TEMPLATE`. Full list: [.env.example](../.env.example).

- `JWT_ISSUER` is the public URL clients see, e.g. the gateway (`https://api.example.com`), not the internal address.
- `NOTIFY_API_KEY` must be one of notify's `NOTIFY_API_KEYS` secrets, ideally an entry named `atc-auth`.
- `TRUST_PROXY_HOPS` is the number of proxies that append to `X-Forwarded-For` before a request arrives here: `1` behind a gateway or nginx that faces the clients, `2` when a load balancer stands in front of that one, `0` when reached directly.
- One `AUTH_API_KEYS` entry per caller (`gateway:…`, `admin-panel:…`).

## Process manager

```bash
npm run keygen
pm2 start ecosystem.config.cjs
pm2 reload auth
```

`kill_timeout` is 20 s: SIGTERM stops accepting connections, finishes in-flight requests and mails, drains the audit backlog, closes the database. Mails still queued go out after the next start.

## Docker

```bash
docker build -t atc-auth .
docker run -d -p 3002:3002 -v atc-auth-data:/data -v $PWD/keys:/keys:ro --env-file .env atc-auth
```

`JWT_PRIVATE_KEY_PATH` defaults to `/keys/jwt-private.pem` inside the image.

## Logs

JSON lines. `Authorization` and `X-Access-Token` headers are redacted. Security-relevant lines: `refresh token reuse detected, session revoked` (warn), `verification email failed` (error, notify unreachable at sign-up), `mail failed; it stays queued` (error, retried).

## Backups

```bash
sqlite3 data/auth.db ".backup 'auth-$(date +%F).db'"
```

Back up the private key separately and offline; losing it only forces a re-login of every user, leaking it lets anyone mint tokens.
