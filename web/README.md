# ThreatWatch web (MVP slice)

Agent ingestion API (spec v1.1 §4–5), detection worker + alerts (§7) and a live dashboard. Stack: Express/TypeScript, Sequelize (raw SQL + Umzug migrations), PostgreSQL, Socket.IO, React/Vite.

**Not deployable as is:** no login/RBAC, no per-client isolation on the admin API or Socket.IO. The API binds to 127.0.0.1 by default — keep it that way until stage 1 (auth) lands. Production puts it behind nginx with basic-auth + a rate limit on `/api/v1/`; see [deploy/DEPLOY.md](deploy/DEPLOY.md) (CI/CD via `.github/workflows/web.yml` → Docker Compose on the droplet).

## Run (dev)

```bash
cd web
./scripts/dev-cert.sh                 # self-signed cert for localhost (certs/)
docker compose up -d --wait postgres  # Postgres only on 127.0.0.1:5433 (+ threatwatch_test DB)
(cd backend && npm ci && npm start)   # https://localhost:8443, runs migrations on start
(cd backend && npm run worker)        # detection worker (separate process; needs migrations applied)
(cd frontend && npm ci && npm run dev) # http://127.0.0.1:5173
```

## Connect an agent

```bash
cd backend && npm run enroll -- <client> <machine> <expected-hostname>   # prints a 15-min single-use token
```

Agent config (`caFile` = `web/certs/cert.pem`, `apiUrl` = `https://localhost:8443`), then
`ssh-monitor-agent register --config agent.json` (paste the token at the prompt) and `ssh-monitor-agent run --config agent.json`.
Revoke: `npm run revoke -- <client> <machine>`.

## Detection

Events are queued in `outbox` in the same statement that stores them; the worker claims them (`FOR UPDATE SKIP LOCKED`),
evaluates the rules and deletes them in one transaction, then `NOTIFY alerts` → API → Socket.IO.
Rules live in `detection_rules` (`GET /api/rules`, `PATCH /api/rules/:id` with `enabled|threshold|windowSec|severity`):

| Rule | Default | Category |
|---|---|---|
| brute_force | 10 failures, same IP, 60 s | security / high |
| password_spraying | 5 distinct users, same IP, 5 min | security / high |
| login_after_failures | accepted login after 5 failures, same IP+user, 10 min | security / high |
| agent_offline | no heartbeat for 5 min (auto-resolves) | operational |
| agent_degraded | collector `degraded`/`error` (auto-resolves) | operational |

One unresolved alert per rule/machine/IP(/user) aggregates new evidence. `invalid_user` + `authentication_failed`
of the same attempt (same IP:port) count once. Alerts: `GET /api/alerts`, `GET /api/alerts/:id`,
`PATCH /api/alerts/:id {status: acknowledged|resolved, comment}` — every change goes to `audit_logs`.

**Ignored IPs (allowlist):** events from a listed IP or CIDR are stored but never raise security alerts (or emails).
Global, edited in the dashboard (IPs ignorados) or via `GET /api/allowlist`, `POST /api/allowlist {cidr, note}`,
`DELETE /api/allowlist/:cidr` (URL-encoded, e.g. `10.0.0.0%2F8`). Takes effect for events processed after the change;
alerts already open stay open until resolved. Changes go to `audit_logs`.

## Email notifications

The worker emails each **new** alert (not its later aggregations, acks or resolution) to the recipients of its machine.
Configure per machine in the dashboard (Frota → E-mail) or `PUT /api/machines/:id/notifications
{emails: [...], security: bool, operational: bool}`. Set on the worker (in `web/.env` for compose):

- `SMTP_URL`: nodemailer connection URL, e.g. `smtps://user:pass@smtp.example.com:465`. Unset = email off.
- `MAIL_FROM`: sender, default `ThreatWatch <threatwatch@localhost>`.

A failed send is retried after 1 min; alerts raised while a machine had no recipients are never mailed later.

## Test

```bash
(cd backend && npm test && npm run typecheck)   # contract tests against the threatwatch_test DB
(cd frontend && npm run build)
```
