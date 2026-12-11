# AGENTS.md

This file provides guidance to coding agents working with code in this repository.

ThreatWatch is a monorepo with two independent components. Docs and user-facing text are in Portuguese (agent README) and English (web); code and commits are in English (Conventional Commits: `feat(web): ...`, `fix(agent): ...`).

- `agent/`: C++17 daemon (`ssh-monitor-agent`) that reads sshd (journald or `auth.log`) and nginx access logs, queues events in local SQLite, and ships them in batches over HTTPS.
- `web/`: ingestion API + detection worker + live dashboard (Express/TypeScript, Sequelize raw SQL + Umzug, PostgreSQL, Socket.IO, React/Vite).

The two meet at the HTTP contract (`/api/v1/agents/register`, `/events/batch`, `/agents/heartbeat`), documented in `agent/README.md` ("Contrato com a API") and enforced on the server by `web/backend/src/events/validate.ts` and `web/backend/tests/contract.test.ts`. Change both sides together.

## Versioning (required on every `feat`/`fix` commit)

Bump the touched component's version in the same commit: `feat` → minor, `fix` → patch; ci/docs/chore → no bump. No git tags unless asked.

- web: backend and frontend share one number: `npm version <minor|patch> --no-git-tag-version` in both `web/backend` and `web/frontend`.
- agent: `project(... VERSION x.y.z)` in `agent/CMakeLists.txt`. Releasing is a `v<version>` tag on `main`; CI checks the tag matches the package and publishes the Release that machines auto-update from (`agent/packaging/update.sh`).

## Agent (`agent/`)

```sh
cmake -S agent -B build && cmake --build build -j
ctest --test-dir build --output-on-failure                  # GoogleTest unit tests
build/unit_tests --gtest_filter='Parser.*'                  # single test/suite
agent/tests/integration/run.sh build/ssh-monitor-agent      # end-to-end against tests/integration/mock_api.py (HTTPS)
agent/tests/update/run.sh                                   # auto-update script test
(cd build && cpack)                                         # .deb
```

CI (`.github/workflows/agent.yml`) additionally builds with `-DSSHMON_WERROR=ON`, runs cppcheck, clang-tidy (`clang-analyzer-*`, `bugprone-*`), shellcheck on the shell scripts, ASan/UBSan/TSan builds (clang, `-DCMAKE_BUILD_TYPE=Debug`), a libFuzzer run (`-DSSHMON_FUZZ=ON`) and CodeQL. The release job needs all of them green.

Architecture: everything except `main.cpp` is the static lib `sshmon_core` (`src/{parsers,collectors,storage,transport,config}` + `agent_service.cpp`, public headers in `include/sshmon/`); unit tests link it. `AgentService` runs two threads, each with its own SQLite connection: the collector loop (`Collector` → `RawEntry` → parser → `Storage`) and the transport loop (batch POST + 60 s heartbeat). Event and checkpoint (journal cursor or `dev:inode:offset`) are written in one transaction; the queue is at-least-once, so the API dedupes by (agent, eventId). Never hold a SQLite transaction across HTTP. Parsers treat all log text as attacker-controlled (the username can contain anything, so `ssh_parser.cpp` anchors on the last ` port `). Packaging is Debian-only: systemd units, `update.sh`, and maintainer scripts in `packaging/`. The service must stay non-root and unprivileged.

## Web (`web/`)

```sh
cd web
./scripts/dev-cert.sh                  # self-signed cert (agent talks HTTPS only)
docker compose up -d --wait postgres   # Postgres on 127.0.0.1:5433, plus the threatwatch_test DB
(cd backend && npm ci && npm start)    # https://localhost:8443, runs migrations on start
(cd backend && npm run worker)         # detection worker: separate process
(cd frontend && npm ci && npm run dev) # http://127.0.0.1:5173
(cd backend && npm test && npm run typecheck)   # needs the postgres container; `npm run lint` is just tsc
(cd backend && npx tsx --test --test-concurrency=1 --test-name-pattern='<name>' tests/contract.test.ts)  # single test (set DATABASE_URL as in `npm test`)
(cd frontend && npm run build)
(cd backend && npm run enroll -- <client> <machine> <expected-hostname>)   # one-time agent token; `npm run revoke` to undo
```

CI (`.github/workflows/web.yml`) also runs `npm audit --audit-level=high`, Semgrep and a ZAP baseline scan, then deploys from `main` over SSH to a Docker Compose host (`web/deploy/DEPLOY.md`; nginx adds basic-auth and rate limiting in front).

Architecture:
- Backend is Express 5 ESM run directly with `tsx` (no build step). `app.ts` mounts `agentApi` (`/api/v1`, bearer credentials hashed with `hashSecret`) and the admin/alerts routers (`/api`). Data access is raw SQL via `select()` in `db.ts`, not Sequelize models. Schema changes are new numbered files in `backend/migrations/` (Umzug).
- Ingest and detection are decoupled: `/events/batch` writes events and an `outbox` row in the same statement. `detection/worker.ts` is a separate process that claims outbox rows (`FOR UPDATE SKIP LOCKED`), runs the rules in `detection/engine.ts` and deletes the rows in one transaction, then `NOTIFY alerts`. The API listens and pushes to the dashboard through Socket.IO (`realtime.ts`, `notify()` only after commit). The worker also sends alert email (`notifications/email.ts`, enabled by `SMTP_URL`). Rules (thresholds, windows, severity) live in the `detection_rules` table. The global IP allowlist suppresses security alerts and email.
- Alert and rule changes go to `audit_logs`.
- Compose: the `worker` waits for the `app` healthcheck (`/health` answers only after migrations ran). Never publish port 3200 as `3200:3200`; Docker's iptables rules bypass nginx and ufw and would expose the unauthenticated `/api` (keep `127.0.0.1:3200:3200`).
- Frontend (`frontend/src`) is a small React 19 + Vite SPA (`App.tsx`, `Alerts.tsx`, `IpMap.tsx` with Leaflet). In the container the backend serves the built bundle (`STATIC_DIR`).
- Known gaps, by design for now: no login/RBAC and no per-client isolation on the admin API or Socket.IO, so the API binds to 127.0.0.1 by default. Don't expose it without the nginx basic-auth in front.
