# SecureCheck

**SecureCheck is a read-only Linux security auditing platform with a web dashboard.** Register local or remote
(SSH) Linux targets, run evidence-based security audits, review findings, track audit history and export JSON/PDF
reports.

SecureCheck is built so that it **never changes the systems it inspects** and **never invents results**. Every
PASS/FAIL result cites the collector output behind it; anything that cannot be determined is reported as `UNKNOWN`,
`ERROR` or `NOT_APPLICABLE` never as a pass. There is no remediation feature, no shell and no arbitrary-command
endpoint: findings include manual recommendations only.

> **Scope of this release:** SecureCheck 0.1.0 ships 27 baseline rules. It is **not** a certified CIS benchmark
> implementation and **not** a complete vulnerability/CVE scanner. See [Known limitations](#known-limitations).

![SecureCheck dashboard](docs/screenshots/dashboard.png)

## Table of contents

- [Features](#features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Security principles](#security-principles)
- [Read-only scanning](#read-only-scanning)
- [Scanning modes](#scanning-modes)
- [Audit modules and rules](#audit-modules-and-rules)
- [Requirements](#requirements)
- [Installation](#installation)
- [Docker Compose quick start](#docker-compose-quick-start)
- [Environment configuration](#environment-configuration)
- [Using the dashboard](#using-the-dashboard)
- [Running an audit](#running-an-audit)
- [Running the tests](#running-the-tests)
- [Screenshots](#screenshots)
- [Known limitations](#known-limitations)
- [Security disclosure](#security-disclosure)
- [License](#license)

## Features

- **Local and remote scanning.** Local targets inspect the worker host or its container with an explicit
  `scan_scope` recorded on every audit so container scans are never presented as host scans. Remote targets are
  reached over **verified SSH** with a **pinned host key** and a closed read-only command allowlist.
- **27 built-in rules in six categories** SSH, firewall, users & privileges, packages, services, file
  permissions (see [Audit modules and rules](#audit-modules-and-rules)).
- **Evidence-based results** with normalized statuses (`PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`, `ERROR`) and
  sanitized, traceable evidence (`source`, `description`, `excerpt`). Password hashes are never stored.
- **Transparent assessment**: a severity-weighted score (0–100) **plus** a separate coverage figure; the formula
  and interpretation note are shown in the UI and in every report. `UNKNOWN`/`ERROR` never count as passing.
- **Findings lifecycle** per (server, rule): first-seen / last-seen, times seen, auto-resolve on a later PASS,
  filtering, search and evidence.
- **Audit history and comparison**, retry / cancel, worker-crash recovery (`interrupted`), queue durability across
  worker and Redis restarts.
- **Reports**: JSON and PDF with SHA-256 checksums and stored metadata.
- **Security**: scrypt password hashing, opaque server-side sessions, session-bound CSRF header, RBAC
  (admin / analyst / viewer) with ownership isolation enforced in the API, Redis rate limits, Fernet-encrypted SSH
  credentials, SSRF-aware target validation, audit log of every mutation, security headers.
- **Documentation center** in the dashboard: 14 markdown articles covering installation, scanning modes, rules,
  findings, scoring, reports, security, troubleshooting and FAQ.

## Architecture

```text
browser ──> frontend (React + TypeScript + Vite + Tailwind, nginx) ──/api──> backend API (FastAPI) ──> PostgreSQL
                                                               │
                                                               └─ enqueue audit (Celery + Redis)
                                                               ▼
                                                         worker (Celery)
                                                               │ imports
                                                               ▼
                 securecheck_scanner: YAML rules + registered handlers + collectors
                 LocalTarget (host / container / read-only host mount)    SSHTarget (pinned key, allowlist)
```

| Component | Location | Responsibility |
|---|---|---|
| Scanner engine | `backend/scanner/securecheck_scanner/` | rule loader/validator, handler registry, collectors, targets, engine, scoring, JSON report, CLI independent of FastAPI/SQLAlchemy |
| Backend API | `backend/securecheck/` | auth + RBAC, servers, host-key pinning, audits, findings, reports, rules catalogue, settings, audit log; `backend/alembic/` migrations |
| Worker | `backend/securecheck/worker/` | Celery task: claims a queued audit, runs the scanner, stores results/findings, heartbeat, cancellation, typed failure handling |
| Dashboard | `frontend/` | React SPA: Overview, Servers, Security Audits, Findings, Reports, Security Rules, Docs, Settings |
| Deployment | `deploy/` | Dockerfiles (non-root), Compose stack, nginx config, optional SSH testbed container, host-scan overlay |
| Scripts | `scripts/` | dev PostgreSQL/Redis services, live integration harness |
| Docs | `docs/ARCHITECTURE.md`, `frontend/src/content/docs/` | design notes and the in-app user documentation |

The API never executes scanner code in-request: audits are queued, claimed atomically by a worker, and the worker
updates `executed_rules`, progress and a heartbeat after every rule. A job whose heartbeat is older than
`SECURECHECK_STALE_JOB_SECONDS` is marked `interrupted` and can be retried explicitly by an operator nothing is
retried automatically.

## Technology stack

| Layer | Stack |
|---|---|
| Backend | Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2 (async), Alembic, PostgreSQL 16 |
| Queue | Celery 5 + Redis 7 |
| Scanner | Python, YAML rule definitions, explicit Python handlers, `paramiko` for SSH |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, React Router, TanStack Query |
| Reports | JSON (own schema `securecheck.report/1`) and PDF (ReportLab) |
| Deployment | Docker Compose (api, worker, postgres, redis, nginx-served frontend), non-root images |
| Tests | Pytest (backend, scanner, live layer), Vitest (frontend), Playwright (browser verification script) |

## Security principles

1. **Read-only by design** the scanner can only run commands on a closed allowlist of inspection commands; a
   mutation attempt raises `ReadOnlyViolation` before anything executes. There is no remediation endpoint.
2. **Evidence-based findings** PASS/FAIL require evidence that can be traced to collector output; missing data is
   `UNKNOWN`, a failed rule is `ERROR`, and neither is ever treated as PASS.
3. **Least privilege** non-root API/worker/frontend images; PostgreSQL and Redis are not published; the scanner
   works without root and reports permission limits as `UNKNOWN` with the reason.
4. **Secure credential handling** SSH passwords/keys are encrypted at rest (Fernet), never returned by the API,
   never logged, and excluded from reports and audit logs.
5. **Host-key pinning** remote targets require an explicitly confirmed SHA-256 host-key fingerprint; connections
   use `RejectPolicy` so a changed key aborts before authentication.
6. **Server-side authorization** roles and ownership are enforced in the API; the frontend only hides controls.
7. **Defence in depth** CSRF token bound to the session, login and API rate limits, SSRF-aware target policy
   (scheme, credentials, metadata/loopback/link-local addresses), strict input validation, parameterised SQL, audit
   log of mutations.

Details: [SECURITY.md](SECURITY.md) and the in-app *Security* docs page.

## Read-only scanning

SecureCheck **never modifies the target system**. It does not change SSH or firewall configuration, install or
remove packages, restart services, create or delete users, change permissions, edit files, or run remediation
scripts. Every collector is an inspection command (for example `sshd -G`, `ufw status`, `systemctl list-units`,
`dpkg-query`, bounded `os.stat` loops) executed through a single allowlist in `securecheck_scanner/readonly.py`.
Arguments are checked as exact argv vectors no shell, no pipes, no `-c`.

Additional safeguards:

- **Bounded output** (per-collector size caps), **per-command timeouts** and **connection timeouts**.
- **Bounded file traversal** (fixed sensitive paths or a small policy list with max file count and deadline;
  symlinks are not followed to escape configured roots).
- **No arbitrary commands from users**: the API has no endpoint that accepts a command; remote scans only run the
  collectors' own allowlisted argv.
- **Ownership confirmation** is required when registering a target you must have authorization to audit it.
- The scanner integration tests snapshot key system files (hash, mode, uid, mtime, size) before and after a full
  local scan and assert they are unchanged, and the API test suite asserts there are no remediation/command routes.

## Scanning modes

| Mode | What is inspected | Notes |
|---|---|---|
| **Local — `container`** | The worker container when the worker runs in Docker | `scan_scope=container` is recorded on the audit and shown prominently; these results do not describe the physical host |
| **Local — `host`** | The host on which the worker runs (worker deployed directly on the host) | Run the worker outside Docker, or use the host-scan overlay |
| **Local — `host-filesystem`** | File-based rules against a read-only host mount (`SECURECHECK_LOCAL_ROOT_PREFIX`, e.g. `/host`) | Command-based rules are `UNKNOWN` in this mode; see `deploy/docker-compose.host-scan.yml` |
| **Remote — SSH** | A registered Linux host over SSH | Pinned host key, non-root SSH account recommended, fixed collectors only |

`SECURECHECK_LOCAL_SCAN_MODE` selects `auto` (default; `container` inside Docker), `container`, `host` or
`host-filesystem`. Remote targets are validated before any connection: hostname/IP format, blocked metadata and
loopback addresses (configurable), optional blocking of private ranges, and credential length limits.

## Audit modules and rules

| Category | Rules | What is checked |
|---|---|---|
| `ssh` (11) | SSH-001…SSH-011 | effective `PermitRootLogin`, `PasswordAuthentication`, `PubkeyAuthentication`, protocol, `MaxAuthTries`, `PermitEmptyPasswords`, `X11Forwarding`, host key file permissions, `sshd_config` permissions, `PermitUserEnvironment`, `LoginGraceTime` |
| `firewall` (3) | FW-001…FW-003 | which firewall is active (UFW, firewalld, nftables), default inbound policy, enabled at boot a running service alone is never treated as "configured correctly" |
| `users` (4) | USR-001…USR-004 | UID 0 accounts, empty-password accounts, administrative group membership, password-less sudoers entries |
| `packages` (3) | PKG-001…PKG-003 | distribution baseline, pending security updates vs general updates vs unknown, installed package inventory |
| `services` (4) | SVC-001…SVC-004 | failed systemd units, service inventory readability, legacy/cleartext services, audit logging service |
| `files` (2) | PERM-001…PERM-002 | permissions/ownership of sensitive system files, bounded world-writable scan of policy paths |

Rules live as YAML in `backend/scanner/securecheck_scanner/rules/*.yaml` and are validated at startup and on
every rules sync (strict schema: unique id, category, severity, description, handler, expected, recommendation,
platforms, schema version). YAML never contains executable code: the `handler` field must match a function in the
explicit Python registry, otherwise the rule is rejected. The **Security Rules** page is read-only by design.

Severity weights used by the score: `critical 10`, `high 6`, `medium 3`, `low 1`, `info 0`.
`score = passed weight / evaluated weight × 100` over applicable rules that produced PASS or FAIL;
`coverage = (PASS + FAIL) / applicable rules`. UNKNOWN, ERROR and NOT_APPLICABLE are excluded from the score and
reduce coverage. The UI and reports always show score **and** coverage together.

## Requirements

- Docker Engine 24+ with Compose v2.24+ (tested with Docker 29 / Compose v5)
- Outbound SSH access to the targets you register
- For development outside Docker: Python 3.12+, Node 22+ (22 LTS recommended)

## Installation

### Docker Compose (recommended)

```bash
git clone <your-fork>/securecheck.git && cd securecheck
cp .env.example .env
# edit .env and fill in ALL required values before the first start:
#   SECURECHECK_ENCRYPTION_KEY ............ output of the key generator below
#   SECURECHECK_BOOTSTRAP_ADMIN_PASSWORD .. at least 12 characters
#   POSTGRES_PASSWORD ..................... strong, unique password, e.g. `openssl rand -hex 24`
#                                           (required: there is no default and Compose refuses to start without it)
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
```

Generate a key:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

On start the API container applies Alembic migrations (`alembic upgrade head`), synchronises the YAML ruleset into
the database and creates the first administrator only when the users table is empty. PostgreSQL and Redis are not
published. Both published services are bound to loopback only by the Compose `ports` entries: the dashboard to
`127.0.0.1:8080` (override the port number with `SECURECHECK_WEB_PORT`) and the API to `127.0.0.1:8000` (override
with `SECURECHECK_API_PORT`). Health: `GET /healthz` (liveness) and `GET /readyz` (PostgreSQL + Redis).

`POSTGRES_PASSWORD` has no default: while it is empty, `docker compose` stops with
`set a strong unique POSTGRES_PASSWORD in .env`. Do not reuse the example values from
`scripts/docker-compose.dev.yml` in a real deployment — those credentials are for the local test services only.

Optional SSH testbed (an Ubuntu 24.04 container with intentionally weak sshd settings, user `audit`, published on
`127.0.0.1:2223`; test-only credentials are in `deploy/testbed/Dockerfile`):

```bash
docker compose --env-file .env -f deploy/docker-compose.yml --profile testbed up -d
```

### Local development

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e "backend[dev]"
cd frontend && npm ci && cd ..
docker compose -f scripts/docker-compose.dev.yml up -d --wait   # PostgreSQL :55432 + Redis :56379
./scripts/dev.sh                                                 # prints env exports for the API/worker
```

API and worker commands are in the in-app *Installation* docs page and in `deploy/api.Dockerfile`.

## Docker Compose quick start

```bash
cp .env.example .env                      # fill SECURECHECK_ENCRYPTION_KEY, admin password, strong POSTGRES_PASSWORD
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
docker compose --env-file .env -f deploy/docker-compose.yml ps      # all services healthy
```

Then open **http://localhost:8080** and sign in with the bootstrap administrator email/password from `.env`.

Services in `deploy/docker-compose.yml`:

| Service | Image / build | Ports | Healthcheck |
|---|---|---|---|
| `frontend` | `deploy/frontend.Dockerfile` (nginx, non-root user) | `127.0.0.1:${SECURECHECK_WEB_PORT:-8080}` → 8080 | `wget /healthz` |
| `api` | `deploy/api.Dockerfile` (uvicorn, non-root) | `127.0.0.1:${SECURECHECK_API_PORT:-8000}` → 8000 | `/healthz` |
| `worker` | `deploy/api.Dockerfile` (celery, non-root) | — | `celery inspect ping` |
| `postgres` | `postgres:16-alpine` | not published | `pg_isready` |
| `redis` | `redis:7-alpine` | not published | `redis-cli ping` |
| `ssh-target` (profile `testbed`) | `deploy/testbed/Dockerfile` | `127.0.0.1:2223` → 22 | sshd listening on :22 |

Data persists in named volumes (`postgres_data`, `reports`). For host-level local scanning from Docker, layer
`deploy/docker-compose.host-scan.yml` (read-only bind mount of `/` at `/host` plus
`SECURECHECK_LOCAL_SCAN_MODE=host-filesystem`).

## Environment configuration

All backend settings are environment variables prefixed `SECURECHECK_`; `.env.example` documents every one.
Key variables:

| Variable | Default | Purpose |
|---|---|---|
| `SECURECHECK_ENCRYPTION_KEY` | — | Fernet key for SSH credentials (required to store remote credentials) |
| `SECURECHECK_BOOTSTRAP_ADMIN_EMAIL` / `_PASSWORD` | — | First administrator (created only while no user exists; password ≥ 12 chars) |
| `SECURECHECK_DATABASE_URL` / `SECURECHECK_DATABASE_URL_SYNC` | Compose sets internal URLs | PostgreSQL URLs (asyncpg / psycopg) |
| `SECURECHECK_REDIS_URL` | Compose sets internal URL | Celery broker + rate limiter |
| `SECURECHECK_LOCAL_SCAN_MODE` | `auto` (`.env.example` uses `container`) | `auto` \| `container` \| `host` \| `host-filesystem` |
| `SECURECHECK_LOCAL_ROOT_PREFIX` | `/` | Root prefix for `host-filesystem` mode (overlay sets `/host`) |
| `SECURECHECK_RULES_DIR` / `SECURECHECK_REPORTS_DIR` | bundled rules / `./data/reports` | Rule directory override, report storage |
| `SECURECHECK_STALE_JOB_SECONDS` | `120` | Heartbeat age after which a running job becomes `interrupted` |
| `SECURECHECK_SCANNER_COMMAND_TIMEOUT` / `_CONNECT_TIMEOUT` | `15` / `10` | Per-command and SSH connect timeouts (seconds) |
| `SECURECHECK_ALLOW_LOOPBACK_TARGETS` | `false` | Allow 127.0.0.1/::1 remote targets (testbeds only) |
| `SECURECHECK_BLOCK_PRIVATE_TARGETS` | `false` | Refuse RFC1918/ULA remote targets |
| `SECURECHECK_COOKIE_SECURE` | `false` | Set `Secure` on session cookies (enable behind HTTPS) |
| `SECURECHECK_TRUST_PROXY_HEADERS` | `false` | Honour forwarded headers from a trusted reverse proxy |
| `SECURECHECK_SESSION_TTL_SECONDS` | `43200` | Session lifetime |
| `SECURECHECK_LOGIN_MAX_ATTEMPTS` / `SECURECHECK_LOGIN_WINDOW_SECONDS` | `10` / `300` | Login rate limit per IP/email |
| `SECURECHECK_API_MAX_REQUESTS` / `SECURECHECK_API_WINDOW_SECONDS` | `600` / `60` | API rate limit per IP |
| `SECURECHECK_RATE_LIMIT_ENABLED` | `true` | Toggle the Redis rate limiter |
| `SECURECHECK_CORS_ORIGINS` | `[]` | JSON list of allowed origins; empty = same-origin only |
| `SECURECHECK_WEB_PORT` / `SECURECHECK_API_PORT` | `8080` / `8000` | Host port numbers for the dashboard/API; both bind to `127.0.0.1` only |
| `POSTGRES_USER` / `POSTGRES_DB` | `securecheck` | Database name and role inside the private Compose network (not published) |
| `POSTGRES_PASSWORD` | **required — no default** | Strong, unique password for the bundled PostgreSQL; Compose refuses to start while it is unset. Use URL-safe characters (e.g. `openssl rand -hex 24`) because it is embedded in the internal connection URL |

Never commit a real `.env`; it is listed in `.gitignore`. `.env.example` contains placeholders only and no
working credentials.

## Using the dashboard

Navigation: **Overview → Servers → Security Audits → Findings → Reports → Security Rules → Docs → Settings**.

1. **Sign in** at `http://localhost:8080` with the bootstrap administrator. Sessions use an HttpOnly cookie plus a
   CSRF token for mutations.
2. **Add a server** (Servers → *Add server*): choose *Local target* or *Remote Linux (SSH)*, give it a name and
   confirm you are authorized to audit it. For a remote target provide hostname, port, SSH user and password or
   private key (encrypted at rest).
3. **Verify the SSH host key**: *Probe host key* → compare the shown SHA-256 fingerprint with the host's own key →
   tick the confirmation → *Pin this fingerprint* → *Test authentication*.
4. **Start an audit** from the server page: pick all categories or a selection. The page polls progress; results,
   counts (PASS/FAIL/UNKNOWN/ERROR/NOT_APPLICABLE), score and coverage appear when it completes.
5. **Review findings** under Findings — filter by severity, category, server or status; open one for evidence,
   expected vs actual state and the manual recommendation.
6. **Export a report** (JSON or PDF) from an audit or the Reports page, and compare two completed audits of the same
   server to see which rule results changed.

Roles: **admin** manages everything; **analyst** sees and manages only targets they own; **viewer** has
installation-wide read-only access. Roles are assigned per user on the Settings page (admin only).

## Running an audit

- From the UI: open a server → *Start audit*.
- From the API (after `POST /api/v1/auth/login` and sending the `X-CSRF-Token` header returned by login):

```bash
curl -c cookies.txt -s -X POST http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' -d '{"email":"admin@example.com","password":"<admin-password>"}'
# copy csrf_token from the response into the header below
curl -b cookies.txt -s -X POST http://localhost:8080/api/v1/servers/<server-id>/audits \
  -H "X-CSRF-Token: <csrf>" -H 'Content-Type: application/json' \
  -d '{"categories":["ssh","firewall","users","packages","services","files"]}'
curl -b cookies.txt -s http://localhost:8080/api/v1/audits/<audit-id>
```

Leave `categories` empty (or omit it) to audit every category. The interactive API docs are at `/api/docs` and the
OpenAPI JSON at `/api/openapi.json`.

## Running the tests

| Layer | Command | Requirements |
|---|---|---|
| Scanner unit + local integration tests | `cd backend && ../.venv/bin/python -m pytest scanner_tests -q` | the dev venv; no services needed |
| Backend API / DB / worker tests | `cd backend && ../.venv/bin/python -m pytest tests -q` | dev PostgreSQL (`:55432`) + Redis (`:56379`): `docker compose -f scripts/docker-compose.dev.yml up -d` |
| Live layer against a running deployment | `SECURECHECK_LIVE_BASE_URL=http://127.0.0.1:8080 SECURECHECK_LIVE_EMAIL=… SECURECHECK_LIVE_PASSWORD=… ../.venv/bin/python -m pytest -m live tests/live -q` | a running Compose stack with at least one audit |
| Frontend unit tests | `cd frontend && npm test` | Node 22 |
| Frontend typecheck / lint / build | `cd frontend && npm run typecheck && npm run lint && npm run build` | Node 22 |
| End-to-end integration harness | `python scripts/live_integration.py --base-url http://127.0.0.1:8080 --email … --password … --ssh-host ssh-target --ssh-port 22 --ssh-user audit --ssh-password … --compose-project securecheck` | Compose stack with the `testbed` profile and the Docker CLI |
| Browser verification (Playwright) | `node frontend/scripts/ui_verify.mjs --base-url http://127.0.0.1:8080 --email … --password …` | running stack; writes `artifacts/ui/verify-*.json` and refreshes `docs/screenshots/` |
| Dependency audit | `pip-audit --skip-editable` and `npm audit --audit-level=high` | network access |

The backend tests create a dedicated `securecheck_test` database from scratch, run the migrations, and exercise
auth/session/CSRF, RBAC and ownership isolation, credential encryption, the audit lifecycle (dedupe, retry, cancel,
stale-job recovery), findings lifecycle, report checksums, SSRF policy and "no remediation surface" assertions. The
scanner tests cover the rule loader/validator, the read-only allowlist, every collector/handler branch including
UNKNOWN/ERROR/NOT_APPLICABLE, score/coverage maths, and a before/after file snapshot proving a local scan does not
mutate the host. CI (`.github/workflows/ci.yml`) runs the backend+scanner suite with PostgreSQL/Redis service
containers, the frontend typecheck/lint/tests/build, and an informational dependency audit.

## Screenshots

All screenshots are captured from the running Docker Compose deployment by `frontend/scripts/ui_verify.mjs`, using
fictional demonstration data (`demo-web-01`, `demo-local-01`). No real servers, credentials or private addresses
are shown.

| Dashboard / overview | Security audit results |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Security audit results](docs/screenshots/security-audit.png) |

| Servers | Findings |
|---|---|
| ![Servers](docs/screenshots/servers.png) | ![Findings](docs/screenshots/findings.png) |

| Security rules | Reports |
|---|---|
| ![Security rules](docs/screenshots/security-rules.png) | ![Reports](docs/screenshots/reports.png) |

![Documentation center](docs/screenshots/documentation.png)

More images (server detail, finding detail, settings, login, security-score article, mobile layout) are in
[`docs/screenshots/`](docs/screenshots/).

## Known limitations

- **Rule coverage**: 27 baseline rules across six categories not a CIS benchmark and not a CVE/vulnerability
  scanner. `PKG-002` fails only on package-manager-classified *security* updates; Alpine update status remains
  `UNKNOWN`; general outdated packages are not labelled vulnerabilities.
- **Containerised workers inspect the container, not the host**, unless you enable the `host-filesystem` overlay or
  run the worker on the host. In `host-filesystem` mode command-based rules are `UNKNOWN`.
- **Non-root workers** cannot read `/etc/shadow`, run `nft list ruleset` or `ufw status`; those rules return
  `UNKNOWN` with the permission reason. This is intentional (least privilege) and visible in evidence.
- **sshd parser fallback** (when neither `sshd -T` nor `sshd -G` is available) cannot fully resolve `Match` blocks;
  affected keywords become `UNKNOWN`.
- **Remote verification** was done against a containerised Ubuntu 24.04 sshd without systemd (service rules
  `NOT_APPLICABLE`), not against a remote VPS over the internet.
- **Transport security**: the default Compose deployment serves HTTP on `127.0.0.1`; put a TLS reverse proxy in
  front and set `SECURECHECK_COOKIE_SECURE=true` for any non-local deployment.
- **PDF font** is the built-in Latin-1 font; non-Latin characters are replaced (use JSON for exact text).
- **Rate limiting fails open** if Redis is unreachable (the event is logged).
- **SSH**: no jump hosts, agent forwarding or keyboard-interactive auth; host keys are pinned per server (no
  `known_hosts` integration); ssh-dss host keys are not supported by current paramiko.
- **Linux targets only.** Verified on Ubuntu 24.04; RPM-based distributions are supported by the package collector
  but were not part of the verification bed.

## Security disclosure

Please do **not** open a public issue for a vulnerability. Report it privately as described in
[SECURITY.md](SECURITY.md) (GitHub private vulnerability reporting on the repository, or the contact listed there),
including reproduction steps and affected version. This is a read-only auditing tool: if you find a path that
modifies a target, executes arbitrary commands, leaks credentials, or bypasses authorization or host-key
verification, treat it as a security issue.

## License

MIT see [LICENSE](LICENSE). You are responsible for ensuring you have authorization to audit any target you
register.
