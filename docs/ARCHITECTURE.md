# SecureCheck Architecture

Status: kept in sync with the implementation (v0.1.0).

## 1. Purpose and hard constraints

SecureCheck audits Linux server security configuration and reports *evidence-based* findings.
Two constraints shape every component:

1. **Strictly read-only.** No code path in the scanner, API or worker may modify the target.
   There is no remediation endpoint, no script execution endpoint, no arbitrary command endpoint.
2. **No fabricated results.** Every PASS/FAIL result cites collector output (file path + stat or
   command + output excerpt). A check that cannot be evaluated is `UNKNOWN` or `ERROR`, never `PASS`.

## 2. Components

```
             +--------------------+        +---------------------------+
 browser --->|  frontend (React)  | -----> |  backend API (FastAPI)    | ---> PostgreSQL
             |  Vite + Tailwind   |  /api  |  auth, RBAC, servers,     |
             +--------------------+        |  audits, findings, reports|
                                           +-------------+-------------+
                                                         | enqueue audit job (Celery/Redis)
                                                         v
                                           +---------------------------+
                                           |  worker (Celery)          |
                                           |  imports scanner engine   |
                                           +-------------+-------------+
                                                         |
                              +--------------------------+--------------------------+
                              v                                                     v
                    LocalTarget (worker host /                        SSHTarget (paramiko, pinned
                    read-only host mount)                             host key, allowlisted cmds)
                              |                                                     |
                              +-----------> securecheck_scanner <-------------------+
                                            rules(YAML) + registry(handlers)
                                            collectors -> facts -> rule handlers
                                            -> normalized results -> score -> JSON/PDF
```

### Packages

| Path | Responsibility |
|---|---|
| `backend/scanner/securecheck_scanner/` | Scanner engine. Independent of FastAPI/SQLAlchemy. |
| `backend/securecheck/` | API, ORM models, services, Celery worker. |
| `backend/alembic/` | Database migrations. |
| `frontend/` | React + TypeScript SPA (dashboard, docs center). |
| `deploy/` | Dockerfiles, compose files, SSH testbed. |
| `scripts/` | Dev services, live integration harness. |

The scanner engine can be used standalone: `python -m securecheck_scanner.cli --target local`.

## 3. Scanner engine

### 3.1 Rules

Rules live in YAML files under `securecheck_scanner/rules/*.yaml`, one file per category:

```yaml
schema_version: 1
rules:
  - id: SSH-001
    name: SSH root login disabled
    category: ssh
    severity: high
    description: >
      The effective sshd configuration must not allow root to log in.
    handler: ssh_root_login          # name registered in Python; never code from YAML
    expected: "PermitRootLogin no"
    recommendation: "Set PermitRootLogin no in the effective sshd configuration."
    platforms: [linux]
    enabled: true
    check:
      max_auth_tries: 4              # handler-specific, validated by handler
```

`schema_version` must be `1`. Loading fails (at import time, at API startup and in the worker)
on: malformed YAML, unknown `schema_version`, duplicate rule ID, unknown category/severity,
unknown handler name, missing required fields, or unsupported platform. See
`rule_schema.py` / `loader.py`. YAML never contains code; `handler` must resolve through the
explicit `registry.HANDLERS` dict populated by `@register("name")` decorators.

### 3.2 Collectors and facts

Collectors run once per category per audit and produce an `Observation`:

- `facts: dict[str, Fact]` — each `Fact` has `value`, `source` (file path or command that
  produced it) and `unavailable` (reason the value could not be determined).
- A collector never raises for an individual failure; it records `Fact(unavailable=reason)`.
  If the collector itself crashes, the engine records `ERROR` for every rule in that category.

Collectors are **read-only**:

| Collector | Reads |
|---|---|
| ssh | `sshd -T` / `sshd -G` (effective config), else parses `/etc/ssh/sshd_config` + `Include` globs with documented OpenSSH defaults; stats sshd_config and `/etc/ssh/ssh_host_*_key` |
| firewall | `ufw status verbose`, `firewall-cmd --state`, `nft list ruleset`, `systemctl is-enabled <svc>` |
| users | `/etc/passwd`, `/etc/shadow` (hash field discarded immediately), `/etc/group`, `/etc/sudoers`, `/etc/sudoers.d/*` |
| packages | `/etc/os-release`, `dpkg-query -W`, `apt list --upgradable`, `rpm -qa`, `dnf check-update --cacheonly`, `dnf updateinfo list --security --cacheonly` |
| services | `systemctl list-units` (running/failed), `systemctl list-unit-files` (enabled) |
| files | `stat` of a fixed policy list of sensitive paths; bounded world-writable scan of configured roots |

### 3.3 Read-only command policy

`readonly.py` implements `is_allowed_command(argv)` — a closed allowlist keyed by binary:

- argv is always a list, executed without a shell (`subprocess` `shell=False` locally,
  `shlex.join` of allowlisted tokens remotely);
- per binary, allowed subcommands and flag sets are enumerated (e.g. `systemctl` only
  `list-units`, `list-unit-files`, `is-enabled`, `is-active`; `ufw` only `status`, `show`;
  `nft` only `list`; `apt` only `list --upgradable`; `dnf` only `check-update`/`updateinfo`
  with `--cacheonly`);
- anything else (`rm`, `chmod`, `useradd`, `systemctl restart`, `apt install`, editors,
  redirects, `sh -c`, …) raises `ReadOnlyViolation` before execution.

Both `LocalTarget.run` and `SSHTarget.run` enforce the policy. Tests assert rejection of a
mutation list and compare target state before/after a full local scan.

### 3.4 Handlers and results

`handler(rule, observation, ctx) -> HandlerResult` returns:

- `status` ∈ `PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR`
- `actual`, `expected` (human-readable, sanitized)
- `evidence`: list of `{source, description, excerpt}` where `source` is the collector artifact
  (file path or command) and `excerpt` is a bounded, sanitized slice of actual output.

Handlers never receive credentials. Evidence is passed through `sanitize.py` (redacts private
key blocks, `password=...`, token-like strings, and `/etc/shadow` hashes are never captured).

`UNKNOWN` means "applicable but not determinable" (with a reason); `NOT_APPLICABLE` means the
check does not apply to this target (e.g. no systemd). `ERROR` is reserved for collector or
handler crashes and always carries a bounded error message.

### 3.5 Score and coverage

- Severity weights: critical 10, high 6, medium 3, low 1, info 0.
- `score = 100 * sum(weight of PASS rules) / sum(weight of (PASS + FAIL) rules)`, severity and
  rule-based, weights from the rule metadata. Info rules have weight 0 and never move the score.
- `coverage = (PASS + FAIL + NOT_APPLICABLE? no) -> (PASS + FAIL) / (PASS + FAIL + UNKNOWN + ERROR)`
  over enabled rules in the selected categories. NOT_APPLICABLE is excluded from both.
- If no rule has weight > 0 and a decisive result, `score = null`.
- The API and UI always show coverage next to the score and state the limitation: a score of 100
  with 60% coverage is not a statement that the server is secure.

## 4. Data model (PostgreSQL, SQLAlchemy 2, Alembic)

Tables: `roles`, `permissions`, `role_permissions`, `users`, `sessions`, `servers`,
`server_credentials`, `ssh_host_keys`, `audit_jobs`, `audit_results`, `findings`,
`security_rules`, `reports`, `audit_logs`.

Key points:

- UUID primary keys; all timestamps `TIMESTAMPTZ` stored in UTC with `server_default=now()`.
- Ownership: `servers.owner_id`, `audit_jobs.owner_id`, `reports.owner_id` reference `users`.
  Every query filters on owner (or the user has the `*:all` admin permission). Ownership is
  enforced in the API dependency/service layer, not the frontend.
- `server_credentials`: `encrypted_secret` (Fernet, key from `SECURECHECK_ENCRYPTION_KEY`),
  `kind` (`ssh_password` | `ssh_private_key`), never returned by any endpoint, never logged.
- `ssh_host_keys`: pinned public key per (server, hostname, key_type) with SHA-256 fingerprint.
- `audit_jobs`: `status` (`queued|running|completed|failed|interrupted|cancelled`),
  `categories`, `progress`, `total_rules`, `executed_rules`, `score`, `coverage`,
  `heartbeat_at`, timestamps.
- `audit_results`: one row per (audit, rule) with status, evidence JSONB, actual/expected.
- `findings`: unique `(server_id, rule_id)`, `status` (`open|resolved`), `first_seen_at`,
  `last_seen_at`, `resolved_at`, `times_seen`, last evidence snapshot. FAIL/UNKNOWN/ERROR
  results open or refresh a finding; PASS resolves an open finding.
- `security_rules`: synced from YAML at startup (rule_id PK, metadata, enabled, source hash).
- `reports`: metadata + stored file path (`REPORTS_DIR`), sha256, format (`json|pdf`), size.
- `audit_logs`: mutations and security events (login, logout, server create/delete, audit
  start, report create, host key pin, user create). `detail` JSONB holds ids and non-secret
  metadata only.

Deletion: servers cascade to credentials, host keys, audits, audit results, findings, reports
of those audits; audit logs are retained (user_id set null).

## 5. API (`/api/v1`)

- Auth: `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`.
- Users (admin): `GET /users`, `POST /users`.
- Servers: `GET/POST /servers`, `GET/DELETE /servers/{id}`, `POST /servers/{id}/test`,
  `POST /servers/{id}/host-key` (pin/verify), `DELETE /servers/{id}/host-key`.
- Audits: `POST /servers/{id}/audits`, `GET /audits`, `GET /audits/{id}`, `DELETE /audits/{id}`,
  `POST /audits/{id}/retry`, `GET /audits/{id}/findings`, `GET /audits/{id}/compare/{other}`.
- Findings: `GET /findings`, `GET /findings/{id}`.
- Reports: `GET /reports`, `POST /reports`, `GET /reports/{id}`,
  `GET /reports/{id}/download`.
- Rules: `GET /rules`, `GET /rules/{rule_id}`.
- Health: `GET /healthz` (liveness), `GET /readyz` (DB + Redis).

List endpoints return `{items, total, limit, offset}`. Errors return
`{error: {code, message, details?}}` with stable codes. There are **no** remediation,
shell, or arbitrary-command endpoints.

### Authentication and authorization

- Passwords hashed with scrypt (`hashlib.scrypt`, per-user salt, constant-time compare).
- Opaque session token (`secrets.token_urlsafe(32)`), stored as SHA-256 in `sessions`, sent as
  `HttpOnly; SameSite=Lax; Secure=<config>` cookie `sc_session`; 12 h default TTL, revocable.
- CSRF: every non-safe method on cookie-authenticated routes requires header
  `X-CSRF-Token` equal to the session's CSRF token (issued at login / `/auth/me`).
- RBAC roles: `admin`, `analyst`, `viewer`. Permissions are checked with FastAPI dependencies
  (`Depends(require_permission("servers:write"))`).
- Rate limiting: Redis fixed-window counters per (IP, bucket): login 10/5 min, general API
  300/min, audit creation 30/min. Returns 429 with `Retry-After`.
- Targets: hostname/IP validation rejects schemes, userinfo, whitespace, shell characters and
  link-local/metadata/multicast addresses; loopback is refused unless
  `SECURECHECK_ALLOW_LOOPBACK_TARGETS=true` (testbed). DNS is re-resolved at connect time.
  Private RFC1918 ranges are allowed (the product audits internal servers) unless
  `SECURECHECK_BLOCK_PRIVATE_TARGETS=true`.

### SSH host-key flow

1. `POST /servers/{id}/test` with `{"mode": "probe"}` connects to port 22 with a raw paramiko
   transport, reads the presented host key (no credentials sent), returns key type,
   SHA-256 fingerprint and whether a pinned key exists/matches.
2. The UI asks the operator to compare the fingerprint with the host's own
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`).
3. `POST /servers/{id}/host-key` with `{"fingerprint": "SHA256:..."}` fetches the presented
   key again and stores it only if the fingerprint matches. A presented key that differs from
   the pinned one is a `409 host_key_mismatch`; it is never auto-accepted.
4. `POST /servers/{id}/test` with `{"mode": "auth"}` connects with `RejectPolicy` and the key
   added to the client's host-key store; wrong/missing pin → `host_key_unverified` error.
   Authentication failure → `auth_failed`. No host key, no credentials transmitted: paramiko
   verifies the server key before auth.

## 6. Worker lifecycle

- Celery app: Redis broker, `task_acks_late=True`, `worker_prefetch_multiplier=1`,
  `task_reject_on_worker_lost=True`, soft/hard time limits derived from settings.
- `run_audit(audit_id)`: claims the job with `UPDATE audit_jobs SET status='running' ...
  WHERE id=:id AND status='queued'`; a redelivered task for a non-queued job is a no-op.
- The engine reports progress per rule (`executed_rules`, `heartbeat_at`).
- Startup recovery: jobs left `running` whose `heartbeat_at` is older than
  `SECURECHECK_STALE_JOB_SECONDS` are marked `interrupted`; a running job's heartbeat is
  refreshed every rule. `POST /audits/{id}/retry` requeues `failed|interrupted|cancelled`
  jobs (safe: scanning is read-only; there is no other retry).
- Cancellation sets status `cancelled`; the worker's progress callback stops the engine and
  discards remaining results.

## 7. Local scanning scope

`SECURECHECK_LOCAL_SCAN_MODE`:

| Mode | Behavior |
|---|---|
| `container` (compose default) | Scans the worker container's own filesystem. The job/server records `scan_scope="container"` and the UI shows a warning that the physical host was **not** inspected. |
| `host` | For non-container deployment (systemd service on the host); scans the host directly. |
| `hostfs` | Compose overlay `docker-compose.host-scan.yml`: `/` of the host bind-mounted read-only at `/host`; file-based collectors read under `/host`, command collectors are unavailable → rules that need them return `UNKNOWN` with that reason. `scan_scope="host-filesystem"`. |

The server detail page and every report state the scope that was actually scanned.

## 8. Frontend

React 18 + TypeScript + Vite 5 + Tailwind CSS 3, React Router, TanStack Query, custom
accessible component primitives (no heavy UI kit). Routes: `/login`, `/` (Overview), `/servers`,
`/servers/:id`, `/audits`, `/audits/:id`, `/findings`, `/findings/:id`, `/reports`, `/rules`,
`/docs`, `/docs/:category/:slug`, `/settings`. Theme: class-based dark/light with system default
persisted in `localStorage`. Every data panel has loading, empty and error states.

Docs center: markdown files in `frontend/src/content/docs/*.md` registered in a typed index
(`src/content/docs/index.ts`) with category, slug, title, order, description; rendered with
`marked` + DOMPurify; per-article TOC, prev/next, breadcrumbs, search. A test asserts every
internal docs link resolves and every registered file exists.

## 9. Deployment

`deploy/docker-compose.yml`: `postgres` (16-alpine, volume, healthcheck, not published on the
host by default), `redis` (7-alpine, volume, healthcheck, not published), `api` (uvicorn,
alembic upgrade on start, healthcheck `/healthz`), `worker` (celery, own healthcheck via
`celery inspect ping`), `frontend` (nginx serving the built SPA and proxying `/api` to `api`).
`.env.example` documents every variable. Images run as non-root.

## 10. Known limitations (kept current in docs and README)

- Rule coverage is a baseline, not a CIS benchmark implementation.
- Parsed sshd config fallback cannot fully resolve `Match` blocks; affected rules return
  `UNKNOWN` unless `sshd -T`/`-G` runs (needs root or readable host keys).
- Package update checks: Debian/Ubuntu via `apt list --upgradable`; `dnf` only via
  `--cacheonly` (no network, no cache writes) so freshness depends on the host's metadata
  cache; other package managers return `UNKNOWN`/`NOT_APPLICABLE`.
- Containerised worker cannot read `/etc/shadow` or run `nft list ruleset` without privileges;
  those facts become `UNKNOWN` with the permission reason (visible, not hidden).
- No IPv6 target validation beyond literal parsing; no SSH jump hosts; no key passphrase prompt.
- PDF report uses reportlab's built-in Helvetica (Latin-1 text only).
