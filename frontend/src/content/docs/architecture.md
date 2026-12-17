# Architecture

```
browser ──> frontend (React SPA, nginx) ──/api──> backend API (FastAPI) ──> PostgreSQL
                                                        │
                                                        └─ enqueue (Celery + Redis)
                                                        ▼
                                                  worker (Celery)
                                                        │ imports
                                                        ▼
                        securecheck_scanner  (rules YAML + handlers + collectors)
                               │                                   │
                        LocalTarget (host / container /      SSHTarget (paramiko, pinned
                        read-only host mount)                host key, allowlisted cmds)
```

## Components

- **frontend/** — React 18 + TypeScript + Vite + Tailwind. Cookie session, CSRF header on every unsafe request, dark/light theme, in-product documentation.
- **backend/securecheck/** — FastAPI application, SQLAlchemy 2 models, Alembic migrations, services, Celery app and tasks.
- **backend/scanner/securecheck_scanner/** — the scanner engine, independent from FastAPI and SQLAlchemy. It can run standalone from the CLI.
- **deploy/** — Dockerfiles, compose files and the SSH testbed.
- **scripts/** — dev services, live integration harness.

## Audit flow

1. `POST /api/v1/servers/{id}/audits` validates the server ownership and categories, rejects a second active audit for the same server (`409 audit_in_progress`), inserts an `audit_jobs` row (`queued`) and sends `securecheck.run_audit` to the `audits` queue.
2. The worker claims the job with `SELECT … FOR UPDATE` and only proceeds if it is still `queued` (redelivered tasks are no-ops), then builds the scanner target:
   - local → `LocalTarget` according to `SECURECHECK_LOCAL_SCAN_MODE` (`container`, `host` or `host-filesystem`);
   - remote → validates the host again (SSRF policy), decrypts the stored credential, and connects with `RejectPolicy` + the pinned host key(s).
3. `run_scan()` loads the YAML rules, runs one collector per category, executes every enabled rule in the selected categories, and updates `executed_rules`, `progress` and `heartbeat_at` after each rule. A cancellation request stops the scan at the next rule.
4. Results, the severity-weighted summary, score and coverage are stored; findings are opened, refreshed or resolved; the server's OS info and scan scope are updated.
5. Reports are generated synchronously from the API for completed audits and stored under `SECURECHECK_REPORTS_DIR` with a SHA-256 checksum.

## Failure handling

- A collector crash produces `ERROR` for every rule of that category (never silently skipped).
- A handler exception produces `ERROR` with a sanitized message (secrets redacted).
- A worker crash leaves the job `running` with a stale heartbeat. On worker or API start, `recover_stale_jobs` marks jobs whose heartbeat is older than `SECURECHECK_STALE_JOB_SECONDS` as `interrupted`. `POST /api/v1/audits/{id}/retry` requeues `failed`, `interrupted` or `cancelled` jobs. Retrying is safe because scanning is read-only.
- If Redis is unreachable when an audit is created, the job is marked `failed` with `queue_unavailable` and the API returns 503.

## Data model

Tables: `roles`, `permissions`, `role_permissions`, `users`, `sessions`, `servers`, `server_credentials`, `ssh_host_keys`, `audit_jobs`, `audit_results`, `findings`, `security_rules`, `reports`, `audit_logs` — all with UUID primary keys (audit logs use bigint) and UTC `TIMESTAMPTZ`. Credentials are stored encrypted (Fernet, key from `SECURECHECK_ENCRYPTION_KEY`), host keys are pinned per (server, hostname, key type), findings are unique per (server, rule). Deleting a server cascades to its credentials, host keys, audits, results, findings and reports; the audit log is retained.
