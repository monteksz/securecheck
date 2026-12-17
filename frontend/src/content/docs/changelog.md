# Changelog

## 0.1.0 — initial release

### Configuration
- `frontend` port is published on `127.0.0.1` by default (loopback-only, port number configurable via `SECURECHECK_WEB_PORT`), consistent with the API.
- `POSTGRES_PASSWORD` is required with no default — Compose refuses to start while it is empty; `.env.example` provides no working placeholder.

### Scanner engine (`securecheck_scanner`)
- YAML rule schema v1 with strict validation; 27 rules across ssh, firewall, users, packages, services and files.
- Rule loader rejects unknown handlers, duplicate ids, malformed YAML and unsupported schema/platforms; explicit handler registry, no code in YAML.
- Collectors: effective SSH config (`sshd -T`, `sshd -G`, parser fallback with Include/defaults/Match handling), UFW/firewalld/nftables, passwd/group/shadow/sudoers, dpkg/apt/rpm/dnf/apk, systemd units, sensitive path permissions and bounded world-writable scan.
- Closed read-only command allowlist enforced in local and SSH targets (`ReadOnlyViolation`).
- Normalized results: PASS, FAIL, UNKNOWN, NOT_APPLICABLE, ERROR with evidence `{source, description, excerpt}` and sanitization.
- Severity-weighted score with separate coverage, documented formula.
- JSON report and standalone CLI (`python -m securecheck_scanner.cli`).
- Bugs fixed during development: UFW `inactive` parsed as active, firewalld `not running` parsed as running, systemd container shim detected as systemd, combined `ss` flags.

### Backend (`securecheck`)
- FastAPI `/api/v1`: auth, users, servers, audits, findings, reports, rules, settings, audit log; health endpoints `/healthz` and `/readyz`.
- PostgreSQL schema via Alembic (15 tables) with ownership columns, cascades and UTC timestamps.
- scrypt password hashing, opaque server-side sessions, session-bound CSRF tokens, Redis rate limits, RBAC (`admin`, `analyst`, `viewer`) with server-side ownership scoping.
- Fernet-encrypted SSH credentials, pinned host keys with explicit probe → confirm → pin flow and `RejectPolicy` connections.
- Celery worker: atomic job claim, per-rule progress + heartbeat, cancellation, typed failure reasons, stale-job recovery (`interrupted`), safe retry.
- Findings lifecycle (open/refresh/resolve/reopen) with first/last seen timestamps.
- JSON and PDF report generation with SHA-256, audit comparison endpoint.
- SSRF-aware target validation (syntax, DNS resolution, link-local/metadata refusal, loopback/private toggles).
- Security headers, consistent error envelope, validation errors without echoed secrets.

### Frontend
- React 18 + TypeScript + Vite + Tailwind dashboard with dark/light theme.
- Pages: Overview, Servers, Server detail (probe/pin/test, category selection, audit history), Audits, Audit detail (progress, results with evidence, compare, report export), Findings (filters, detail), Reports, Security Rules (read-only), Docs center (14 articles, search, TOC), Settings (account, deployment config, users, audit log).
- Markdown documentation rendered with marked + DOMPurify, with a typed registry and link integrity tests.

### Deployment
- Docker Compose stack: postgres, redis, api, worker, frontend (nginx) with healthchecks and persistent volumes.
- Optional `host-filesystem` overlay for read-only host scanning from Docker.
- SSH testbed container for integration testing; `.env.example`; CI workflow; Playwright browser verification.

### Dependencies
- Frontend toolchain: react-router-dom 7.18.7, vite 8.4.4, vitest 5.1.2, playwright 1.66.0 (no known advisories).
- Backend dependency set passes `pip-audit`.
