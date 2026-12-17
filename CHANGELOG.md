# Changelog

All notable changes to SecureCheck are documented here. The in-app changelog
(`frontend/src/content/docs/changelog.md`) mirrors this file.

## [0.1.0] — 2026-12-15

First release.

### Configuration
- The `frontend` service publishes its port on `127.0.0.1` by default (`127.0.0.1:${SECURECHECK_WEB_PORT:-8080}:8080`),
  matching the API and the documentation (loopback-only by default, port number still configurable).
- `POSTGRES_PASSWORD` has no default value any more: `deploy/docker-compose.yml` uses
  `${POSTGRES_PASSWORD:?set a strong unique POSTGRES_PASSWORD in .env}`, and `.env.example` has no placeholder
  password. PostgreSQL and Redis stay unpublished.

### Scanner (`securecheck_scanner`)
- YAML rule schema v1 (strict validation, 27 rules) with an explicit Python handler registry; no code in YAML.
- Collectors for SSH (effective config via `sshd -T`/`-G` or parser fallback), UFW/firewalld/nftables,
  passwd/group/shadow/sudoers, dpkg/apt/rpm/dnf/apk, systemd services, sensitive file permissions and a bounded
  world-writable scan.
- Closed read-only command allowlist enforced by local and SSH targets.
- Normalized results (PASS/FAIL/UNKNOWN/NOT_APPLICABLE/ERROR) with sanitized, traceable evidence.
- Severity-weighted score plus separate coverage; JSON report; standalone CLI.

### Backend
- FastAPI `/api/v1` (auth, users, servers, audits, findings, reports, rules, settings, audit log), `/healthz`,
  `/readyz`; PostgreSQL schema through Alembic; Celery worker with atomic claim, progress/heartbeat,
  cancellation, typed failures, stale-job recovery and safe retry.
- scrypt passwords, opaque server-side sessions, session-bound CSRF, Redis rate limits, RBAC + ownership scoping.
- Fernet-encrypted SSH credentials, pinned host keys (probe → confirm → pin), `RejectPolicy` connections,
  SSRF-aware target validation, JSON and PDF reports with SHA-256, audit comparison.

### Frontend
- React 18 + TypeScript + Vite + Tailwind dashboard (dark/light) with Overview, Servers, Server detail,
  Security Audits, Audit detail, Findings, Reports, Security Rules, Docs center (14 articles) and Settings.

### Deployment
- Docker Compose stack (postgres, redis, api, worker, nginx frontend) with healthchecks, persistent volumes and
  non-root images; optional `host-filesystem` overlay; SSH testbed; CI workflow; integration harness;
  Playwright browser verification script and screenshots.

### Dependencies
- Frontend toolchain on react-router-dom 7.18.7, vite 8.4.4, vitest 5.1.2, playwright 1.66.0 — clears all
  `npm audit` advisories (dev-server/esbuild, vitest/tinypool, react-router redirect/ReDoS, playwright download).
- Backend dependency set passes `pip-audit` with no known vulnerabilities.
