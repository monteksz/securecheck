# Installation

SecureCheck ships as five containers: PostgreSQL, Redis, the API, the Celery worker and the nginx-served dashboard.

## Requirements

- Docker Engine with Compose v2 (developed against Docker 29 / Compose v5)
- 2 GB RAM and ~1 GB disk for images and reports
- Outbound access to the targets you audit (SSH, port 22 by default)

## Steps

```bash
git clone <your-fork>/securecheck.git
cd securecheck
cp .env.example .env
```

Edit `.env` and set at least:

```bash
SECURECHECK_ENCRYPTION_KEY=<output of: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
SECURECHECK_BOOTSTRAP_ADMIN_EMAIL=admin@example.com
SECURECHECK_BOOTSTRAP_ADMIN_PASSWORD=<at least 12 characters>
POSTGRES_PASSWORD=<strong, unique password, e.g. output of: openssl rand -hex 24>
```

`POSTGRES_PASSWORD` has no default: Compose refuses to start while it is empty. Use URL-safe characters only
(hex is ideal) because the password is embedded in the API's internal database URL.

Then start the stack:

```bash
docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
docker compose --env-file .env -f deploy/docker-compose.yml ps
```

The API container runs `alembic upgrade head` before starting, then syncs the YAML ruleset into the `security_rules` table and creates the first administrator **only if the users table is empty**. Without the two bootstrap variables no administrator is created (the API logs a warning; it never generates a default password).

Open the dashboard at `http://localhost:8080` (published by the `frontend` service on `127.0.0.1` only). The API is likewise published on `127.0.0.1:8000` only. PostgreSQL and Redis are not published on the host at all.

## Health checks

```bash
curl -fsS http://localhost:8000/healthz   # API process liveness
curl -fsS http://localhost:8000/readyz    # PostgreSQL + Redis readiness
```

Inside Compose the same probes are used by the service healthchecks (`/healthz` for the API, `celery inspect ping` for the worker, `pg_isready` for PostgreSQL, `redis-cli ping` for Redis).

## Without Docker (development)

```bash
# PostgreSQL 16 and Redis 7 must be reachable; export SECURECHECK_DATABASE_URL / SECURECHECK_REDIS_URL
python3.12 -m venv .venv && .venv/bin/pip install -e "backend[dev]"
cd backend && ../.venv/bin/alembic upgrade head
../.venv/bin/uvicorn securecheck.main:app --port 8000
../.venv/bin/celery -A securecheck.worker.celery_app.celery_app worker -Q audits --loglevel=info
cd ../frontend && npm ci && npm run dev   # proxies /api to 127.0.0.1:8000
```

## Local host scanning from containers

By default a local target scans the **worker container**, not the host (`SECURECHECK_LOCAL_SCAN_MODE=container`). To inspect a host filesystem read-only, use the overlay:

```bash
docker compose --env-file .env -f deploy/docker-compose.yml -f deploy/docker-compose.host-scan.yml up -d
```

This sets `SECURECHECK_LOCAL_SCAN_MODE=host-filesystem` and mounts `/` of the host at `/host` read-only (`SECURECHECK_LOCAL_ROOT_PREFIX=/host`). File-based rules run against the host; command-based collectors are unavailable in that mode and their rules return `UNKNOWN` with that reason. For full host-level command inspection, run the worker as a systemd service directly on the host with `SECURECHECK_LOCAL_SCAN_MODE=host`.
