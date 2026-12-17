"""Backend test fixtures. Needs the dev PostgreSQL (localhost:55432) and Redis (localhost:56379)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import psycopg
import pytest
from cryptography.fernet import Fernet

BACKEND_DIR = Path(__file__).resolve().parents[1]
PG_HOST = os.environ.get("SECURECHECK_TEST_PG_HOST", "localhost")
PG_PORT = os.environ.get("SECURECHECK_TEST_PG_PORT", "55432")
PG_USER = "securecheck"
PG_PASSWORD = "securecheck-dev-password"
TEST_DB = "securecheck_test"
ADMIN_DSN = f"postgresql://{PG_USER}:{PG_PASSWORD}@{PG_HOST}:{PG_PORT}/postgres"
TEST_DSN = f"postgresql://{PG_USER}:{PG_PASSWORD}@{PG_HOST}:{PG_PORT}/{TEST_DB}"

ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Admin-Passw0rd-123"
# Generated per test session so no key material is committed to the repository.
TEST_ENCRYPTION_KEY = Fernet.generate_key().decode()
REPORTS_DIR = tempfile.mkdtemp(prefix="sc-test-reports-")

os.environ.update({
    "SECURECHECK_ENVIRONMENT": "test",
    "SECURECHECK_DATABASE_URL": f"postgresql+asyncpg://{PG_USER}:{PG_PASSWORD}@{PG_HOST}:{PG_PORT}/{TEST_DB}",
    "SECURECHECK_REDIS_URL": os.environ.get("SECURECHECK_TEST_REDIS_URL", "redis://localhost:56379/1"),
    "SECURECHECK_ENCRYPTION_KEY": TEST_ENCRYPTION_KEY,
    "SECURECHECK_ALLOW_LOOPBACK_TARGETS": "true",
    "SECURECHECK_BOOTSTRAP_ADMIN_EMAIL": ADMIN_EMAIL,
    "SECURECHECK_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASSWORD,
    "SECURECHECK_REPORTS_DIR": REPORTS_DIR,
    "SECURECHECK_CELERY_TASK_ALWAYS_EAGER": "true",
    "SECURECHECK_LOCAL_SCAN_MODE": "container",
    "SECURECHECK_LOGIN_MAX_ATTEMPTS": "10000",
    "SECURECHECK_API_MAX_REQUESTS": "100000",
    "SECURECHECK_COOKIE_SECURE": "false",
})

TABLES = ("audit_logs, reports, findings, audit_results, audit_jobs, ssh_host_keys, server_credentials, "
          "servers, sessions, users, role_permissions, permissions, roles, security_rules")


def _ensure_test_db() -> None:
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB,)).fetchone()
        if not exists:
            conn.execute(f'CREATE DATABASE "{TEST_DB}"')


def _alembic_upgrade() -> None:
    env = dict(os.environ)
    env["SECURECHECK_DATABASE_URL"] = f"postgresql+asyncpg://{PG_USER}:{PG_PASSWORD}@{PG_HOST}:{PG_PORT}/{TEST_DB}"
    proc = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND_DIR, env=env,
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"alembic upgrade failed:\n{proc.stdout}\n{proc.stderr}")


def truncate_all() -> None:
    with psycopg.connect(TEST_DSN, autocommit=True) as conn:
        conn.execute(f"TRUNCATE TABLE {TABLES} RESTART IDENTITY CASCADE")


@pytest.fixture(scope="session", autouse=True)
def _schema():
    _ensure_test_db()
    _alembic_upgrade()
    yield


@pytest.fixture(scope="session")
def settings():
    from securecheck.core.config import get_settings

    return get_settings()


@pytest.fixture(scope="session")
async def app(settings, _schema):
    from securecheck.main import create_app

    application = create_app(settings)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture()
async def client(app, settings):
    """Fresh database + unauthenticated client."""
    from securecheck.db.session import get_async_sessionmaker
    from securecheck.services.bootstrap import bootstrap_admin, seed_rbac
    from securecheck.services.rules_sync import sync_rules

    truncate_all()
    maker = get_async_sessionmaker(settings)
    async with maker() as db:
        await seed_rbac(db)
        await sync_rules(db)
        await bootstrap_admin(db, settings)
        await db.commit()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@asynccontextmanager
async def session_for(app, email: str, password: str):
    """A logged-in client (its own cookie jar) with the CSRF header set."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        r = await c.post("/api/v1/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        yield c


@pytest.fixture()
async def admin(app, client):
    """The bootstrap administrator, logged in."""
    async with session_for(app, ADMIN_EMAIL, ADMIN_PASSWORD) as c:
        yield c


async def make_user(admin_client, email: str, role: str, password: str = "User-Passw0rd-123") -> None:
    r = await admin_client.post("/api/v1/users", json={"email": email, "password": password,
                                                       "display_name": email.split("@")[0], "role": role})
    assert r.status_code == 201, r.text


async def create_local_server(client, name: str = "local-worker") -> dict:
    r = await client.post("/api/v1/servers", json={"name": name, "kind": "local", "ownership_confirmed": True})
    assert r.status_code == 201, r.text
    return r.json()


async def run_local_audit(client, server_id: str, categories: list[str] | None = None) -> dict:
    body = {"categories": categories} if categories else {}
    r = await client.post(f"/api/v1/servers/{server_id}/audits", json=body)
    assert r.status_code == 202, r.text
    return r.json()


def run_sql(query: str, params: tuple = ()) -> None:
    with psycopg.connect(TEST_DSN, autocommit=True) as conn:
        conn.execute(query, params)


def fetch_one(query: str, params: tuple = ()):
    with psycopg.connect(TEST_DSN) as conn:
        return conn.execute(query, params).fetchone()
