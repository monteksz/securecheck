"""Authentication, sessions, CSRF and rate limiting tests (real PostgreSQL + Redis)."""
from __future__ import annotations

import re

import httpx
import pytest
from redis.asyncio import Redis

from securecheck.core.config import Settings
from securecheck.core.security import hash_password, token_hash, verify_password
from securecheck.main import create_app

from conftest import ADMIN_EMAIL, ADMIN_PASSWORD, fetch_one, run_sql, session_for


async def test_login_sets_secure_cookies_and_me(client):
    r = await client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["user"]["email"] == ADMIN_EMAIL
    assert body["user"]["role"] == "admin"
    assert "servers:write" in body["permissions"]
    assert body["csrf_token"]
    set_cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in set_cookies if c.startswith("sc_session="))
    assert "HttpOnly" in session_cookie
    assert "SameSite=lax" in session_cookie.lower().replace("samesite=lax", "SameSite=lax")
    assert "Path=/" in session_cookie
    csrf_cookie = next(c for c in set_cookies if c.startswith("sc_csrf="))
    assert "HttpOnly" not in csrf_cookie

    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == ADMIN_EMAIL
    assert me.json()["csrf_token"] == body["csrf_token"]

    # the session token is stored hashed, never in clear
    raw = client.cookies.get("sc_session")
    row = fetch_one("SELECT token_hash FROM sessions")
    assert row[0] == token_hash(raw) and row[0] != raw and len(row[0]) == 64


async def test_wrong_credentials_are_generic_and_audited(client):
    r = await client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "wrong-password"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_credentials"
    r2 = await client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": "whatever-password"})
    assert r2.status_code == 401
    assert r2.json()["error"]["code"] == "invalid_credentials"
    # identical message -> no user enumeration
    assert r.json()["error"]["message"] == r2.json()["error"]["message"]
    fails = await _audit_count("auth.login_failed")
    assert fails == 2


async def _audit_count(action: str) -> int:
    from conftest import fetch_one as fo

    return int(fo("SELECT count(*) FROM audit_logs WHERE action = %s", (action,))[0])


async def test_logout_revokes_session_and_requires_csrf(app, client):
    async with session_for(app, ADMIN_EMAIL, ADMIN_PASSWORD) as c:
        assert (await c.get("/api/v1/auth/me")).status_code == 200
        # without CSRF header the logout is refused
        token = c.headers.pop("X-CSRF-Token")
        r = await c.post("/api/v1/auth/logout")
        assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
        c.headers["X-CSRF-Token"] = token
        r = await c.post("/api/v1/auth/logout")
        assert r.status_code == 200
        r = await c.get("/api/v1/auth/me")
        assert r.status_code == 401
    row = fetch_one("SELECT revoked_at FROM sessions ORDER BY created_at DESC LIMIT 1")
    assert row[0] is not None


async def test_me_requires_authentication(client):
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    assert (await client.get("/api/v1/servers")).status_code == 401
    assert (await client.post("/api/v1/servers", json={})).status_code == 401


async def test_inactive_user_cannot_login(client):
    h = hash_password("Inactive-Passw0rd-1")
    run_sql("INSERT INTO users (id, email, password_hash, display_name, role_id, is_active, created_at, updated_at) "
            "SELECT gen_random_uuid(), 'inactive@example.com', %s, 'Inactive', id, false, now(), now() "
            "FROM roles WHERE name = 'viewer'", (h,))
    r = await client.post("/api/v1/auth/login", json={"email": "inactive@example.com",
                                                      "password": "Inactive-Passw0rd-1"})
    assert r.status_code == 401


async def test_password_hashing_properties():
    h1 = hash_password("correct horse battery staple")
    h2 = hash_password("correct horse battery staple")
    assert h1 != h2 and h1.startswith("scrypt$16384$8$1$")
    assert verify_password("correct horse battery staple", h1)
    assert not verify_password("wrong", h1)
    assert not verify_password("x", "not-a-hash")
    assert not verify_password("x", "bcrypt$abc")


async def test_login_rate_limit_returns_429_with_retry_after(app, client):
    redis = Redis.from_url(app.state.settings.redis_url, decode_responses=True)
    try:
        keys = await redis.keys("sc:rl:login:*")
        if keys:
            await redis.delete(*keys)
    finally:
        await redis.aclose()
    low_limit_settings = Settings(**{**app.state.settings.model_dump(), "login_max_attempts": 3,
                                     "login_window_seconds": 60, "api_max_requests": 100000})
    limited_app = create_app(low_limit_settings)
    async with limited_app.router.lifespan_context(limited_app):
        transport = httpx.ASGITransport(app=limited_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            codes = []
            for _ in range(5):
                r = await c.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "bad-password"})
                codes.append(r.status_code)
                if r.status_code == 429:
                    assert "retry-after" in {k.lower() for k in r.headers.keys()}
                    assert r.json()["error"]["code"] == "rate_limited"
            assert codes[:3] == [401, 401, 401]
            assert 429 in codes[3:]


async def test_csrf_required_for_mutations(app, client):
    async with session_for(app, ADMIN_EMAIL, ADMIN_PASSWORD) as c:
        payload = {"name": "csrf-test", "kind": "local", "ownership_confirmed": True}
        saved = c.headers.pop("X-CSRF-Token")
        r = await c.post("/api/v1/servers", json=payload)
        assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
        c.headers["X-CSRF-Token"] = "wrong-token"
        r = await c.post("/api/v1/servers", json=payload)
        assert r.status_code == 403
        c.headers["X-CSRF-Token"] = saved
        r = await c.post("/api/v1/servers", json=payload)
        assert r.status_code == 201


async def test_expired_session_is_rejected(app, client):
    async with session_for(app, ADMIN_EMAIL, ADMIN_PASSWORD) as c:
        run_sql("UPDATE sessions SET expires_at = now() - interval '1 minute'")
        r = await c.get("/api/v1/auth/me")
        assert r.status_code == 401
