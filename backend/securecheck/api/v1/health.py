"""Health endpoints: /healthz (liveness) and /readyz (PostgreSQL + Redis)."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text
from redis.asyncio import Redis

from ...core.config import get_settings
from ...core.errors import ApiError  # noqa: F401
from ...db.session import get_async_engine

router = APIRouter(tags=["health"])


@router.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok", "service": "securecheck-api"}


@router.get("/readyz")
async def readyz():
    settings = get_settings()
    db_ok = False
    redis_ok = False
    db_error = None
    try:
        engine = get_async_engine(settings)
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception as exc:
        db_error = type(exc).__name__
    try:
        client = Redis.from_url(settings.redis_url, socket_connect_timeout=2, socket_timeout=2)
        try:
            redis_ok = bool(await client.ping())
        finally:
            await client.aclose()
    except Exception:
        redis_ok = False
    status = "ok" if (db_ok and redis_ok) else "degraded"
    body = {"status": status, "components": {"database": "ok" if db_ok else f"error:{db_error}",
                                              "redis": "ok" if redis_ok else "unavailable"}}
    return JSONResponse(body, status_code=200 if status == "ok" else 503)
