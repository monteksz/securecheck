"""Async and sync engine/session factories keyed by URL."""
from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker

from ..core.config import Settings, get_settings

_async_engines: dict[str, AsyncEngine] = {}
_sync_engines: dict[str, object] = {}


def get_async_engine(settings: Settings | None = None) -> AsyncEngine:
    settings = settings or get_settings()
    url = settings.database_url
    eng = _async_engines.get(url)
    if eng is None:
        eng = create_async_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=10)
        _async_engines[url] = eng
    return eng


def get_async_sessionmaker(settings: Settings | None = None) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(get_async_engine(settings), expire_on_commit=False, autoflush=False)


async def get_db() -> AsyncIterator[AsyncSession]:
    maker = get_async_sessionmaker()
    async with maker() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


def get_sync_engine(settings: Settings | None = None):
    settings = settings or get_settings()
    url = settings.sync_database_url
    eng = _sync_engines.get(url)
    if eng is None:
        eng = create_engine(url, pool_pre_ping=True, pool_size=2, max_overflow=4)
        _sync_engines[url] = eng
    return eng


def get_sync_sessionmaker(settings: Settings | None = None) -> sessionmaker[Session]:
    return sessionmaker(get_sync_engine(settings), expire_on_commit=False, autoflush=False)


async def dispose_engines() -> None:
    for eng in list(_async_engines.values()):
        await eng.dispose()
    _async_engines.clear()
    for eng in list(_sync_engines.values()):
        eng.dispose()  # type: ignore[attr-defined]
    _sync_engines.clear()
