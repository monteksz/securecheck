"""API dependencies: DB session, auth context, permission + CSRF enforcement, rate limiter."""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Annotated, Callable

from fastapi import Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..core.config import Settings, get_settings
from ..core.errors import ApiError
from ..core.ratelimit import RateLimiter
from ..core.rbac import permissions_for_role
from ..core.security import token_hash
from ..db.session import get_db
from ..models import Role, User, UserSession

DbSession = Annotated[AsyncSession, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


@dataclass
class AuthContext:
    user: User
    role_name: str
    session: UserSession
    permissions: set[str]


class Pagination:
    def __init__(self, limit: Annotated[int, Query(ge=1, le=200)] = 50,
                 offset: Annotated[int, Query(ge=0)] = 0) -> None:
        self.limit = limit
        self.offset = offset


PaginationDep = Annotated[Pagination, Depends()]


def _unauth() -> ApiError:
    return ApiError(401, "unauthenticated", "authentication required")


async def get_auth_context(request: Request, db: DbSession, settings: SettingsDep) -> AuthContext:
    if request.state.__dict__.get("auth"):
        return request.state.auth
    token = request.cookies.get(settings.cookie_name)
    if not token:
        raise _unauth()
    now = datetime.now(timezone.utc)
    row = (await db.execute(
        select(UserSession, User, Role)
        .join(User, User.id == UserSession.user_id)
        .join(Role, Role.id == User.role_id)
        .where(UserSession.token_hash == token_hash(token), UserSession.revoked_at.is_(None),
               UserSession.expires_at > now, User.is_active.is_(True))
    )).first()
    if row is None:
        raise _unauth()
    session, user, role = row
    ctx = AuthContext(user=user, role_name=role.name, session=session,
                      permissions=permissions_for_role(role.name))
    request.state.auth = ctx
    return ctx


async def authed(request: Request, ctx: Annotated[AuthContext, Depends(get_auth_context)]) -> AuthContext:
    """Authenticated context. Unsafe methods must carry the session-bound X-CSRF-Token header."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        header = request.headers.get("x-csrf-token") or ""
        if not header or not secrets.compare_digest(header.encode(), ctx.session.csrf_token.encode()):
            raise ApiError(403, "csrf_failed", "missing or invalid X-CSRF-Token header")
    return ctx


def require_permission(permission: str) -> Callable:
    async def _dep(ctx: Annotated[AuthContext, Depends(authed)]) -> AuthContext:
        if permission not in ctx.permissions:
            raise ApiError(403, "forbidden", f"permission {permission!r} is required")
        return ctx
    return _dep


async def rate_limiter_dep(settings: SettingsDep) -> RateLimiter:
    return RateLimiter(settings.redis_url, enabled=settings.rate_limit_enabled)


def client_ip(request: Request, settings: Settings | None = None) -> str:
    if settings is not None and settings.trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]
