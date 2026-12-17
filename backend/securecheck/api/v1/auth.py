"""Authentication endpoints."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, select

from ...core.errors import ApiError
from ...core.ratelimit import RateLimiter
from ...core.rbac import permissions_for_role
from ...core.security import hash_password, new_csrf_token, new_opaque_token, token_hash, verify_password
from ...models import Role, User, UserSession
from ...schemas.auth import LoginRequest, LoginResponse, MeResponse, UserOut
from ...services import auditlog
from ..deps import AuthContext, DbSession, SettingsDep, authed, client_ip

router = APIRouter(prefix="/auth", tags=["auth"])

#: Used only to equalize password hashing cost when the email is unknown.
_DUMMY_HASH = hash_password("dummy-password-used-for-timing-equalisation")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _user_out(user: User, role_name: str) -> UserOut:
    return UserOut(id=user.id, email=user.email, display_name=user.display_name, role=role_name,
                   is_active=user.is_active, created_at=user.created_at)


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, request: Request, response: Response, db: DbSession,
                settings: SettingsDep) -> LoginResponse:
    limiter = RateLimiter(settings.redis_url, settings.rate_limit_enabled)
    ip = client_ip(request, settings)
    email = body.email.strip().lower()
    allowed, retry = await limiter.hit(f"login:ip:{ip}", settings.login_max_attempts, settings.login_window_seconds)
    if allowed:
        allowed, retry = await limiter.hit(f"login:email:{email}", settings.login_max_attempts,
                                           settings.login_window_seconds)
    if not allowed:
        await auditlog.record(db, "auth.login_rate_limited", request=request, detail={"email": email[:120]})
        await db.commit()
        raise ApiError(429, "rate_limited", "too many login attempts; try again later",
                       headers={"Retry-After": str(retry)})

    row = (await db.execute(select(User, Role).join(Role, Role.id == User.role_id)
                            .where(func.lower(User.email) == email))).first()
    if row is None:
        verify_password(body.password, _DUMMY_HASH)
        ok = False
        user, role = None, None
    else:
        user, role = row
        ok = verify_password(body.password, user.password_hash) and user.is_active

    if not ok or user is None or role is None:
        await auditlog.record(db, "auth.login_failed", request=request, detail={"email": email[:120]})
        await db.commit()
        raise ApiError(401, "invalid_credentials", "invalid email or password")

    token = new_opaque_token()
    csrf = new_csrf_token()
    ttl = settings.session_ttl_seconds
    db.add(UserSession(user_id=user.id, token_hash=token_hash(token), csrf_token=csrf,
                       expires_at=_now() + timedelta(seconds=ttl), ip_address=ip,
                       user_agent=(request.headers.get("user-agent") or "")[:256]))
    await auditlog.record(db, "auth.login", user_id=user.id, resource_type="session", request=request,
                          detail={"email": user.email})
    await db.commit()
    response.set_cookie(settings.cookie_name, token, max_age=ttl, httponly=True, samesite="lax",
                        secure=settings.cookie_secure, path="/")
    response.set_cookie(settings.csrf_cookie_name, csrf, max_age=ttl, httponly=False, samesite="lax",
                        secure=settings.cookie_secure, path="/")
    return LoginResponse(user=_user_out(user, role.name), csrf_token=csrf,
                         permissions=sorted(permissions_for_role(role.name)))


@router.post("/logout")
async def logout(request: Request, response: Response, db: DbSession,
                 settings: SettingsDep,
                 ctx: Annotated[AuthContext, Depends(authed)]) -> dict:
    ctx.session.revoked_at = _now()
    await auditlog.record(db, "auth.logout", user_id=ctx.user.id, request=request)
    await db.commit()
    response.delete_cookie(settings.cookie_name, path="/")
    response.delete_cookie(settings.csrf_cookie_name, path="/")
    return {"message": "logged out"}


@router.get("/me", response_model=MeResponse)
async def me(ctx: Annotated[AuthContext, Depends(authed)]) -> MeResponse:
    return MeResponse(user=_user_out(ctx.user, ctx.role_name), csrf_token=ctx.session.csrf_token,
                      permissions=sorted(ctx.permissions))
