"""Administrator user management."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from ...core.errors import ApiError
from ...core.security import hash_password
from ...models import Role, User
from ...schemas.auth import UserCreate, UserOut
from ...schemas.common import Page
from ...services import auditlog
from ..deps import AuthContext, DbSession, PaginationDep, require_permission

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=Page[UserOut])
async def list_users(db: DbSession, page: PaginationDep,
                     ctx: Annotated[AuthContext, Depends(require_permission("users:manage"))]) -> Page[UserOut]:
    total = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    rows = (await db.execute(select(User, Role).join(Role, Role.id == User.role_id)
                             .order_by(User.created_at.asc()).limit(page.limit).offset(page.offset))).all()
    items = [UserOut(id=u.id, email=u.email, display_name=u.display_name, role=r.name, is_active=u.is_active,
                     created_at=u.created_at) for u, r in rows]
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.post("", response_model=UserOut, status_code=201)
async def create_user(body: UserCreate, request: Request, db: DbSession,
                      ctx: Annotated[AuthContext, Depends(require_permission("users:manage"))]) -> UserOut:
    email = body.email.strip().lower()
    exists = (await db.execute(select(User.id).where(func.lower(User.email) == email))).scalar_one_or_none()
    if exists is not None:
        raise ApiError(409, "email_exists", "a user with this email already exists")
    role = (await db.execute(select(Role).where(Role.name == body.role))).scalar_one_or_none()
    if role is None:
        raise ApiError(422, "invalid_role", "unknown role")
    user = User(email=email, password_hash=hash_password(body.password), display_name=body.display_name.strip(),
                role_id=role.id)
    db.add(user)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise ApiError(409, "email_exists", "a user with this email already exists") from exc
    await auditlog.record(db, "user.create", user_id=ctx.user.id, resource_type="user", resource_id=str(user.id),
                          request=request, detail={"email": email, "role": body.role})
    await db.commit()
    return UserOut(id=user.id, email=user.email, display_name=user.display_name, role=role.name,
                   is_active=user.is_active, created_at=user.created_at)
