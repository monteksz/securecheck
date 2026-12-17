"""Security rule catalogue endpoints (read-only: rules cannot be modified via the API)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select

from ...core.errors import ApiError
from ...models import SecurityRule
from ...schemas.audits import RuleOut
from ...schemas.common import Page
from ..deps import AuthContext, DbSession, PaginationDep, require_permission

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("", response_model=Page[RuleOut])
async def list_rules(db: DbSession, page: PaginationDep,
                     ctx: Annotated[AuthContext, Depends(require_permission("rules:read"))],
                     category: str | None = None, severity: str | None = None,
                     enabled: bool | None = None) -> Page[RuleOut]:
    q = select(SecurityRule)
    cq = select(func.count()).select_from(SecurityRule)
    if category:
        q = q.where(SecurityRule.category == category)
        cq = cq.where(SecurityRule.category == category)
    if severity:
        q = q.where(SecurityRule.severity == severity)
        cq = cq.where(SecurityRule.severity == severity)
    if enabled is not None:
        q = q.where(SecurityRule.enabled.is_(enabled))
        cq = cq.where(SecurityRule.enabled.is_(enabled))
    total = (await db.execute(cq)).scalar_one()
    rows = (await db.execute(q.order_by(SecurityRule.rule_id).limit(page.limit).offset(page.offset))).scalars().all()
    return Page(items=[RuleOut.model_validate(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/{rule_id}", response_model=RuleOut)
async def get_rule(rule_id: str, db: DbSession,
                   ctx: Annotated[AuthContext, Depends(require_permission("rules:read"))]) -> RuleOut:
    row = (await db.execute(select(SecurityRule).where(SecurityRule.rule_id == rule_id))).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "rule_not_found", "rule not found")
    return RuleOut.model_validate(row)
