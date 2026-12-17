"""Findings endpoints."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, or_, select

from ...models import Finding, Server
from ...schemas.audits import FindingOut
from ...schemas.common import Page
from ...services.access import get_finding_or_404, owner_scope
from ..deps import AuthContext, DbSession, PaginationDep, require_permission

router = APIRouter(prefix="/findings", tags=["findings"])


def _out(f: Finding, server_name: str) -> FindingOut:
    return FindingOut(id=f.id, server_id=f.server_id, server_name=server_name, rule_id=f.rule_id,
                      audit_id=f.audit_id, category=f.category, severity=f.severity, status=f.status,
                      result_status=f.result_status, title=f.title, description=f.description,
                      expected=f.expected, actual=f.actual, evidence=f.evidence or [],
                      recommendation=f.recommendation, first_seen_at=f.first_seen_at,
                      last_seen_at=f.last_seen_at, resolved_at=f.resolved_at, times_seen=f.times_seen)


@router.get("", response_model=Page[FindingOut])
async def list_findings(db: DbSession, page: PaginationDep,
                        ctx: Annotated[AuthContext, Depends(require_permission("findings:read"))],
                        severity: str | None = None, category: str | None = None,
                        server_id: uuid.UUID | None = None, status: str = "open",
                        q: str | None = None, search: str | None = None) -> Page[FindingOut]:
    base = select(Finding, Server.name).join(Server, Server.id == Finding.server_id)
    base = owner_scope(base, ctx, Server.owner_id)
    cq = owner_scope(select(func.count()).select_from(Finding).join(Server, Server.id == Finding.server_id),
                     ctx, Server.owner_id)
    conds = []
    if severity:
        conds.append(Finding.severity == severity)
    if category:
        conds.append(Finding.category == category)
    if server_id is not None:
        conds.append(Finding.server_id == server_id)
    if status in ("open", "resolved"):
        conds.append(Finding.status == status)
    text = (q or search or "").strip()
    if text:
        pat = f"%{text.replace(chr(92), chr(92) * 2).replace('%', chr(92) + '%').replace('_', chr(92) + '_')}%"
        conds.append(or_(Finding.title.ilike(pat, escape="\\"), Finding.rule_id.ilike(pat, escape="\\"),
                         Finding.description.ilike(pat, escape="\\"), Finding.actual.ilike(pat, escape="\\")))
    for c in conds:
        base = base.where(c)
        cq = cq.where(c)
    total = (await db.execute(cq)).scalar_one()
    rows = (await db.execute(base.order_by(Finding.last_seen_at.desc())
                             .limit(page.limit).offset(page.offset))).all()
    return Page(items=[_out(f, name) for f, name in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/{finding_id}", response_model=FindingOut)
async def get_finding(finding_id: uuid.UUID, db: DbSession,
                      ctx: Annotated[AuthContext, Depends(require_permission("findings:read"))]) -> FindingOut:
    f = await get_finding_or_404(db, ctx, finding_id)
    server_name = (await db.execute(select(Server.name).where(Server.id == f.server_id))).scalar_one_or_none() or ""
    return _out(f, server_name)
