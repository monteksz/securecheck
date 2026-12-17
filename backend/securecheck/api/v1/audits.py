"""Audit job endpoints."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import delete, func, select

from ...core.errors import ApiError
from ...models import AuditJob, AuditResult, Server
from ...schemas.audits import (AuditCreate, AuditOut, AuditResultOut, CompareEntry, CompareResponse)
from ...schemas.common import Page
from ...services import auditlog
from ...services.access import get_audit_or_404, get_server_or_404, owner_scope
from ...services.audit_service import create_audit, enqueue_audit, retry_audit
from ..deps import AuthContext, DbSession, PaginationDep, require_permission

router = APIRouter(tags=["audits"])


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _out(job: AuditJob, server_name: str = "") -> AuditOut:
    return AuditOut(id=job.id, server_id=job.server_id, server_name=server_name, owner_id=job.owner_id,
                    status=job.status, categories=list(job.categories or []), progress=job.progress,
                    total_rules=job.total_rules, executed_rules=job.executed_rules, score=job.score,
                    coverage=job.coverage, scan_scope=job.scan_scope, summary=job.summary or {},
                    error_message=job.error_message, created_at=job.created_at, started_at=job.started_at,
                    finished_at=job.finished_at, heartbeat_at=job.heartbeat_at)


async def _server_name(db, server_id) -> str:
    return (await db.execute(select(Server.name).where(Server.id == server_id))).scalar_one_or_none() or ""


@router.post("/servers/{server_id}/audits", response_model=AuditOut, status_code=202)
async def start_audit(server_id: uuid.UUID, body: AuditCreate, request: Request, db: DbSession,
                      ctx: Annotated[AuthContext, Depends(require_permission("audits:create"))]) -> AuditOut:
    server = await get_server_or_404(db, ctx, server_id)
    job = await create_audit(db, ctx, server, body.categories, request=request)
    await db.commit()
    try:
        await asyncio.to_thread(enqueue_audit, job.id)
    except ApiError as exc:
        await db.execute(AuditJob.__table__.update().where(AuditJob.id == job.id, AuditJob.status == "queued")
                         .values(status="failed", error_message=exc.message[:500], finished_at=_now()))
        await db.commit()
        raise
    await db.refresh(job)
    return _out(job, server.name)


@router.get("/audits", response_model=Page[AuditOut])
async def list_audits(db: DbSession, page: PaginationDep,
                      ctx: Annotated[AuthContext, Depends(require_permission("audits:read"))],
                      server_id: uuid.UUID | None = None, status: str | None = None) -> Page[AuditOut]:
    q = owner_scope(select(AuditJob, Server.name).join(Server, Server.id == AuditJob.server_id),
                    ctx, AuditJob.owner_id)
    cq = owner_scope(select(func.count()).select_from(AuditJob), ctx, AuditJob.owner_id)
    if server_id is not None:
        q = q.where(AuditJob.server_id == server_id)
        cq = cq.where(AuditJob.server_id == server_id)
    if status:
        q = q.where(AuditJob.status == status)
        cq = cq.where(AuditJob.status == status)
    total = (await db.execute(cq)).scalar_one()
    rows = (await db.execute(q.order_by(AuditJob.created_at.desc()).limit(page.limit).offset(page.offset))).all()
    return Page(items=[_out(job, name) for job, name in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/audits/{audit_id}", response_model=AuditOut)
async def get_audit(audit_id: uuid.UUID, db: DbSession,
                    ctx: Annotated[AuthContext, Depends(require_permission("audits:read"))]) -> AuditOut:
    job = await get_audit_or_404(db, ctx, audit_id)
    return _out(job, await _server_name(db, job.server_id))


@router.delete("/audits/{audit_id}", status_code=204)
async def delete_audit(audit_id: uuid.UUID, request: Request, db: DbSession,
                       ctx: Annotated[AuthContext, Depends(require_permission("audits:delete"))]) -> Response:
    job = await get_audit_or_404(db, ctx, audit_id)
    if job.status in ("queued", "running"):
        raise ApiError(409, "audit_active", "a queued or running audit cannot be deleted; cancel it first")
    await auditlog.record(db, "audit.delete", user_id=ctx.user.id, resource_type="audit",
                          resource_id=str(job.id), request=request,
                          detail={"server_id": str(job.server_id), "status": job.status})
    await db.execute(delete(AuditJob).where(AuditJob.id == job.id))
    await db.commit()
    return Response(status_code=204)


@router.post("/audits/{audit_id}/retry", response_model=AuditOut, status_code=202)
async def retry(audit_id: uuid.UUID, request: Request, db: DbSession,
                ctx: Annotated[AuthContext, Depends(require_permission("audits:retry"))]) -> AuditOut:
    job = await get_audit_or_404(db, ctx, audit_id)
    await retry_audit(db, ctx, job, request=request)
    await db.commit()
    try:
        await asyncio.to_thread(enqueue_audit, job.id)
    except ApiError as exc:
        await db.execute(AuditJob.__table__.update().where(AuditJob.id == job.id, AuditJob.status == "queued")
                         .values(status="failed", error_message=exc.message[:500], finished_at=_now()))
        await db.commit()
        raise
    await db.refresh(job)
    return _out(job, await _server_name(db, job.server_id))


@router.post("/audits/{audit_id}/cancel", response_model=AuditOut)
async def cancel(audit_id: uuid.UUID, request: Request, db: DbSession,
                 ctx: Annotated[AuthContext, Depends(require_permission("audits:create"))]) -> AuditOut:
    job = await get_audit_or_404(db, ctx, audit_id)
    if job.status == "queued":
        job.status = "cancelled"
        job.finished_at = _now()
        job.error_message = "cancelled before start"
    elif job.status == "running":
        job.cancel_requested = True
    else:
        raise ApiError(409, "audit_not_cancellable", f"audit is already {job.status}")
    await auditlog.record(db, "audit.cancel", user_id=ctx.user.id, resource_type="audit",
                          resource_id=str(job.id), request=request)
    await db.commit()
    await db.refresh(job)
    return _out(job, await _server_name(db, job.server_id))


@router.get("/audits/{audit_id}/results", response_model=Page[AuditResultOut])
async def audit_results(audit_id: uuid.UUID, db: DbSession, page: PaginationDep,
                        ctx: Annotated[AuthContext, Depends(require_permission("audits:read"))],
                        status: str | None = None, severity: str | None = None,
                        category: str | None = None) -> Page[AuditResultOut]:
    job = await get_audit_or_404(db, ctx, audit_id)
    q = select(AuditResult).where(AuditResult.audit_id == job.id)
    cq = select(func.count()).select_from(AuditResult).where(AuditResult.audit_id == job.id)
    if status:
        q = q.where(AuditResult.status == status)
        cq = cq.where(AuditResult.status == status)
    if severity:
        q = q.where(AuditResult.severity == severity)
        cq = cq.where(AuditResult.severity == severity)
    if category:
        q = q.where(AuditResult.category == category)
        cq = cq.where(AuditResult.category == category)
    total = (await db.execute(cq)).scalar_one()
    rows = (await db.execute(q.order_by(AuditResult.rule_id).limit(page.limit).offset(page.offset))).scalars().all()
    return Page(items=[AuditResultOut.model_validate(r) for r in rows], total=total, limit=page.limit,
                offset=page.offset)


@router.get("/audits/{audit_id}/findings", response_model=list[AuditResultOut])
async def audit_findings(audit_id: uuid.UUID, db: DbSession,
                         ctx: Annotated[AuthContext, Depends(require_permission("findings:read"))]) -> list[AuditResultOut]:
    job = await get_audit_or_404(db, ctx, audit_id)
    rows = (await db.execute(select(AuditResult).where(
        AuditResult.audit_id == job.id,
        AuditResult.status.in_(("FAIL", "UNKNOWN", "ERROR"))).order_by(AuditResult.rule_id))).scalars().all()
    return [AuditResultOut.model_validate(r) for r in rows]


@router.get("/audits/{audit_id}/compare/{other_id}", response_model=CompareResponse)
async def compare_audits(audit_id: uuid.UUID, other_id: uuid.UUID, db: DbSession,
                         ctx: Annotated[AuthContext, Depends(require_permission("audits:read"))]) -> CompareResponse:
    a = await get_audit_or_404(db, ctx, audit_id)
    b = await get_audit_or_404(db, ctx, other_id)
    if a.server_id != b.server_id:
        raise ApiError(422, "different_servers", "audits belong to different servers and cannot be compared")
    res_a = {r.rule_id: r for r in (await db.execute(
        select(AuditResult).where(AuditResult.audit_id == a.id))).scalars().all()}
    res_b = {r.rule_id: r for r in (await db.execute(
        select(AuditResult).where(AuditResult.audit_id == b.id))).scalars().all()}
    counts = {"regressed": 0, "fixed": 0, "new": 0, "removed": 0, "changed": 0, "unchanged": 0}
    entries: list[CompareEntry] = []
    for rule_id in sorted(set(res_a) | set(res_b)):
        ra, rb = res_a.get(rule_id), res_b.get(rule_id)
        before = ra.status if ra else None
        after = rb.status if rb else None
        if before is None:
            change = "new"
        elif after is None:
            change = "removed"
        elif before == after:
            change = "unchanged"
        elif before == "PASS" and after in ("FAIL", "UNKNOWN", "ERROR"):
            change = "regressed"
        elif before in ("FAIL", "UNKNOWN", "ERROR") and after == "PASS":
            change = "fixed"
        else:
            change = "changed"
        counts[change] += 1
        src = rb or ra
        entries.append(CompareEntry(rule_id=rule_id, title=src.title, category=src.category,
                                    severity=src.severity, before=before, after=after, change=change))
    return CompareResponse(audit_id=a.id, other_audit_id=b.id, before_score=a.score, after_score=b.score,
                           before_coverage=a.coverage, after_coverage=b.coverage, counts=counts,
                           entries=entries)
