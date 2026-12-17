"""Audit job orchestration (create, dedupe, retry, enqueue)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from securecheck_scanner.models import CATEGORIES

from ..core.errors import ApiError
from ..models import AuditJob, AuditResult, SecurityRule, Server
from . import auditlog


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def create_audit(db: AsyncSession, ctx, server: Server, categories: list[str] | None,
                       request=None) -> AuditJob:
    active = (await db.execute(
        select(AuditJob.id).where(AuditJob.server_id == server.id,
                                  AuditJob.status.in_(("queued", "running"))).limit(1))).scalar_one_or_none()
    if active is not None:
        raise ApiError(409, "audit_in_progress", "an audit for this server is already queued or running",
                       details={"audit_id": str(active)})
    cats = sorted(set(categories)) if categories else list(CATEGORIES)
    total = (await db.execute(
        select(func.count()).select_from(SecurityRule).where(SecurityRule.enabled.is_(True),
                                                             SecurityRule.category.in_(cats)))).scalar_one()
    job = AuditJob(server_id=server.id, owner_id=ctx.user.id, status="queued", categories=cats,
                   total_rules=int(total or 0), progress=0, executed_rules=0)
    db.add(job)
    await db.flush()
    await auditlog.record(db, "audit.create", user_id=ctx.user.id, resource_type="audit",
                          resource_id=str(job.id), request=request,
                          detail={"server_id": str(server.id), "categories": cats, "total_rules": job.total_rules})
    return job


def enqueue_audit(audit_id: uuid.UUID) -> None:
    """Send the job to Celery. Raises ApiError(503) if the broker refuses it."""
    from ..worker.tasks import run_audit

    try:
        run_audit.apply_async(args=[str(audit_id)], retry=False)
    except Exception as exc:  # kombu OperationalError, connection refused
        raise ApiError(503, "queue_unavailable", "the audit queue is unavailable; the audit was not queued",
                       details={"reason": type(exc).__name__}) from exc


async def retry_audit(db: AsyncSession, ctx, job: AuditJob, request=None) -> AuditJob:
    if job.status not in ("failed", "interrupted", "cancelled"):
        raise ApiError(409, "audit_not_retryable",
                       f"only failed, interrupted or cancelled audits can be retried (status: {job.status})")
    other = (await db.execute(
        select(AuditJob.id).where(AuditJob.server_id == job.server_id, AuditJob.id != job.id,
                                  AuditJob.status.in_(("queued", "running"))).limit(1))).scalar_one_or_none()
    if other is not None:
        raise ApiError(409, "audit_in_progress", "another audit for this server is queued or running",
                       details={"audit_id": str(other)})
    await db.execute(delete(AuditResult).where(AuditResult.audit_id == job.id))
    job.status = "queued"
    job.progress = 0
    job.executed_rules = 0
    job.score = None
    job.coverage = None
    job.summary = {}
    job.error_message = None
    job.cancel_requested = False
    job.started_at = None
    job.finished_at = None
    job.heartbeat_at = None
    job.scan_scope = ""
    await auditlog.record(db, "audit.retry", user_id=ctx.user.id, resource_type="audit",
                          resource_id=str(job.id), request=request, detail={"server_id": str(job.server_id)})
    return job
