"""Access control helpers: ownership scoping (enforced server-side)."""
from __future__ import annotations

import uuid

from sqlalchemy import Select
from sqlalchemy.ext.asyncio import AsyncSession

from ..core.errors import ApiError
from ..models import AuditJob, Finding, Report, Server


def is_admin(ctx) -> bool:
    return ctx.role_name == "admin"


def sees_all_owners(ctx) -> bool:
    """Admin and viewer are installation-wide; analysts only see resources they own.

    The viewer role is granted by an administrator as a read-only workspace auditor
    (it holds no write permission). Analysts get strict per-owner isolation.
    """
    return ctx.role_name in ("admin", "viewer")


def owner_scope(query: Select, ctx, owner_col):
    if sees_all_owners(ctx):
        return query
    return query.where(owner_col == ctx.user.id)


async def get_server_or_404(db: AsyncSession, ctx, server_id: uuid.UUID) -> Server:
    row = (await db.execute(owner_scope(_select(Server), ctx, Server.owner_id)
                            .where(Server.id == server_id))).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "server_not_found", "server not found")
    return row


async def get_audit_or_404(db: AsyncSession, ctx, audit_id: uuid.UUID) -> AuditJob:
    row = (await db.execute(owner_scope(_select(AuditJob), ctx, AuditJob.owner_id)
                            .where(AuditJob.id == audit_id))).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "audit_not_found", "audit not found")
    return row


async def get_finding_or_404(db: AsyncSession, ctx, finding_id: uuid.UUID) -> Finding:
    q = _select(Finding).join(Server, Server.id == Finding.server_id)
    q = owner_scope(q, ctx, Server.owner_id).where(Finding.id == finding_id)
    row = (await db.execute(q)).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "finding_not_found", "finding not found")
    return row


async def get_report_or_404(db: AsyncSession, ctx, report_id: uuid.UUID) -> Report:
    row = (await db.execute(owner_scope(_select(Report), ctx, Report.owner_id)
                            .where(Report.id == report_id))).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "report_not_found", "report not found")
    return row


def _select(model):
    from sqlalchemy import select

    return select(model)
