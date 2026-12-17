"""Report endpoints (JSON/PDF generation and download)."""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select

from ...core.errors import ApiError
from ...models import AuditJob, Report, Server
from ...schemas.audits import ReportCreate, ReportOut
from ...schemas.common import Page
from ...services import reports as report_service
from ...services.access import get_audit_or_404, get_report_or_404, owner_scope
from ..deps import AuthContext, DbSession, PaginationDep, SettingsDep, require_permission

router = APIRouter(prefix="/reports", tags=["reports"])


def _out(r: Report) -> ReportOut:
    return ReportOut(id=r.id, audit_id=r.audit_id, format=r.format, status=r.status, size_bytes=r.size_bytes,
                     sha256=r.sha256, metadata=r.metadata_ or {}, created_at=r.created_at,
                     download_url=f"/api/v1/reports/{r.id}/download")


@router.post("", response_model=ReportOut, status_code=201)
async def create_report(body: ReportCreate, request: Request, db: DbSession, settings: SettingsDep,
                        ctx: Annotated[AuthContext, Depends(require_permission("reports:create"))]) -> ReportOut:
    audit = await get_audit_or_404(db, ctx, body.audit_id)
    server = (await db.execute(select(Server).where(Server.id == audit.server_id))).scalar_one_or_none()
    if server is None:
        raise ApiError(404, "server_not_found", "the server for this audit no longer exists")
    report = await report_service.generate_report(db, ctx, audit, server, body.format, settings, request=request)
    await db.commit()
    await db.refresh(report)
    return _out(report)


@router.get("", response_model=Page[ReportOut])
async def list_reports(db: DbSession, page: PaginationDep,
                       ctx: Annotated[AuthContext, Depends(require_permission("reports:read"))],
                       audit_id: uuid.UUID | None = None) -> Page[ReportOut]:
    q = owner_scope(select(Report), ctx, Report.owner_id)
    cq = owner_scope(select(func.count()).select_from(Report), ctx, Report.owner_id)
    if audit_id is not None:
        q = q.where(Report.audit_id == audit_id)
        cq = cq.where(Report.audit_id == audit_id)
    total = (await db.execute(cq)).scalar_one()
    rows = (await db.execute(q.order_by(Report.created_at.desc()).limit(page.limit).offset(page.offset))).scalars().all()
    return Page(items=[_out(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/{report_id}", response_model=ReportOut)
async def get_report(report_id: uuid.UUID, db: DbSession,
                     ctx: Annotated[AuthContext, Depends(require_permission("reports:read"))]) -> ReportOut:
    return _out(await get_report_or_404(db, ctx, report_id))


@router.get("/{report_id}/download")
async def download_report(report_id: uuid.UUID, db: DbSession,
                          ctx: Annotated[AuthContext, Depends(require_permission("reports:read"))]):
    report = await get_report_or_404(db, ctx, report_id)
    path = Path(report.file_path)
    if not path.is_file():
        raise ApiError(410, "report_file_missing", "the stored report file is no longer available; regenerate it")
    media = "application/pdf" if report.format == "pdf" else "application/json"
    filename = f"securecheck-report-{report.audit_id}-{report.id}.{report.format}"
    return FileResponse(path, media_type=media, filename=filename)
