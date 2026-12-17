"""Settings, audit log and health endpoints."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from redis.asyncio import Redis

from securecheck_scanner import __version__ as SCANNER_VERSION
from securecheck_scanner.models import SEVERITY_WEIGHTS

from ...models import AuditLog
from ...schemas.auth import AuditLogOut
from ...schemas.common import Page
from ...schemas.settings import SettingsOut
from ..deps import AuthContext, DbSession, PaginationDep, SettingsDep, require_permission

router = APIRouter(tags=["system"])


@router.get("/settings", response_model=SettingsOut)
async def get_settings_info(settings: SettingsDep,
                            ctx: Annotated[AuthContext, Depends(require_permission("settings:read"))]) -> SettingsOut:
    return SettingsOut(
        app_name=settings.app_name, environment=settings.environment,
        local_scan_mode=settings.local_scan_mode, allow_loopback_targets=settings.allow_loopback_targets,
        block_private_targets=settings.block_private_targets, session_ttl_seconds=settings.session_ttl_seconds,
        login_max_attempts=settings.login_max_attempts, login_window_seconds=settings.login_window_seconds,
        api_max_requests=settings.api_max_requests, api_window_seconds=settings.api_window_seconds,
        stale_job_seconds=settings.stale_job_seconds, scanner_command_timeout=settings.scanner_command_timeout,
        scanner_connect_timeout=settings.scanner_connect_timeout, scanner_version=SCANNER_VERSION,
        scanner_schema_version=1, score_weights={k.value: v for k, v in SEVERITY_WEIGHTS.items()},
        encryption_configured=bool(settings.encryption_key), cookie_secure=settings.cookie_secure,
    )


@router.get("/audit-logs", response_model=Page[AuditLogOut])
async def list_audit_logs(db: DbSession, page: PaginationDep,
                          ctx: Annotated[AuthContext, Depends(require_permission("auditlog:read"))],
                          action: str | None = None) -> Page[AuditLogOut]:
    q = select(AuditLog)
    cq = select(func.count()).select_from(AuditLog)
    if action:
        q = q.where(AuditLog.action == action)
        cq = cq.where(AuditLog.action == action)
    total = (await db.execute(cq)).scalar_one()
    rows = (await db.execute(q.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                             .limit(page.limit).offset(page.offset))).scalars().all()
    return Page(items=[AuditLogOut.model_validate(r) for r in rows], total=total, limit=page.limit,
                offset=page.offset)
