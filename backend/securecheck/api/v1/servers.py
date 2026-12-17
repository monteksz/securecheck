"""Server registration, connection testing and host-key pinning."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError

from ...core.errors import ApiError
from ...models import AuditJob, Finding, Server, ServerCredential, SshHostKey
from ...schemas.common import Page
from ...schemas.servers import (ConnectionTestRequest, ConnectionTestResponse, HostKeyOut, HostKeyPinRequest,
                                ServerAuditSummary, ServerCreate, ServerDetail, ServerOut)
from ...services import auditlog, ssh_service
from ...services.access import get_server_or_404, owner_scope
from ...services.credentials import prepare_credential
from ...services.ssrf import TargetValidationError, validate_target_async
from ..deps import AuthContext, DbSession, PaginationDep, SettingsDep, require_permission

router = APIRouter(prefix="/servers", tags=["servers"])


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _out(server: Server, has_cred: bool, has_key: bool) -> ServerOut:
    return ServerOut(id=server.id, name=server.name, description=server.description, kind=server.kind,
                     hostname=server.hostname, port=server.port, ssh_username=server.ssh_username,
                     os_info=server.os_info or {}, scan_scope=server.scan_scope,
                     connection_status=server.connection_status,
                     last_connection_error=server.last_connection_error,
                     last_connection_test_at=server.last_connection_test_at,
                     has_credential=has_cred, has_pinned_host_key=has_key,
                     created_at=server.created_at, updated_at=server.updated_at)


async def _flags(db, server_ids: list) -> tuple[set, set]:
    if not server_ids:
        return set(), set()
    creds = set((await db.execute(select(ServerCredential.server_id)
                                  .where(ServerCredential.server_id.in_(server_ids)))).scalars().all())
    keys = set((await db.execute(select(SshHostKey.server_id)
                                 .where(SshHostKey.server_id.in_(server_ids)))).scalars().all())
    return creds, keys


@router.get("", response_model=Page[ServerOut])
async def list_servers(db: DbSession, page: PaginationDep,
                       ctx: Annotated[AuthContext, Depends(require_permission("servers:read"))],
                       search: str | None = None) -> Page[ServerOut]:
    q = owner_scope(select(Server), ctx, Server.owner_id)
    count_q = owner_scope(select(func.count()).select_from(Server), ctx, Server.owner_id)
    if search:
        pat = f"%{_escape_like(search.strip())}%"
        cond = or_(Server.name.ilike(pat, escape="\\"), Server.hostname.ilike(pat, escape="\\"))
        q = q.where(cond)
        count_q = count_q.where(cond)
    total = (await db.execute(count_q)).scalar_one()
    rows = (await db.execute(q.order_by(Server.created_at.desc()).limit(page.limit).offset(page.offset))).scalars().all()
    creds, keys = await _flags(db, [s.id for s in rows])
    items = [_out(s, s.id in creds, s.id in keys) for s in rows]
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.post("", response_model=ServerOut, status_code=201)
async def create_server(body: ServerCreate, request: Request, db: DbSession, settings: SettingsDep,
                        ctx: Annotated[AuthContext, Depends(require_permission("servers:write"))]) -> ServerOut:
    hostname = None
    encrypted = None
    if body.kind == "remote":
        try:
            addrs = await validate_target_async(body.hostname or "", body.port, settings)
        except TargetValidationError as exc:
            raise ApiError(422, exc.code, exc.message) from exc
        hostname = body.hostname.strip().lower().rstrip(".")
        encrypted = prepare_credential(body.credential, settings)
        auditlog_detail = {"kind": "remote", "hostname": hostname, "port": body.port, "resolved": len(addrs)}
    else:
        auditlog_detail = {"kind": "local"}
    server = Server(owner_id=ctx.user.id, name=body.name, description=body.description.strip(), kind=body.kind,
                    hostname=hostname, port=body.port if body.kind == "remote" else 22,
                    ssh_username=body.ssh_username if body.kind == "remote" else None,
                    connection_status="untested", ownership_confirmed_at=_now())
    db.add(server)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise ApiError(409, "server_name_exists", "a server with this name already exists") from exc
    if encrypted is not None and body.credential is not None:
        db.add(ServerCredential(server_id=server.id, kind=body.credential.kind, encrypted_secret=encrypted))
    await auditlog.record(db, "server.create", user_id=ctx.user.id, resource_type="server",
                          resource_id=str(server.id), request=request,
                          detail={"name": server.name, **auditlog_detail})
    await db.commit()
    await db.refresh(server)
    return _out(server, encrypted is not None, False)


@router.get("/{server_id}", response_model=ServerDetail)
async def get_server(server_id: uuid.UUID, db: DbSession,
                     ctx: Annotated[AuthContext, Depends(require_permission("servers:read"))]) -> ServerDetail:
    server = await get_server_or_404(db, ctx, server_id)
    creds, keys = await _flags(db, [server.id])
    host_keys = (await db.execute(select(SshHostKey).where(SshHostKey.server_id == server.id)
                                  .order_by(SshHostKey.pinned_at))).scalars().all()
    audits = (await db.execute(select(AuditJob).where(AuditJob.server_id == server.id)
                               .order_by(AuditJob.created_at.desc()).limit(10))).scalars().all()
    counts_rows = (await db.execute(
        select(Finding.severity, func.count()).where(Finding.server_id == server.id, Finding.status == "open")
        .group_by(Finding.severity))).all()
    base = _out(server, creds != set(), keys != set())
    return ServerDetail(**base.model_dump(),
                        host_keys=[HostKeyOut.model_validate(k) for k in host_keys],
                        recent_audits=[ServerAuditSummary(id=a.id, status=a.status, score=a.score,
                                                          coverage=a.coverage, finished_at=a.finished_at,
                                                          created_at=a.created_at) for a in audits],
                        finding_counts={sev: int(n) for sev, n in counts_rows})


@router.delete("/{server_id}", status_code=204)
async def delete_server(server_id: uuid.UUID, request: Request, db: DbSession,
                        ctx: Annotated[AuthContext, Depends(require_permission("servers:delete"))]) -> Response:
    server = await get_server_or_404(db, ctx, server_id)
    await auditlog.record(db, "server.delete", user_id=ctx.user.id, resource_type="server",
                          resource_id=str(server.id), request=request,
                          detail={"name": server.name, "kind": server.kind, "hostname": server.hostname})
    await db.execute(delete(Server).where(Server.id == server.id))
    await db.commit()
    return Response(status_code=204)


@router.post("/{server_id}/test", response_model=ConnectionTestResponse)
async def test_server(server_id: uuid.UUID, body: ConnectionTestRequest, request: Request, db: DbSession,
                      settings: SettingsDep,
                      ctx: Annotated[AuthContext, Depends(require_permission("servers:test"))]) -> ConnectionTestResponse:
    server = await get_server_or_404(db, ctx, server_id)
    if server.kind == "local":
        if body.mode == "auth":
            raise ApiError(422, "invalid_mode", "local servers do not use SSH authentication tests")
        result = await ssh_service.test_local(db, server, settings, request=request, user_id=ctx.user.id)
    elif body.mode == "probe":
        result = await ssh_service.probe(db, server, settings, request=request, user_id=ctx.user.id)
    else:
        result = await ssh_service.test_auth(db, server, settings, user_id=ctx.user.id, request=request)
    await db.commit()
    return ConnectionTestResponse(**result)


@router.post("/{server_id}/host-key", response_model=HostKeyOut)
async def pin_host_key(server_id: uuid.UUID, body: HostKeyPinRequest, request: Request, db: DbSession,
                       settings: SettingsDep,
                       ctx: Annotated[AuthContext, Depends(require_permission("servers:write"))]) -> HostKeyOut:
    server = await get_server_or_404(db, ctx, server_id)
    if server.kind != "remote":
        raise ApiError(422, "not_remote", "host keys only apply to remote SSH servers")
    row = await ssh_service.pin_host_key(db, server, body.fingerprint, ctx.user.id, settings, request=request)
    await db.commit()
    await db.refresh(row)
    return HostKeyOut.model_validate(row)


@router.delete("/{server_id}/host-key", status_code=204)
async def remove_host_key(server_id: uuid.UUID, request: Request, db: DbSession,
                          ctx: Annotated[AuthContext, Depends(require_permission("servers:write"))]) -> Response:
    server = await get_server_or_404(db, ctx, server_id)
    if server.kind != "remote":
        raise ApiError(422, "not_remote", "host keys only apply to remote SSH servers")
    await ssh_service.clear_host_keys(db, server, ctx.user.id, request=request)
    await db.commit()
    return Response(status_code=204)
