"""SSH target probing, host-key pinning and connection tests."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from securecheck_scanner.sshutil import probe_host_key
from securecheck_scanner.targets import (HostKeyMismatch, HostKeyUnverified, LocalTarget, SSHAuthFailed,
                                         SSHConnectionError, SSHTarget, _detect_container)

from ..core.errors import ApiError
from ..core.security import constant_time_equals
from ..models import Server, ServerCredential, SshHostKey
from ..sanitize_ext import sanitize_error
from . import auditlog
from .credentials import credential_connect_kwargs, decrypt_credential
from .ssrf import TargetValidationError, validate_target_async


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def resolve_local_scan_mode(settings) -> str:
    mode = settings.local_scan_mode
    if mode == "auto":
        return "container" if _detect_container() else "host"
    return mode


async def _pinned(db: AsyncSession, server: Server) -> list[SshHostKey]:
    q = select(SshHostKey).where(SshHostKey.server_id == server.id, SshHostKey.hostname == server.hostname)
    return list((await db.execute(q)).scalars().all())


async def _validate_remote_host(server: Server, settings) -> list[str]:
    try:
        return await validate_target_async(server.hostname or "", server.port, settings)
    except TargetValidationError as exc:
        status = "target_not_allowed"
        raise ApiError(422, exc.code, exc.message, details={"status": status}) from exc


async def test_local(db: AsyncSession, server: Server, settings, request=None, user_id=None) -> dict:
    mode = resolve_local_scan_mode(settings)
    root = settings.local_root_prefix if mode == "host-filesystem" else "/"
    target = LocalTarget(root_prefix=root, scan_mode=mode, command_timeout=settings.scanner_command_timeout)
    info = target.info
    server.os_info = {"os_pretty": info.os_pretty, "kernel": info.kernel, "hostname": info.hostname}
    server.scan_scope = info.scan_scope
    server.connection_status = "ok"
    server.last_connection_error = None
    server.last_connection_test_at = utcnow()
    await auditlog.record(db, "server.test", user_id=user_id, resource_type="server", resource_id=str(server.id),
                          request=request, detail={"mode": "local", "scan_scope": info.scan_scope})
    return {
        "ok": True, "mode": "local", "message": "local scanner target ready",
        "scan_scope": info.scan_scope, "os_pretty": info.os_pretty, "kernel": info.kernel,
        "hostname": info.hostname, "notes": list(info.notes),
    }


async def probe(db: AsyncSession, server: Server, settings, request=None, user_id=None) -> dict:
    await _validate_remote_host(server, settings)
    try:
        presented = await asyncio.to_thread(probe_host_key, server.hostname, server.port,
                                            settings.scanner_connect_timeout)
    except SSHConnectionError as exc:
        server.connection_status = "unreachable"
        server.last_connection_error = sanitize_error(str(exc))
        server.last_connection_test_at = utcnow()
        raise ApiError(502, "connection_failed", "Could not complete an SSH handshake with the target",
                       details={"reason": sanitize_error(str(exc))}) from exc
    pinned = await _pinned(db, server)
    match = any(constant_time_equals(k.fingerprint, presented["fingerprint"]) for k in pinned)
    has_pin = len(pinned) > 0
    server.connection_status = "ok_pending_auth" if match else ("host_key_mismatch" if has_pin else "host_key_unverified")
    server.last_connection_test_at = utcnow()
    server.last_connection_error = None if (match or not has_pin) else "presented host key differs from the pinned key"
    await auditlog.record(db, "server.probe", user_id=user_id, resource_type="server", resource_id=str(server.id),
                          request=request,
                          detail={"pinned": has_pin, "match": match, "presented_type": presented["key_type"]})
    return {
        "ok": True, "mode": "probe",
        "message": "host key matches the pinned key" if match else
                   ("host key differs from the pinned key" if has_pin else "no host key is pinned yet"),
        "presented_fingerprint": presented["fingerprint"], "presented_key_type": presented["key_type"],
        "pinned": has_pin, "match": match, "requires_pin": not has_pin,
    }


async def pin_host_key(db: AsyncSession, server: Server, fingerprint: str, user_id, settings, request=None) -> SshHostKey:
    await _validate_remote_host(server, settings)
    try:
        presented = await asyncio.to_thread(probe_host_key, server.hostname, server.port,
                                            settings.scanner_connect_timeout)
    except SSHConnectionError as exc:
        raise ApiError(502, "connection_failed", "Could not probe the host key",
                       details={"reason": sanitize_error(str(exc))}) from exc
    if not constant_time_equals(fingerprint, presented["fingerprint"]):
        raise ApiError(409, "fingerprint_mismatch",
                       "The fingerprint you confirmed does not match the key the server presented",
                       details={"presented_fingerprint": presented["fingerprint"],
                                "presented_key_type": presented["key_type"]})
    existing = await _pinned(db, server)
    different = [k for k in existing if not constant_time_equals(k.fingerprint, presented["fingerprint"])]
    if different:
        raise ApiError(409, "host_key_mismatch",
                       "A different host key is already pinned for this server; remove it first if the host was rebuilt",
                       details={"pinned": [k.fingerprint for k in existing],
                                "presented_fingerprint": presented["fingerprint"]})
    for k in existing:
        if k.key_type == presented["key_type"]:
            return k
    row = SshHostKey(server_id=server.id, hostname=server.hostname, port=server.port,
                     key_type=presented["key_type"], public_key=presented["key_base64"],
                     fingerprint=presented["fingerprint"], pinned_by=user_id, pinned_at=utcnow())
    db.add(row)
    server.connection_status = "ok_pending_auth"
    server.last_connection_error = None
    await auditlog.record(db, "server.host_key.pin", user_id=user_id, resource_type="server",
                          resource_id=str(server.id), request=request,
                          detail={"fingerprint": presented["fingerprint"], "key_type": presented["key_type"]})
    return row


async def clear_host_keys(db: AsyncSession, server: Server, user_id, request=None) -> None:
    await db.execute(delete(SshHostKey).where(SshHostKey.server_id == server.id))
    server.connection_status = "host_key_unverified"
    await auditlog.record(db, "server.host_key.remove", user_id=user_id, resource_type="server",
                          resource_id=str(server.id), request=request)


async def test_auth(db: AsyncSession, server: Server, settings, user_id=None, request=None) -> dict:
    await _validate_remote_host(server, settings)
    pinned = await _pinned(db, server)
    if not pinned:
        server.connection_status = "host_key_unverified"
        raise ApiError(409, "host_key_unverified",
                       "No SSH host key is pinned for this server. Probe the host key and pin the verified fingerprint first.",
                       details={"requires_pin": True})
    cred = (await db.execute(select(ServerCredential).where(ServerCredential.server_id == server.id))).scalar_one_or_none()
    if cred is None:
        raise ApiError(400, "no_credential", "No credential is stored for this server")
    payload = decrypt_credential(cred.encrypted_secret, settings)
    from .credentials import CredentialError

    try:
        auth_kwargs = credential_connect_kwargs(payload)
    except CredentialError as exc:
        raise ApiError(503, "credential_unusable", str(exc)) from exc

    try:
        target = await asyncio.to_thread(
            SSHTarget.connect, host=server.hostname, port=server.port, username=server.ssh_username,
            pinned_keys=[(k.key_type, k.public_key) for k in pinned],
            connect_timeout=settings.scanner_connect_timeout,
            command_timeout=settings.scanner_command_timeout,
            **auth_kwargs,
        )
    except HostKeyMismatch as exc:
        server.connection_status = "host_key_mismatch"
        server.last_connection_error = "presented host key differs from the pinned key"
        server.last_connection_test_at = utcnow()
        await auditlog.record(db, "server.test.failed", user_id=user_id, resource_type="server",
                              resource_id=str(server.id), request=request,
                              detail={"code": "host_key_mismatch", "presented_fingerprint": exc.presented_fingerprint})
        raise ApiError(409, "host_key_mismatch", "The host presented a different key than the pinned one",
                       details={"presented_fingerprint": exc.presented_fingerprint,
                                "presented_key_type": exc.presented_type}) from exc
    except HostKeyUnverified as exc:
        server.connection_status = "host_key_unverified"
        raise ApiError(409, "host_key_unverified", "Host key verification failed") from exc
    except SSHAuthFailed as exc:
        server.connection_status = "auth_failed"
        server.last_connection_error = "SSH authentication failed"
        server.last_connection_test_at = utcnow()
        await auditlog.record(db, "server.test.failed", user_id=user_id, resource_type="server",
                              resource_id=str(server.id), request=request, detail={"code": "auth_failed"})
        raise ApiError(400, "auth_failed",
                       "SSH authentication failed: check the username and stored credential") from exc
    except SSHConnectionError as exc:
        server.connection_status = "unreachable"
        server.last_connection_error = sanitize_error(str(exc))
        server.last_connection_test_at = utcnow()
        raise ApiError(502, "connection_failed", "SSH connection failed",
                       details={"reason": sanitize_error(str(exc))}) from exc
    try:
        info = target.info
        server.os_info = {"os_pretty": info.os_pretty, "kernel": info.kernel, "hostname": info.hostname}
        server.scan_scope = info.scan_scope
        server.connection_status = "ok"
        server.last_connection_error = None
        server.last_connection_test_at = utcnow()
        await auditlog.record(db, "server.test.ok", user_id=user_id, resource_type="server",
                              resource_id=str(server.id), request=request,
                              detail={"os_pretty": info.os_pretty, "kernel": info.kernel})
        return {"ok": True, "mode": "auth", "message": "SSH authentication succeeded",
                "scan_scope": info.scan_scope, "os_pretty": info.os_pretty, "kernel": info.kernel,
                "hostname": info.hostname, "notes": list(info.notes)}
    finally:
        target.close()
