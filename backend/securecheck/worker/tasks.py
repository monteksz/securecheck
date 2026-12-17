"""Celery tasks for running audits. Uses a synchronous SQLAlchemy session (psycopg)."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import delete, or_, select, update

from securecheck_scanner import (HostKeyMismatch, HostKeyUnverified, LocalTarget, SSHAuthFailed,
                                 SSHConnectionError, SSHTarget, ScanCancelled, load_rules, run_scan)
from securecheck_scanner.targets import _detect_container

from ..core.config import get_settings
from ..core.crypto import EncryptionError, decrypt_json
from ..db.session import get_sync_sessionmaker
from ..models import AuditJob, AuditResult, Server, ServerCredential, SshHostKey
from ..sanitize_ext import sanitize_error
from ..services.credentials import CredentialError, credential_connect_kwargs
from ..services.findings_logic import apply_findings
from ..services.ssrf import TargetValidationError, resolve_and_validate
from ..services.util import progress_percent
from .celery_app import celery_app

log = logging.getLogger("securecheck.worker")


class TargetBuildError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _local_mode(settings) -> str:
    mode = settings.local_scan_mode
    if mode == "auto":
        return "container" if _detect_container() else "host"
    return mode


def build_target(db, server: Server, settings):
    """Create the scanner target for a server. Raises TargetBuildError on policy/credential problems."""
    cmd_timeout = settings.scanner_command_timeout
    if server.kind == "local":
        mode = _local_mode(settings)
        root = settings.local_root_prefix if mode == "host-filesystem" else "/"
        return LocalTarget(root_prefix=root, scan_mode=mode, command_timeout=cmd_timeout)

    try:
        resolve_and_validate(server.hostname or "", server.port, settings)
    except TargetValidationError as exc:
        raise TargetBuildError(exc.code, exc.message) from exc

    cred = db.execute(select(ServerCredential).where(ServerCredential.server_id == server.id)).scalar_one_or_none()
    if cred is None:
        raise TargetBuildError("no_credential", "no SSH credential is stored for this server")
    try:
        payload = decrypt_json(cred.encrypted_secret, settings.encryption_key)
    except EncryptionError as exc:
        raise TargetBuildError("credential_error", str(exc)) from exc
    try:
        auth_kwargs = credential_connect_kwargs(payload)
    except CredentialError as exc:
        raise TargetBuildError("credential_error", str(exc)) from exc

    pinned = db.execute(select(SshHostKey).where(SshHostKey.server_id == server.id,
                                                  SshHostKey.hostname == server.hostname)).scalars().all()
    if not pinned:
        raise TargetBuildError("host_key_unverified", "no SSH host key is pinned for this server")

    try:
        return SSHTarget.connect(
            host=server.hostname, port=server.port, username=server.ssh_username,
            pinned_keys=[(k.key_type, k.public_key) for k in pinned],
            connect_timeout=settings.scanner_connect_timeout, command_timeout=cmd_timeout, **auth_kwargs,
        )
    except HostKeyMismatch as exc:
        raise TargetBuildError("host_key_mismatch",
                               f"host key mismatch (presented {exc.presented_fingerprint})") from exc
    except HostKeyUnverified as exc:
        raise TargetBuildError("host_key_unverified", "host key verification failed") from exc
    except SSHAuthFailed as exc:
        raise TargetBuildError("auth_failed", "SSH authentication failed") from exc
    except SSHConnectionError as exc:
        raise TargetBuildError("connection_failed", str(exc)) from exc


_STATUS_BY_CODE = {
    "no_credential": "auth_failed",
    "credential_error": "auth_failed",
    "host_key_unverified": "host_key_unverified",
    "host_key_mismatch": "host_key_mismatch",
    "auth_failed": "auth_failed",
    "connection_failed": "unreachable",
    "target_not_allowed": "target_not_allowed",
    "invalid_hostname": "target_not_allowed",
    "loopback_not_allowed": "target_not_allowed",
    "private_target_not_allowed": "target_not_allowed",
    "dns_failed": "unreachable",
}


def _fail(db, job_id, message: str) -> None:
    db.execute(update(AuditJob).where(AuditJob.id == job_id)
               .values(status="failed", finished_at=_now(), error_message=sanitize_error(message, 500)))
    db.commit()


def _mark_server_error(db, server_id, code: str, message: str) -> None:
    status = _STATUS_BY_CODE.get(code)
    if status is None:
        return
    db.execute(update(Server).where(Server.id == server_id)
               .values(connection_status=status, last_connection_error=sanitize_error(message),
                       last_connection_test_at=_now()))


@celery_app.task(name="securecheck.run_audit", bind=True, acks_late=True)
def run_audit(self, audit_id: str) -> dict:
    settings = get_settings()
    Session = get_sync_sessionmaker(settings)
    try:
        job_uuid = UUID(str(audit_id))
    except ValueError:
        return {"ok": False, "error": "invalid audit id"}

    with Session() as db:
        try:
            job = db.execute(select(AuditJob).where(AuditJob.id == job_uuid).with_for_update()).scalar_one_or_none()
            if job is None or job.status != "queued":
                db.rollback()
                return {"ok": True, "skipped": True, "reason": "job is not in queued state"}
            now = _now()
            job.status = "running"
            job.started_at = now
            job.heartbeat_at = now
            job.worker_task_id = str(getattr(self.request, "id", "") or "")[:64] or None
            db.commit()
            job_id, server_id = job.id, job.server_id
            categories = list(job.categories or [])
        except Exception as exc:
            db.rollback()
            log.exception("could not claim audit job %s", audit_id)
            return {"ok": False, "error": sanitize_error(f"claim failed: {type(exc).__name__}")}

        server = db.get(Server, server_id)
        if server is None:
            _fail(db, job_id, "server_no_longer_exists")
            return {"ok": False, "error": "server_no_longer_exists"}

        try:
            target = build_target(db, server, settings)
        except TargetBuildError as exc:
            db.rollback()
            _fail(db, job_id, f"{exc.code}: {exc.message}")
            _mark_server_error(db, server_id, exc.code, exc.message)
            db.commit()
            return {"ok": False, "error": exc.code}

        def progress(executed: int, total: int, rule_id: str) -> bool:
            try:
                db.execute(update(AuditJob).where(AuditJob.id == job_id)
                           .values(executed_rules=executed, total_rules=total,
                                   progress=progress_percent(executed, total), heartbeat_at=_now()))
                cancel = db.execute(select(AuditJob.cancel_requested).where(AuditJob.id == job_id)).scalar_one()
                db.commit()
                return not bool(cancel)
            except Exception:
                db.rollback()
                log.exception("progress update failed for audit %s", job_id)
                return True

        try:
            rules = load_rules(settings.rules_dir or None)
            report = run_scan(target, categories=categories or None, rules=rules, progress=progress)
        except ScanCancelled:
            db.rollback()
            db.execute(update(AuditJob).where(AuditJob.id == job_id)
                       .values(status="cancelled", finished_at=_now(), error_message="cancelled by user"))
            db.commit()
            return {"ok": False, "cancelled": True}
        except Exception as exc:
            db.rollback()
            _fail(db, job_id, sanitize_error(f"{type(exc).__name__}: {exc}"))
            return {"ok": False, "error": type(exc).__name__}
        finally:
            try:
                target.close()
            except Exception:
                pass

        try:
            db.execute(delete(AuditResult).where(AuditResult.audit_id == job_id))
            for r in report.results:
                db.add(AuditResult(audit_id=job_id, rule_id=r.rule_id, rule_name=r.rule_name,
                                   category=r.category, severity=r.severity.value, status=r.status.value,
                                   title=r.title, description=r.description, expected=r.expected,
                                   actual=r.actual, evidence=[e.model_dump() for e in r.evidence],
                                   recommendation=r.recommendation, error=r.error, weight=r.weight,
                                   duration_ms=r.duration_ms, checked_at=r.checked_at))
            db.flush()
            finding_stats = apply_findings(db, server_id, job_id, report.results)
            job = db.get(AuditJob, job_id)
            job.status = "completed"
            job.score = report.summary.score
            job.coverage = report.summary.coverage
            job.summary = report.summary.model_dump(mode="json")
            job.scan_scope = report.target.scan_scope
            job.executed_rules = len(report.results)
            job.total_rules = report.rules_total
            job.progress = 100
            job.finished_at = _now()
            job.heartbeat_at = _now()
            job.error_message = None
            srv = db.get(Server, server_id)
            if srv is not None:
                srv.os_info = {"os_pretty": report.target.os_pretty, "kernel": report.target.kernel,
                               "hostname": report.target.hostname}
                srv.scan_scope = report.target.scan_scope
                if srv.kind == "remote":
                    srv.connection_status = "ok"
                srv.last_connection_error = None
            db.commit()
        except Exception as exc:
            db.rollback()
            _fail(db, job_id, sanitize_error(f"result persistence failed: {type(exc).__name__}: {exc}"))
            return {"ok": False, "error": "persist_failed"}
        return {"ok": True, "audit_id": str(job_id), "score": report.summary.score,
                "coverage": report.summary.coverage, "findings": finding_stats}


def recover_stale_jobs(settings=None) -> int:
    """Mark running jobs whose worker heartbeat is stale as interrupted. Safe to run at startup."""
    settings = settings or get_settings()
    Session = get_sync_sessionmaker(settings)
    cutoff = _now() - timedelta(seconds=settings.stale_job_seconds)
    with Session() as db:
        res = db.execute(update(AuditJob).where(
            AuditJob.status == "running",
            or_(AuditJob.heartbeat_at.is_(None), AuditJob.heartbeat_at < cutoff),
        ).values(status="interrupted", finished_at=_now(),
                 error_message="worker heartbeat stale; job marked interrupted (worker restart or crash)"))
        db.commit()
        count = int(res.rowcount or 0)
    if count:
        log.warning("marked %d stale running audit job(s) as interrupted", count)
    return count
