"""Security audit log writer. Detail values are filtered for secret-looking keys."""
from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditLog

_SECRET_HINTS = ("password", "secret", "token", "passphrase", "private_key", "credential", "authorization")


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if any(h in str(k).lower() for h in _SECRET_HINTS):
                out[k] = "[REDACTED]"
            else:
                out[k] = _clean(v)
        return out
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value[:50]]
    if isinstance(value, str):
        return value[:500]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:200]


def client_ip(request) -> str:
    if request is None:
        return ""
    host = request.client.host if request.client else ""
    return host[:64]


async def record(db: AsyncSession, action: str, *, user_id=None, resource_type: str = "",
                 resource_id: str = "", request=None, detail: dict | None = None) -> None:
    """Add an audit log row to the session (caller commits)."""
    ip = client_ip(request)
    ua = ""
    if request is not None:
        ua = (request.headers.get("user-agent") or "")[:256]
    db.add(AuditLog(user_id=user_id, action=action, resource_type=resource_type,
                    resource_id=str(resource_id)[:64], ip_address=ip, user_agent=ua,
                    detail=_clean(detail or {})))
