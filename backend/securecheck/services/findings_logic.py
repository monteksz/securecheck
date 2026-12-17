"""Finding lifecycle: open/refresh on FAIL/UNKNOWN/ERROR, resolve on PASS/NOT_APPLICABLE."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from securecheck_scanner.models import ATTENTION_STATUSES

from ..models import Finding


def apply_findings(db: Session, server_id, audit_id, results) -> dict:
    """Upsert findings for one audit (synchronous session, worker side)."""
    from securecheck_scanner.models import Status

    now = datetime.now(timezone.utc)
    existing = {f.rule_id: f for f in db.scalars(select(Finding).where(Finding.server_id == server_id))}
    opened = resolved = refreshed = 0
    attention = {s.value for s in ATTENTION_STATUSES}
    for r in results:
        status_value = r.status.value if isinstance(r.status, Status) else str(r.status)
        f = existing.get(r.rule_id)
        if status_value in attention:
            if f is None:
                f = Finding(server_id=server_id, rule_id=r.rule_id, audit_id=audit_id, category=r.category,
                            severity=r.severity.value if hasattr(r.severity, "value") else str(r.severity),
                            status="open", result_status=status_value, title=r.title,
                            description=r.description, expected=r.expected, actual=r.actual,
                            evidence=[e.model_dump() if hasattr(e, "model_dump") else e for e in r.evidence],
                            recommendation=r.recommendation, first_seen_at=now, last_seen_at=now, times_seen=1)
                db.add(f)
                existing[r.rule_id] = f
                opened += 1
            else:
                was_resolved = f.status == "resolved"
                f.status = "open"
                f.resolved_at = None
                if was_resolved:
                    f.first_seen_at = now
                    opened += 1
                else:
                    refreshed += 1
                f.audit_id = audit_id
                f.severity = r.severity.value if hasattr(r.severity, "value") else str(r.severity)
                f.category = r.category
                f.result_status = status_value
                f.title = r.title
                f.description = r.description
                f.expected = r.expected
                f.actual = r.actual
                f.evidence = [e.model_dump() if hasattr(e, "model_dump") else e for e in r.evidence]
                f.recommendation = r.recommendation
                f.last_seen_at = now
                f.times_seen += 1
        else:
            if f is not None and f.status == "open":
                f.status = "resolved"
                f.resolved_at = now
                f.last_seen_at = now
                f.audit_id = audit_id
                f.actual = r.actual
                f.evidence = [e.model_dump() if hasattr(e, "model_dump") else e for e in r.evidence]
                resolved += 1
    return {"opened": opened, "refreshed": refreshed, "resolved": resolved}
