"""Sync the YAML ruleset into the security_rules table (read-only visibility for the UI)."""
from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from securecheck_scanner import RuleLoadError, load_rules, ruleset_hash

from ..models import SecurityRule


def load_and_hash(rules_dir: str | None) -> tuple[list, str]:
    rules = load_rules(rules_dir or None)
    return rules, ruleset_hash(rules)


async def sync_rules(db: AsyncSession) -> dict:
    """Upsert rules from YAML. Existing `enabled` state is preserved. Returns counts."""
    from ..core.config import get_settings

    settings = get_settings()
    rules, rhash = load_and_hash(settings.rules_dir or None)
    existing = {r.rule_id: r for r in (await db.execute(select(SecurityRule))).scalars().all()}
    added = updated = 0
    seen: set[str] = set()
    for r in rules:
        seen.add(r.id)
        row = existing.get(r.id)
        if row is None:
            db.add(SecurityRule(rule_id=r.id, name=r.name, category=r.category, severity=r.severity.value,
                                description=r.description, expected=r.expected, handler=r.handler,
                                recommendation=r.recommendation, platforms=r.platforms, enabled=r.enabled,
                                schema_version=r.schema_version, source_file=r.source_file, check=r.check,
                                ruleset_hash=rhash))
            added += 1
        else:
            changed = (row.name != r.name or row.description != r.description or row.severity != r.severity.value
                       or row.category != r.category or row.expected != r.expected or row.handler != r.handler
                       or row.recommendation != r.recommendation or row.platforms != r.platforms
                       or row.check != r.check or row.source_file != r.source_file)
            row.ruleset_hash = rhash
            if changed:
                row.name = r.name
                row.category = r.category
                row.severity = r.severity.value
                row.description = r.description
                row.expected = r.expected
                row.handler = r.handler
                row.recommendation = r.recommendation
                row.platforms = r.platforms
                row.check = r.check
                row.source_file = r.source_file
                updated += 1
    removed = 0
    stale = [rid for rid in existing if rid not in seen]
    if stale:
        await db.execute(delete(SecurityRule).where(SecurityRule.rule_id.in_(stale)))
        removed = len(stale)
    return {"total": len(rules), "added": added, "updated": updated, "removed": removed, "ruleset_hash": rhash}


__all__ = ["sync_rules", "load_and_hash", "RuleLoadError"]
