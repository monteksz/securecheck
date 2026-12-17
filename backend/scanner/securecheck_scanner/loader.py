"""Rule loading and validation. YAML is data only; handlers resolve via the registry."""
from __future__ import annotations

import hashlib
from importlib import resources
from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import Rule
from .registry import get_handler, load_handler_modules
from .rule_schema import RuleFile


class RuleLoadError(ValueError):
    """Raised when the ruleset is malformed or references unknown handlers."""


def _iter_rule_files(rules_dir: str | Path | None) -> list[tuple[str, str]]:
    """Return [(name, yaml_text)] from a directory or the packaged rules."""
    if rules_dir is not None:
        p = Path(rules_dir)
        if not p.is_dir():
            raise RuleLoadError(f"rules directory not found: {p}")
        files = sorted(p.glob("*.yaml")) + sorted(p.glob("*.yml"))
        if not files:
            raise RuleLoadError(f"no rule files (*.yaml) in {p}")
        return [(f.name, f.read_text(encoding="utf-8")) for f in files]

    root = resources.files("securecheck_scanner").joinpath("rules")
    out: list[tuple[str, str]] = []
    for entry in sorted(root.iterdir(), key=lambda e: e.name):
        if entry.name.endswith((".yaml", ".yml")):
            out.append((entry.name, entry.read_text(encoding="utf-8")))
    if not out:
        raise RuleLoadError("no packaged rule files found in securecheck_scanner/rules")
    return out


def load_rules(rules_dir: str | Path | None = None) -> list[Rule]:
    """Load, validate and return all rules. Raises RuleLoadError with all problems."""
    load_handler_modules()
    rules: list[Rule] = []
    errors: list[str] = []
    seen: dict[str, str] = {}
    for name, text in _iter_rule_files(rules_dir):
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            errors.append(f"{name}: YAML parse error: {exc}")
            continue
        if not isinstance(raw, dict):
            errors.append(f"{name}: top-level document must be a mapping")
            continue
        try:
            parsed = RuleFile.model_validate(raw)
        except ValidationError as exc:
            for e in exc.errors():
                loc = ".".join(str(x) for x in e.get("loc", ()))
                errors.append(f"{name}: {loc}: {e.get('msg')}")
            continue
        for rd in parsed.rules:
            if rd.id in seen:
                errors.append(f"{name}: duplicate rule id {rd.id} (already defined in {seen[rd.id]})")
                continue
            if get_handler(rd.handler) is None:
                errors.append(f"{name}: rule {rd.id} references unknown handler {rd.handler!r}")
                continue
            seen[rd.id] = name
            rules.append(Rule(
                schema_version=parsed.schema_version,
                id=rd.id, name=rd.name, category=rd.category, severity=rd.severity,
                description=rd.description, handler=rd.handler, expected=rd.expected,
                recommendation=rd.recommendation, platforms=rd.platforms, enabled=rd.enabled,
                check=rd.check, source_file=name,
            ))
    if errors:
        raise RuleLoadError("invalid ruleset:\n  - " + "\n  - ".join(errors))
    if not rules:
        raise RuleLoadError("ruleset is empty")
    return rules


def ruleset_hash(rules: list[Rule]) -> str:
    h = hashlib.sha256()
    for r in sorted(rules, key=lambda x: x.id):
        h.update(r.model_dump_json().encode("utf-8"))
    return h.hexdigest()
