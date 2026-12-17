"""Rule execution engine."""
from __future__ import annotations

import time
import traceback

from .collectors.base import Observation
from .loader import load_rules
from .models import (CATEGORIES, SEVERITY_WEIGHTS, HandlerResult, Rule, RuleResult, ScanReport,
                     Status, TargetDescription, utcnow)
from .registry import ScanContext, get_handler, load_collectors, load_handler_modules
from .sanitize import sanitize_text
from .scoring import compute_summary
from .targets import BaseTarget


class ScanCancelled(Exception):
    """Raised when the progress callback asks the engine to stop."""

    def __init__(self, results: list[RuleResult], total: int) -> None:
        super().__init__("scan cancelled")
        self.results = results
        self.total = total


def _error_result(rule: Rule, message: str, duration_ms: float) -> RuleResult:
    return RuleResult(
        rule_id=rule.id, rule_name=rule.name, category=rule.category, severity=rule.severity,
        status=Status.ERROR, title=rule.name, description=rule.description, expected=rule.expected,
        actual="rule could not be executed", evidence=[], recommendation=rule.recommendation,
        error=sanitize_text(message, 400), weight=SEVERITY_WEIGHTS[rule.severity], duration_ms=duration_ms,
        checked_at=utcnow(),
    )


def run_scan(target: BaseTarget, *, categories: list[str] | None = None, rules: list[Rule] | None = None,
             rules_dir: str | None = None, progress=None) -> ScanReport:
    """Execute the ruleset against a target. Read-only by construction of the target."""
    load_handler_modules()
    if rules is None:
        rules = load_rules(rules_dir)
    if categories is not None:
        unknown_cats = sorted(set(categories) - set(CATEGORIES))
        if unknown_cats:
            raise ValueError(f"unknown categories: {unknown_cats}")
    selected = [r for r in rules if r.enabled and "linux" in r.platforms
                and (categories is None or r.category in categories)]
    collectors = load_collectors()
    ctx = ScanContext(target)
    observations: dict[str, Observation] = {}
    results: list[RuleResult] = []
    started_at = utcnow()
    t_start = time.monotonic()
    total = len(selected)

    for i, rule in enumerate(selected):
        t0 = time.monotonic()
        if rule.category not in observations:
            fn = collectors.get(rule.category)
            if fn is None:
                obs = Observation(rule.category)
                obs.unavailable("*", f"no collector registered for category {rule.category}")
            else:
                try:
                    obs = fn(target)
                except Exception as exc:  # collector crashed: every rule in this category is ERROR
                    obs = Observation(rule.category)
                    obs.collector_error = f"{type(exc).__name__}: {exc}"
            observations[rule.category] = obs
        obs = observations[rule.category]

        if obs.collector_error:
            results.append(_error_result(rule, f"collector error: {obs.collector_error}",
                                         round((time.monotonic() - t0) * 1000, 2)))
        else:
            handler = get_handler(rule.handler)
            if handler is None:
                results.append(_error_result(rule, f"handler {rule.handler!r} is not registered",
                                             round((time.monotonic() - t0) * 1000, 2)))
            else:
                try:
                    hr: HandlerResult = handler(rule, obs, ctx)
                except Exception as exc:
                    results.append(_error_result(rule, f"handler error: {type(exc).__name__}: {exc}",
                                                 round((time.monotonic() - t0) * 1000, 2)))
                else:
                    results.append(RuleResult(
                        rule_id=rule.id, rule_name=rule.name, category=rule.category,
                        severity=rule.severity, status=hr.status, title=rule.name,
                        description=rule.description, expected=rule.expected, actual=hr.actual,
                        evidence=hr.evidence, recommendation=rule.recommendation, error=hr.error,
                        weight=SEVERITY_WEIGHTS[rule.severity],
                        duration_ms=round((time.monotonic() - t0) * 1000, 2), checked_at=utcnow(),
                    ))
        if progress is not None:
            keep_going = progress(i + 1, total, rule.id)
            if keep_going is False:
                raise ScanCancelled(results, total)

    finished = utcnow()
    target_desc = target.info if isinstance(target.info, TargetDescription) else TargetDescription(**target.info)
    return ScanReport(
        started_at=started_at, finished_at=finished,
        duration_ms=round((time.monotonic() - t_start) * 1000, 1),
        target=target_desc,
        categories=sorted({r.category for r in selected}),
        rules_total=total,
        results=results,
        summary=compute_summary(results),
    )


def run_scan_safe(target: BaseTarget, **kwargs) -> tuple[ScanReport | None, str | None]:
    """Debug helper: run a scan and return (report, formatted traceback on failure)."""
    try:
        return run_scan(target, **kwargs), None
    except Exception:
        return None, traceback.format_exc(limit=5)
