"""Transparent security score and coverage calculation."""
from __future__ import annotations

from .models import SEVERITY_WEIGHTS, RuleResult, ScoreSummary, Severity, Status

WEIGHTS_TEXT = ", ".join(f"{s.value}={SEVERITY_WEIGHTS[s]}" for s in Severity)
FORMULA = ("score = 100 * sum(weight of PASS rules) / sum(weight of PASS and FAIL rules), "
           f"weights by severity: {WEIGHTS_TEXT}. "
           "coverage = 100 * (PASS + FAIL) / (PASS + FAIL + UNKNOWN + ERROR).")
NOTE = ("The score only reflects rules that produced PASS or FAIL and ignores UNKNOWN, ERROR and "
        "NOT_APPLICABLE results. Check coverage alongside the score: a high score with low coverage "
        "does not mean the target is secure, and a score of 100 only speaks to the rules that ran.")


def compute_summary(results: list[RuleResult]) -> ScoreSummary:
    counts = {s.value: 0 for s in Status}
    weighted_total = 0
    weighted_passed = 0
    for r in results:
        counts[r.status.value] += 1
        if r.status in (Status.PASS, Status.FAIL):
            w = SEVERITY_WEIGHTS[r.severity]
            weighted_total += w
            if r.status is Status.PASS:
                weighted_passed += w
    decisive = counts["PASS"] + counts["FAIL"]
    applicable = decisive + counts["UNKNOWN"] + counts["ERROR"]
    score = round(100.0 * weighted_passed / weighted_total + 1e-9, 1) if weighted_total > 0 else None
    coverage = round(100.0 * decisive / applicable + 1e-9, 1) if applicable > 0 else None
    return ScoreSummary(
        counts=counts,
        applicable_rules=applicable,
        weighted_total=weighted_total,
        weighted_passed=weighted_passed,
        score=score,
        coverage=coverage,
        weights={s.value: SEVERITY_WEIGHTS[s] for s in Severity},
        formula=FORMULA,
        note=NOTE,
    )
