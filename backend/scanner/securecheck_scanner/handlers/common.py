"""Shared handler helpers."""
from __future__ import annotations

from ..collectors.base import Fact
from ..models import EvidenceItem, HandlerResult, Status
from ..sanitize import sanitize_text


def evidence(fact: Fact, description: str, excerpt: str | None = None) -> EvidenceItem:
    if excerpt is None:
        excerpt = fact.raw or ("" if fact.value is None else str(fact.value))
    src = fact.source or "collector"
    return EvidenceItem(source=sanitize_text(src, 160), description=sanitize_text(description, 200),
                        excerpt=sanitize_text(excerpt))


def evidence_raw(source: str, description: str, excerpt: str) -> EvidenceItem:
    return EvidenceItem(source=sanitize_text(source, 160), description=sanitize_text(description, 200),
                        excerpt=sanitize_text(excerpt))


def passed(actual: str, ev: list[EvidenceItem] | None = None) -> HandlerResult:
    return HandlerResult(status=Status.PASS, actual=sanitize_text(actual, 300), evidence=ev or [])


def failed(actual: str, ev: list[EvidenceItem] | None = None) -> HandlerResult:
    return HandlerResult(status=Status.FAIL, actual=sanitize_text(actual, 300), evidence=ev or [])


def unknown(actual: str, ev: list[EvidenceItem] | None = None) -> HandlerResult:
    return HandlerResult(status=Status.UNKNOWN, actual=sanitize_text(actual, 300), evidence=ev or [])


def not_applicable(actual: str, ev: list[EvidenceItem] | None = None) -> HandlerResult:
    return HandlerResult(status=Status.NOT_APPLICABLE, actual=sanitize_text(actual, 300), evidence=ev or [])


def fact_unavailable(fact: Fact, what: str) -> HandlerResult:
    return unknown(f"{what} could not be determined: {fact.unavailable}", [evidence(fact, "collector unavailable")])
