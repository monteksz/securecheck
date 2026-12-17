"""Normalized data models for the SecureCheck scanner engine."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


#: Weight of each severity in the 0-100 score. Documented in docs and /docs.
SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.critical: 10,
    Severity.high: 6,
    Severity.medium: 3,
    Severity.low: 1,
    Severity.info: 0,
}

#: Statuses that need attention and open/refresh a finding. PASS resolves a finding.
ATTENTION_STATUSES = frozenset({Status.FAIL, Status.UNKNOWN, Status.ERROR})

#: Categories with a registered collector.
CATEGORIES = ("ssh", "firewall", "users", "packages", "services", "files")

SUPPORTED_PLATFORMS = ("linux",)


class EvidenceItem(BaseModel):
    """A traceable pointer to collector output backing a result."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(description="File path or command that produced the evidence")
    description: str = Field(description="What this evidence shows")
    excerpt: str = Field(default="", description="Bounded, sanitized slice of collector output")


class Rule(BaseModel):
    """A validated rule definition (YAML metadata + handler name, never code)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    id: str
    name: str
    category: str
    severity: Severity
    description: str
    handler: str
    expected: str = ""
    recommendation: str = ""
    platforms: list[str] = Field(default_factory=lambda: ["linux"])
    enabled: bool = True
    check: dict[str, Any] = Field(default_factory=dict)
    source_file: str = ""


class HandlerResult(BaseModel):
    """What a rule handler returns."""

    model_config = ConfigDict(extra="forbid")

    status: Status
    actual: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    error: str | None = None


class RuleResult(BaseModel):
    """Normalized result of one rule execution."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    status: Status
    title: str
    description: str
    expected: str
    actual: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    recommendation: str = ""
    error: str | None = None
    weight: int = 0
    duration_ms: float = 0.0
    checked_at: datetime = Field(default_factory=utcnow)


class TargetDescription(BaseModel):
    kind: str  # "local" | "ssh"
    label: str
    hostname: str | None = None
    scan_scope: str  # "host" | "container" | "host-filesystem" | "remote"
    is_container: bool = False
    os_pretty: str | None = None
    kernel: str | None = None
    notes: list[str] = Field(default_factory=list)


class ScoreSummary(BaseModel):
    counts: dict[str, int]
    applicable_rules: int
    weighted_total: int
    weighted_passed: int
    score: float | None  # 0-100, null when nothing weighted could be evaluated
    coverage: float | None  # 0-100 of applicable rules that produced PASS/FAIL
    weights: dict[str, int]
    formula: str
    note: str


class ScanReport(BaseModel):
    scanner: str = "securecheck-scanner"
    scanner_version: str = "0.1.0"
    schema_version: int = 1
    started_at: datetime
    finished_at: datetime
    duration_ms: float
    target: TargetDescription
    categories: list[str]
    rules_total: int
    results: list[RuleResult]
    summary: ScoreSummary
