"""Audit, finding, report and rule schemas."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from securecheck_scanner.models import CATEGORIES


class AuditCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    categories: list[str] | None = None

    @field_validator("categories")
    @classmethod
    def _cats(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        if not v:
            raise ValueError("categories must not be empty when provided")
        bad = [c for c in v if c not in CATEGORIES]
        if bad:
            raise ValueError(f"unknown categories: {bad}; allowed: {list(CATEGORIES)}")
        return sorted(set(v))


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    server_id: uuid.UUID
    server_name: str = ""
    owner_id: uuid.UUID
    status: str
    categories: list[str]
    progress: int
    total_rules: int
    executed_rules: int
    score: float | None
    coverage: float | None
    scan_scope: str
    summary: dict
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    heartbeat_at: datetime | None


class AuditResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    rule_id: str
    rule_name: str
    category: str
    severity: str
    status: str
    title: str
    description: str
    expected: str
    actual: str
    evidence: list
    recommendation: str
    error: str | None
    weight: int
    duration_ms: float
    checked_at: datetime


class CompareEntry(BaseModel):
    rule_id: str
    title: str
    category: str
    severity: str
    before: str | None
    after: str | None
    change: Literal["regressed", "fixed", "new", "removed", "changed", "unchanged"]


class CompareResponse(BaseModel):
    audit_id: uuid.UUID
    other_audit_id: uuid.UUID
    different_servers: bool = False
    before_score: float | None
    after_score: float | None
    before_coverage: float | None
    after_coverage: float | None
    counts: dict[str, int]
    entries: list[CompareEntry]


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    server_id: uuid.UUID
    server_name: str = ""
    rule_id: str
    audit_id: uuid.UUID | None
    category: str
    severity: str
    status: str
    result_status: str
    title: str
    description: str
    expected: str
    actual: str
    evidence: list
    recommendation: str
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    times_seen: int


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audit_id: uuid.UUID
    format: Literal["json", "pdf"] = "json"


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    audit_id: uuid.UUID
    format: str
    status: str
    size_bytes: int
    sha256: str
    metadata: dict
    created_at: datetime
    download_url: str = ""


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    rule_id: str
    name: str
    category: str
    severity: str
    description: str
    expected: str
    handler: str
    recommendation: str
    platforms: list
    enabled: bool
    schema_version: int
    source_file: str
    ruleset_hash: str
    check: dict
    updated_at: datetime
