"""YAML rule schema validation. No code execution, strict fields."""
from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .models import CATEGORIES, SUPPORTED_PLATFORMS, Severity

RULE_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,7}-\d{2,4}$")
HANDLER_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
SUPPORTED_SCHEMA_VERSIONS = (1,)


class RuleDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str = Field(min_length=4, max_length=120)
    category: str
    severity: Severity
    description: str = Field(min_length=10)
    handler: str
    expected: str = ""
    recommendation: str = ""
    platforms: list[str] = Field(default_factory=lambda: ["linux"])
    enabled: bool = True
    check: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not RULE_ID_RE.match(v):
            raise ValueError("rule id must match ^[A-Z][A-Z0-9]{1,7}-\\d{2,4}$")
        return v

    @field_validator("category")
    @classmethod
    def _cat(cls, v: str) -> str:
        if v not in CATEGORIES:
            raise ValueError(f"unknown category {v!r}; expected one of {CATEGORIES}")
        return v

    @field_validator("handler")
    @classmethod
    def _handler(cls, v: str) -> str:
        if not HANDLER_RE.match(v):
            raise ValueError("handler must be a lowercase python identifier")
        return v

    @field_validator("platforms")
    @classmethod
    def _platforms(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("platforms must not be empty")
        bad = [p for p in v if p not in SUPPORTED_PLATFORMS]
        if bad:
            raise ValueError(f"unsupported platform(s): {bad}")
        return v


class RuleFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int
    rules: list[RuleDef] = Field(min_length=1)

    @field_validator("schema_version")
    @classmethod
    def _schema(cls, v: int) -> int:
        if v not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported schema_version {v}; supported: {SUPPORTED_SCHEMA_VERSIONS}")
        return v

    @model_validator(mode="after")
    def _unique_ids(self) -> "RuleFile":
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"duplicate rule id {r.id!r} in one file")
            seen.add(r.id)
        return self
