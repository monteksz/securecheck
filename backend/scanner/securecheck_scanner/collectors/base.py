"""Collector building blocks: Fact and Observation."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Fact:
    """One collected value plus provenance. `unavailable` explains a missing value."""

    value: Any = None
    source: str = ""
    raw: str = ""
    unavailable: str | None = None

    @property
    def ok(self) -> bool:
        return self.unavailable is None and self.value is not None


@dataclass
class Observation:
    category: str
    facts: dict[str, Fact] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    collector_error: str | None = None

    def put(self, key: str, value: Any, source: str, raw: str | None = None) -> None:
        if raw is None:
            raw = str(value)
        self.facts[key] = Fact(value=value, source=source, raw=raw[:1000])

    def unavailable(self, key: str, reason: str, source: str = "") -> None:
        self.facts[key] = Fact(unavailable=reason, source=source)

    def fact(self, key: str) -> Fact:
        return self.facts.get(key, Fact(unavailable="fact was not collected", source=""))

    def note(self, text: str) -> None:
        self.notes.append(text)
