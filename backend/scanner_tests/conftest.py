"""Shared fixtures for scanner tests."""
from __future__ import annotations

from pathlib import Path

import pytest

from securecheck_scanner.collectors.base import Fact, Observation
from securecheck_scanner.models import Rule, TargetDescription
from securecheck_scanner.readonly import assert_allowed
from securecheck_scanner.targets import (BaseTarget, CommandResult, DirEntry, FileRead, StatInfo,
                                         TargetError, MAX_DIR_ENTRIES, MAX_FILE_BYTES, MAX_OUTPUT_BYTES,
                                         DEFAULT_CMD_TIMEOUT)


def fact(value=None, source="test", raw=None, unavailable=None) -> Fact:
    return Fact(value=value, source=source, raw=str(value) if raw is None and value is not None else (raw or ""),
                unavailable=unavailable)


def make_obs(category: str, **facts) -> Observation:
    obs = Observation(category)
    for k, v in facts.items():
        obs.facts[k] = v if isinstance(v, Fact) else fact(v)
    return obs


class FakeTarget(BaseTarget):
    """Deterministic in-memory target. Enforces the same read-only allowlist."""

    def __init__(self, *, files: dict[str, str] | None = None, dirs: dict[str, list[DirEntry]] | None = None,
                 stats: dict[str, StatInfo] | None = None, cmds: dict[str, CommandResult] | None = None,
                 default_cmd: CommandResult | None = None, info: TargetDescription | None = None) -> None:
        self.files = files or {}
        self.dirs = dirs or {}
        self.stats = stats or {}
        self.cmds = cmds or {}
        self.default_cmd = default_cmd
        self.runs: list[list[str]] = []
        self.info = info or TargetDescription(kind="local", label="fake target", hostname="fake",
                                              scan_scope="host")

    def read_file(self, path: str, max_bytes: int = MAX_FILE_BYTES) -> FileRead:
        if path in self.files:
            content = self.files[path]
            return FileRead(path=path, content=content, bytes_read=len(content))
        return FileRead(path=path, error="not found")

    def stat(self, path: str) -> StatInfo:
        if path in self.stats:
            return self.stats[path]
        if path in self.files:
            return StatInfo(path=path, exists=True, mode=0o100644, uid=0, gid=0, size=len(self.files[path]),
                            is_file=True)
        return StatInfo(path=path, exists=False, error="not found")

    def list_dir(self, path: str, max_entries: int = MAX_DIR_ENTRIES) -> list[DirEntry]:
        if path in self.dirs:
            return self.dirs[path]
        raise TargetError("directory not found")

    def run(self, argv, timeout: float = DEFAULT_CMD_TIMEOUT, max_output: int = MAX_OUTPUT_BYTES) -> CommandResult:
        argv = list(argv)
        assert_allowed(argv)
        self.runs.append(argv)
        key = " ".join(argv)
        if key in self.cmds:
            res = self.cmds[key]
            return res.model_copy() if hasattr(res, "model_copy") else res
        if self.default_cmd is not None:
            return self.default_cmd
        return CommandResult(argv=argv, ok=False, returncode=127, stderr="command not found", error="command not found")


def cmd(argv: str, stdout: str = "", stderr: str = "", rc: int = 0, ok: bool | None = None) -> CommandResult:
    argv_list = argv.split(" ")
    return CommandResult(argv=argv_list, returncode=rc, stdout=stdout, stderr=stderr,
                         ok=(rc == 0) if ok is None else ok)


@pytest.fixture(scope="session")
def rules() -> list[Rule]:
    from securecheck_scanner import load_rules

    return load_rules()


@pytest.fixture(scope="session")
def rule_map(rules) -> dict[str, Rule]:
    return {r.id: r for r in rules}


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: needs PostgreSQL and Redis")
    config.addinivalue_line("markers", "live: needs a running deployment")
