"""Sensitive file permission collector with bounded traversal."""
from __future__ import annotations

import time

from ..targets import BaseTarget, TargetError
from .base import Observation
from .users import SENSITIVE_PATHS, collect_sensitive_stats

DEFAULT_ROOTS = ("/etc", "/usr/local/bin", "/opt")
MAX_DEPTH = 4
MAX_FILES = 3000
TIME_BUDGET_S = 3.0
MAX_FINDINGS_KEPT = 100


def scan_world_writable(target: BaseTarget, roots: tuple[str, ...] = DEFAULT_ROOTS,
                        max_depth: int = MAX_DEPTH, max_files: int = MAX_FILES,
                        time_budget: float = TIME_BUDGET_S) -> dict:
    """Bounded scan for world-writable regular files. Never follows symlinks."""
    start = time.monotonic()
    scanned = 0
    errors = 0
    roots_seen: set[str] = set()
    found: list[dict] = []
    truncated = False
    stack: list[tuple[str, int]] = [(r, 0) for r in roots]

    while stack:
        if time.monotonic() - start > time_budget or scanned >= max_files or len(found) >= MAX_FINDINGS_KEPT:
            truncated = True
            break
        path, depth = stack.pop()
        if path in roots_seen:
            continue
        roots_seen.add(path)
        try:
            entries = target.list_dir(path)
        except TargetError:
            errors += 1
            continue
        for e in entries:
            if e.is_symlink:
                continue
            full = f"{path.rstrip('/')}/{e.name}"
            if e.is_file:
                if scanned >= max_files:
                    truncated = True
                    break
                scanned += 1
                if e.mode & 0o002:
                    found.append({"path": full, "mode": e.mode & 0o7777, "uid": e.uid})
            elif e.is_dir and depth < max_depth:
                stack.append((full, depth + 1))

    return {"findings": found, "scanned": scanned, "errors": errors, "truncated": truncated,
            "roots": list(roots), "elapsed_ms": round((time.monotonic() - start) * 1000, 1)}


def collect_files(target: BaseTarget) -> Observation:
    obs = Observation("files")
    stats = collect_sensitive_stats(target, SENSITIVE_PATHS)
    obs.put("sensitive_stats", stats, "stat of policy paths",
            raw="; ".join(f"{p}: {'mode ' + format(v['mode'], '04o') if v['exists'] else 'missing'}"
                          for p, v in stats.items()))
    scan = scan_world_writable(target)
    raw = (f"scanned={scan['scanned']} world_writable={len(scan['findings'])} "
           f"errors={scan['errors']} truncated={scan['truncated']} elapsed_ms={scan['elapsed_ms']}")
    if scan["scanned"] == 0 and scan["errors"] > 0:
        obs.unavailable("world_writable_scan", "none of the policy roots could be read: " + ", ".join(scan["roots"]),
                        ", ".join(scan["roots"]))
    else:
        obs.put("world_writable_scan", scan, ", ".join(scan["roots"]), raw=raw)
    return obs
