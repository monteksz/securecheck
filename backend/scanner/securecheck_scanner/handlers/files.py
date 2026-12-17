"""File permission rule handlers."""
from __future__ import annotations

from ..collectors.base import Observation
from ..models import HandlerResult, Rule
from ..registry import ScanContext, register
from .common import evidence, fact_unavailable, failed, passed, unknown

#: path -> "standard" (no group/other write) or "restricted" (no world access at all)
SENSITIVE_POLICY: dict[str, str] = {
    "/etc/passwd": "standard",
    "/etc/group": "standard",
    "/etc/shadow": "restricted",
    "/etc/gshadow": "restricted",
    "/etc/sudoers": "standard",
    "/etc/ssh/sshd_config": "standard",
}


@register("files_sensitive_permissions")
def files_sensitive_permissions(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("sensitive_stats")
    if not f.ok:
        return fact_unavailable(f, "sensitive file permissions")
    stats = f.value or {}
    existed = []
    bad = []
    for path, kind in SENSITIVE_POLICY.items():
        st = stats.get(path)
        if not st or not st.get("exists"):
            continue
        existed.append(path)
        mode = int(st.get("mode", 0))
        problems = []
        if st.get("uid") != 0:
            problems.append(f"owner uid {st.get('uid')} (expected 0)")
        if mode & 0o022:
            problems.append("group/other writable")
        if kind == "restricted" and mode & 0o007:
            problems.append("world accessible")
        if st.get("is_symlink"):
            problems.append("is a symlink")
        if problems:
            bad.append(f"{path} mode={mode:04o}: {', '.join(problems)}")
    listing = "; ".join(
        f"{p} mode={int(stats[p].get('mode', 0)):04o} uid={stats[p].get('uid')}"
        for p in existed
    ) or "none of the policy paths existed on the target"
    ev = [evidence(f, "Permissions of sensitive system files", listing)]
    if not existed:
        return unknown("none of the policy files were found on the target", ev)
    if bad:
        return failed(f"{len(bad)} sensitive file(s) with unsafe permissions: " + "; ".join(bad), ev)
    return passed(f"{len(existed)} sensitive file(s) have safe permissions and are owned by root", ev)


@register("files_world_writable")
def files_world_writable(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("world_writable_scan")
    if not f.ok:
        return fact_unavailable(f, "world-writable file scan")
    scan = f.value or {}
    found = scan.get("findings", [])
    truncated = scan.get("truncated", False)
    scanned = scan.get("scanned", 0)
    roots = ", ".join(scan.get("roots", []))
    suffix = " (scan truncated at configured bounds)" if truncated else ""
    listing = "; ".join(f"{x['path']} mode={x['mode']:04o}" for x in found[:20])
    ev = [evidence(f, "World-writable regular files in policy paths",
                   (listing or "none") + f" | scanned={scanned} errors={scan.get('errors', 0)} truncated={truncated}")]
    if found:
        return failed(f"{len(found)} world-writable file(s) found in {roots}{suffix}: {listing[:300]}", ev)
    if scanned == 0:
        return unknown(f"no files were scanned under {roots} (permission errors or empty roots)", ev)
    return passed(f"no world-writable regular files found in {roots} ({scanned} files scanned{suffix})", ev)
