"""Users, groups, shadow state and sudoers collector. Password hashes are never kept."""
from __future__ import annotations

import fnmatch

from ..targets import BaseTarget, TargetError
from .base import Observation

SENSITIVE_PATHS = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers",
                   "/etc/ssh/sshd_config")
MAX_SUDOERS_FILES = 32


def classify_shadow_field(pw: str) -> str:
    """Classify the password field without retaining it."""
    if pw == "":
        return "empty"
    if pw.startswith("!") or pw.startswith("*"):
        return "locked"
    return "set"


def collect_users(target: BaseTarget) -> Observation:
    obs = Observation("users")

    fr = target.read_file("/etc/passwd")
    if fr.ok and fr.content is not None:
        obs.put("passwd_text", fr.content, "/etc/passwd", raw=f"{len(fr.content.splitlines())} line(s) read from /etc/passwd")
    else:
        obs.unavailable("passwd_text", f"cannot read /etc/passwd: {fr.error}", "/etc/passwd")

    fr = target.read_file("/etc/group")
    if fr.ok and fr.content is not None:
        groups: dict[str, list[str]] = {}
        for line in fr.content.splitlines():
            parts = line.split(":")
            if len(parts) >= 4:
                groups[parts[0]] = [m for m in parts[3].split(",") if m]
        obs.put("groups", groups, "/etc/group", raw=f"{len(groups)} group(s) parsed")
    else:
        obs.unavailable("groups", f"cannot read /etc/group: {fr.error}", "/etc/group")

    fr = target.read_file("/etc/shadow")
    if fr.ok and fr.content is not None:
        entries = []
        malformed = 0
        for line in fr.content.splitlines():
            parts = line.split(":")
            if len(parts) < 2 or not parts[0]:
                malformed += 1
                continue
            # parts[1] is the hash: classify and drop immediately.
            entries.append({"name": parts[0], "state": classify_shadow_field(parts[1])})
        obs.put("shadow_entries", entries, "/etc/shadow",
                raw=f"{len(entries)} shadow entr(y/ies) classified; hash fields discarded"
                    + (f", {malformed} malformed line(s)" if malformed else ""))
    else:
        obs.unavailable("shadow_entries", f"cannot read /etc/shadow: {fr.error}", "/etc/shadow")

    # ---- sudoers ---------------------------------------------------------
    scanned: list[dict] = []
    nopasswd: list[dict] = []

    def scan_sudoers_file(path: str) -> None:
        if len(scanned) >= MAX_SUDOERS_FILES:
            return
        r = target.read_file(path, 65536)
        if not r.ok or r.content is None:
            scanned.append({"path": path, "readable": False, "error": r.error})
            return
        scanned.append({"path": path, "readable": True, "lines": len(r.content.splitlines())})
        for i, line in enumerate(r.content.splitlines(), start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "NOPASSWD" in s.upper():
                nopasswd.append({"file": path, "line_no": i, "line": s[:240]})

    scan_sudoers_file("/etc/sudoers")
    try:
        entries = target.list_dir("/etc/sudoers.d")
        for e in sorted(entries, key=lambda x: x.name)[:MAX_SUDOERS_FILES]:
            if e.is_file and not e.is_symlink and not e.name.endswith("~") and "." not in e.name:
                scan_sudoers_file(f"/etc/sudoers.d/{e.name}")
    except TargetError:
        pass

    if any(s["readable"] for s in scanned):
        obs.put("sudoers_nopasswd", nopasswd, "/etc/sudoers[,d]", raw=f"{len(nopasswd)} NOPASSWD line(s)")
        obs.put("sudoers_scanned", scanned, "/etc/sudoers", raw=f"{len(scanned)} file(s) scanned")
    else:
        errs = "; ".join(f"{s['path']}: {s.get('error')}" for s in scanned)
        obs.unavailable("sudoers_nopasswd", f"sudoers is not readable: {errs[:200]}", "/etc/sudoers")
        obs.put("sudoers_scanned", scanned, "/etc/sudoers", raw="no readable sudoers file")

    return obs


def collect_sensitive_stats(target: BaseTarget, paths: tuple[str, ...] = SENSITIVE_PATHS) -> dict:
    stats = {}
    for p in paths:
        st = target.stat(p)
        stats[p] = {"exists": st.exists, "mode": st.mode & 0o7777, "uid": st.uid, "gid": st.gid,
                    "is_symlink": st.is_symlink, "is_dir": st.is_dir, "error": st.error}
    return stats
