"""SSH configuration collector.

Order of preference for the effective configuration:
  1. `sshd -T` (effective config as sshd resolves it, incl. Match defaults)
  2. `sshd -G` (OpenSSH >= 9.8: parse config without loading host keys)
  3. Parse /etc/ssh/sshd_config + Include globs (global scope only, OpenSSH defaults)
"""
from __future__ import annotations

import fnmatch
import re

from ..targets import BaseTarget, TargetError
from .base import Observation

SSHD_CONFIG = "/etc/ssh/sshd_config"

#: keyword -> (fact name, value kind)
KEYWORDS: dict[str, tuple[str, str]] = {
    "permitrootlogin": ("permit_root_login", "str"),
    "passwordauthentication": ("password_authentication", "bool"),
    "pubkeyauthentication": ("pubkey_authentication", "bool"),
    "permitemptypasswords": ("permit_empty_passwords", "bool"),
    "x11forwarding": ("x11_forwarding", "bool"),
    "maxauthtries": ("max_auth_tries", "int"),
    "logingracetime": ("login_grace_time", "seconds"),
    "permituserenvironment": ("permit_user_environment", "bool"),
    "protocol": ("protocol", "str"),
}

#: OpenSSH upstream defaults (sshd_config(5)); compiled-in defaults do not vary
#: across mainstream Linux distributions for these keywords.
DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "pubkeyauthentication": "yes",
    "permitemptypasswords": "no",
    "x11forwarding": "no",
    "maxauthtries": "6",
    "logingracetime": "120",
    "permituserenvironment": "no",
    "protocol": "2",
}

MAX_INCLUDE_FILES = 24
_DURATION_RE = re.compile(r"^(\d+)\s*([smhd]?)$")


def _strip_comment(line: str) -> str:
    out = []
    quoted = False
    for ch in line:
        if ch == '"':
            quoted = not quoted
        if ch == "#" and not quoted:
            break
        out.append(ch)
    return "".join(out)


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _parse_seconds(v: str) -> int | None:
    m = _DURATION_RE.match(str(v).strip())
    if not m:
        return None
    n = int(m.group(1))
    unit = m.group(2) or "s"
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def _normalize(key: str, raw: str, kind: str):
    v = str(raw).strip()
    if kind == "bool":
        lv = v.lower()
        if lv in ("yes", "no"):
            return lv == "yes"
        return v
    if kind == "int":
        try:
            return int(v)
        except ValueError:
            return v
    if kind == "seconds":
        return _parse_seconds(v) if _parse_seconds(v) is not None else v
    return v.lower() if key in ("permitrootlogin", "protocol") else v


def _expand_include(target: BaseTarget, pattern: str, base_dir: str) -> list[str]:
    pat = pattern if pattern.startswith("/") else f"{base_dir.rstrip('/')}/{pattern}"
    if not any(c in pat for c in "*?["):
        return [pat]
    d = pat.rsplit("/", 1)[0] or "/"
    name_pat = pat.rsplit("/", 1)[-1]
    try:
        entries = target.list_dir(d)
    except TargetError:
        return []
    return sorted(f"{d}/{e.name}" for e in entries if fnmatch.fnmatch(e.name, name_pat))[:MAX_INCLUDE_FILES]


def _try_effective(target: BaseTarget) -> tuple[dict[str, str] | None, str, str]:
    """Return (values, mode, error). values maps lowercase keyword -> raw value."""
    errors: list[str] = []
    for argv in (["sshd", "-T"], ["sshd", "-G"]):
        res = target.run(argv, timeout=10)
        if res.ok and res.stdout.strip():
            values: dict[str, str] = {}
            for line in res.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].lower() in KEYWORDS and parts[0].lower() not in values:
                    values[parts[0].lower()] = parts[1].strip()
            return values, " ".join(argv), ""
        if res.error:
            errors.append(f"{' '.join(argv)}: {res.error}")
        elif res.returncode not in (0, None):
            err = (res.stderr or "").strip().splitlines()
            errors.append(f"{' '.join(argv)}: {err[-1][:160] if err else f'exit {res.returncode}'}")
    return None, "", "; ".join(errors)


def _parse_config_files(target: BaseTarget) -> tuple[dict[str, tuple[str, str]], bool, list[str], str]:
    """Parse sshd_config + Includes. Returns (values, match_present, files, error)."""
    values: dict[str, tuple[str, str]] = {}
    files: list[str] = []
    match_present = False
    first_error = ""

    def read_one(path: str, depth: int) -> None:
        nonlocal match_present, first_error
        if len(files) >= MAX_INCLUDE_FILES or path in files:
            return
        files.append(path)
        fr = target.read_file(path, 262144)
        if not fr.ok:
            if not first_error:
                first_error = f"{path}: {fr.error}"
            return
        base = path.rsplit("/", 1)[0]
        for line in (fr.content or "").splitlines():
            s = _strip_comment(line).strip()
            if not s:
                continue
            parts = s.split(None, 1)
            key = parts[0].lower()
            val = parts[1].strip() if len(parts) > 1 else ""
            if key == "match":
                match_present = True
                return  # remaining lines in this file are conditional
            if key == "include" and depth < 2:
                for pat in val.split():
                    for inc in _expand_include(target, pat, base):
                        read_one(inc, depth + 1)
                continue
            if key in KEYWORDS and key not in values:
                values[key] = (_unquote(val), path)

    read_one(SSHD_CONFIG, 0)
    return values, match_present, files, first_error


def collect_ssh(target: BaseTarget) -> Observation:
    obs = Observation("ssh")
    values, mode, eff_error = _try_effective(target)
    match_present = False
    config_files: list[str] = []
    if values is not None:
        obs.note(f"Effective configuration read with `{mode}`.")
    else:
        parsed, match_present, config_files, parse_error = _parse_config_files(target)
        if not config_files or (parse_error and not parsed):
            for _, (fact_name, _k) in KEYWORDS.items():
                obs.unavailable(fact_name, f"cannot read {SSHD_CONFIG}: {parse_error or 'not found'}", SSHD_CONFIG)
            obs.unavailable("sshd_config_stat", parse_error or "not found", SSHD_CONFIG)
            obs.unavailable("host_key_stats", "sshd configuration unavailable", "/etc/ssh")
            obs.put("effective_mode", "parsed", "file")
            obs.put("match_blocks", False, SSHD_CONFIG)
            return obs
        mode = "parsed"
        obs.note(
            "Effective configuration could not be resolved by sshd"
            + (f" ({eff_error})" if eff_error else "")
            + "; values come from a parsed view of /etc/ssh/sshd_config and OpenSSH defaults."
        )
        for key, (fact_name, kind) in KEYWORDS.items():
            if key in parsed:
                raw, src = parsed[key]
                obs.put(fact_name, _normalize(key, raw, kind), src, raw=f"{key} {raw}")
            elif match_present and key not in ("protocol",):
                obs.unavailable(
                    fact_name,
                    "setting not present in the global scope and a Match block exists; effective value could not be resolved",
                    SSHD_CONFIG,
                )
            else:
                default = DEFAULTS[key]
                obs.put(fact_name, _normalize(key, default, kind), "OpenSSH default",
                        raw=f"default {default} (not set in parsed configuration)")

    if values is not None:
        for key, (fact_name, kind) in KEYWORDS.items():
            if key in values:
                raw = values[key]
                obs.put(fact_name, _normalize(key, raw, kind), mode, raw=f"{key} {raw}")
            elif key == "protocol":
                obs.put(fact_name, "2", f"{mode} (default)", raw="protocol 2 (sshd no longer supports protocol 1)")
            else:
                default = DEFAULTS[key]
                obs.put(fact_name, _normalize(key, default, kind), f"{mode} (default)",
                        raw=f"{key} {default} (sshd default)")
        obs.put("match_blocks", "", mode)

    obs.put("effective_mode", mode, "sshd" if mode != "parsed" else SSHD_CONFIG)
    if mode == "parsed":
        obs.put("match_blocks", match_present, SSHD_CONFIG)
    obs.put("config_files", config_files, SSHD_CONFIG)

    st = target.stat(SSHD_CONFIG)
    if st.error and not st.exists:
        obs.put("sshd_config_stat", {"path": SSHD_CONFIG, "exists": False, "error": st.error}, SSHD_CONFIG)
    elif st.exists:
        obs.put("sshd_config_stat", {"path": SSHD_CONFIG, "exists": True, "mode": st.mode & 0o7777, "uid": st.uid,
                                     "gid": st.gid, "is_symlink": st.is_symlink, "error": st.error}, SSHD_CONFIG)
    else:
        obs.unavailable("sshd_config_stat", st.error or "stat failed", SSHD_CONFIG)

    try:
        entries = target.list_dir("/etc/ssh")
    except TargetError as exc:
        obs.unavailable("host_key_stats", f"cannot list /etc/ssh: {exc}", "/etc/ssh")
        return obs
    keys = []
    for e in entries:
        if fnmatch.fnmatch(e.name, "ssh_host_*_key") and e.is_file and not e.is_symlink:
            keys.append({"path": f"/etc/ssh/{e.name}", "mode": e.mode & 0o7777, "uid": e.uid, "gid": e.gid})
    obs.put("host_key_stats", keys, "/etc/ssh", raw=f"{len(keys)} host private key file(s)")
    return obs
