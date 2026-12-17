"""Firewall collector: UFW, firewalld, nftables (read-only queries)."""
from __future__ import annotations

import re

from ..targets import BaseTarget, CommandResult
from .base import Observation

_PERM_HINTS = ("permission", "must be root", "need to be root", "operation not permitted", "not permitted",
               "authorization", "access denied")
_NOT_INSTALLED_HINTS = ("not found", "command not found", "no such file")


def _not_installed(res: CommandResult) -> bool:
    if res.returncode == 127 or res.error == "command not found":
        return True
    low = (res.stderr or "").lower()
    return "not found" in low and res.returncode in (126, 127)


def _permission_denied(res: CommandResult) -> bool:
    low = (res.stderr or "").lower() + " " + (res.error or "").lower()
    return any(h in low for h in _PERM_HINTS)


def _cmd_label(res: CommandResult) -> str:
    return " ".join(res.argv)


def _parse_ufw_status(text: str) -> dict:
    info: dict = {"active": None, "default_incoming": None, "default_outgoing": None, "rule_lines": 0}
    for line in text.splitlines():
        s = line.strip()
        low = s.lower()
        if low.startswith("status:"):
            info["active"] = low.split(":", 1)[1].strip() == "active"
        elif low.startswith("default:"):
            m = re.search(r"default:\s*(\w+)\s*\(incoming\)(?:,\s*(\w+)\s*\(outgoing\))?", low)
            if m:
                info["default_incoming"] = m.group(1)
                info["default_outgoing"] = m.group(2)
        elif s.startswith("--") or not s:
            continue
        else:
            if any(k in s.upper() for k in ("ALLOW", "DENY", "REJECT", "LIMIT")):
                info["rule_lines"] += 1
    return info


def _parse_nft_ruleset(text: str) -> dict:
    tables = len(re.findall(r"(?m)^table\s+", text))
    chains = len(re.findall(r"(?m)^\s*chain\s+", text))
    input_policy = None
    # nft prints: chain input { type filter hook input priority filter; policy drop; }
    for m in re.finditer(r"chain\s+input\s*\{(.*?)\}", text, re.S):
        block = m.group(1)
        pm = re.search(r"hook\s+input[^;]*;\s*policy\s+(\w+)\s*;", block)
        if pm:
            input_policy = pm.group(1)
    return {"tables": tables, "chains": chains, "input_policy": input_policy}


def collect_firewall(target: BaseTarget) -> Observation:
    obs = Observation("firewall")
    backends: dict[str, dict] = {}

    # ---- ufw -------------------------------------------------------------
    res = target.run(["ufw", "status", "verbose"])
    if _not_installed(res):
        backends["ufw"] = {"available": False, "state": "not_installed"}
    elif res.ok:
        parsed = _parse_ufw_status(res.stdout)
        state = "active" if parsed["active"] else "inactive"
        backends["ufw"] = {"available": True, "state": state, **parsed, "source": _cmd_label(res)}
        obs.put("ufw_status", state, _cmd_label(res), raw=(res.stdout or "").splitlines()[0] if res.stdout else state)
        if parsed["active"]:
            obs.put("ufw_default_incoming", parsed["default_incoming"], _cmd_label(res),
                    raw=f"Default incoming: {parsed['default_incoming']}")
    elif _permission_denied(res):
        backends["ufw"] = {"available": True, "state": "unavailable", "reason": "permission denied"}
        obs.put("ufw_status", "unavailable:permission", _cmd_label(res),
                raw=(res.stderr or res.error or "permission denied")[:200])
    else:
        backends["ufw"] = {"available": True, "state": "unavailable",
                           "reason": (res.stderr or res.error or f"exit {res.returncode}")[:200]}
        obs.put("ufw_status", "unavailable:error", _cmd_label(res),
                raw=(res.stderr or res.error or f"exit {res.returncode}")[:200])

    # ---- firewalld -------------------------------------------------------
    res = target.run(["firewall-cmd", "--state"])
    if _not_installed(res):
        backends["firewalld"] = {"available": False, "state": "not_installed"}
    elif res.ok or (res.returncode == 252 and "not running" in (res.stdout + res.stderr).lower()):
        running = (res.stdout or "").strip().lower() == "running"
        details: dict = {"available": True, "state": "running" if running else "not_running",
                         "source": _cmd_label(res)}
        if running:
            zr = target.run(["firewall-cmd", "--get-default-zone"])
            if zr.ok:
                details["default_zone"] = zr.stdout.strip()
            lr = target.run(["firewall-cmd", "--list-all"])
            if lr.ok:
                m = re.search(r"(?m)^\s*target:\s*(\S+)", lr.stdout)
                details["target"] = m.group(1) if m else None
                ports = re.search(r"(?m)^\s*ports:\s*(.*)$", lr.stdout)
                services = re.search(r"(?m)^\s*services:\s*(.*)$", lr.stdout)
                details["ports"] = ports.group(1).strip() if ports else ""
                details["services"] = services.group(1).strip() if services else ""
        backends["firewalld"] = details
        obs.put("firewalld_state", details["state"], _cmd_label(res),
                raw=f"firewalld: {details['state']}")
    elif _permission_denied(res):
        backends["firewalld"] = {"available": True, "state": "unavailable", "reason": "permission denied"}
        obs.put("firewalld_state", "unavailable:permission", _cmd_label(res),
                raw=(res.stderr or res.error or "permission denied")[:200])
    else:
        backends["firewalld"] = {"available": True, "state": "unavailable",
                                 "reason": (res.stderr or res.error or f"exit {res.returncode}")[:200]}
        obs.put("firewalld_state", "unavailable:error", _cmd_label(res),
                raw=(res.stderr or res.error or f"exit {res.returncode}")[:200])

    # ---- nftables --------------------------------------------------------
    res = target.run(["nft", "list", "ruleset"])
    if _not_installed(res):
        backends["nftables"] = {"available": False, "state": "not_installed"}
    elif res.ok:
        parsed = _parse_nft_ruleset(res.stdout)
        state = "ruleset_present" if parsed["tables"] > 0 else "empty"
        backends["nftables"] = {"available": True, "state": state, **parsed, "source": _cmd_label(res)}
        obs.put("nft_ruleset", parsed, _cmd_label(res),
                raw=f"tables={parsed['tables']} chains={parsed['chains']} input_policy={parsed['input_policy']}")
    elif _permission_denied(res):
        backends["nftables"] = {"available": True, "state": "unavailable", "reason": "permission denied"}
        obs.put("nft_ruleset", None, _cmd_label(res))
        obs.unavailable("nft_ruleset", "permission denied: nft list ruleset requires CAP_NET_ADMIN", _cmd_label(res))
    else:
        backends["nftables"] = {"available": True, "state": "unavailable",
                                "reason": (res.stderr or res.error or f"exit {res.returncode}")[:200]}
        obs.unavailable("nft_ruleset", backends["nftables"]["reason"], _cmd_label(res))

    # ---- derive ----------------------------------------------------------
    active: list[str] = []
    if backends["ufw"].get("state") == "active":
        active.append("ufw")
    if backends["firewalld"].get("state") == "running":
        active.append("firewalld")
    if backends["nftables"].get("state") == "ruleset_present":
        active.append("nftables")
    primary = active[0] if active else None

    default_incoming: str | None = None
    if primary == "ufw":
        d = backends["ufw"].get("default_incoming")
        default_incoming = {"deny": "deny", "reject": "reject", "allow": "allow"}.get(str(d))
    elif primary == "firewalld":
        target_ = str(backends["firewalld"].get("target") or "").upper()
        if target_ == "ACCEPT":
            default_incoming = "allow"
        elif target_ in ("DROP", "%%REJECT%%", "REJECT"):
            default_incoming = "deny"
        elif target_ == "DEFAULT":
            default_incoming = "reject"  # firewalld default target rejects with icmp-host-prohibited
    elif primary == "nftables":
        pol = backends["nftables"].get("input_policy")
        default_incoming = {"drop": "deny", "reject": "reject", "accept": "allow"}.get(str(pol))

    boot_enabled: str | None = None
    boot_reason: str | None = None
    if primary:
        svc = {"ufw": "ufw", "firewalld": "firewalld", "nftables": "nftables"}[primary]
        res = target.run(["systemctl", "is-enabled", f"{svc}.service"], timeout=8)
        low = ((res.stderr or "") + (res.stdout or "")).lower()
        if res.error or "not been booted" in low or "not found" in low and res.returncode == 127:
            boot_reason = (res.error or res.stderr or "systemctl unavailable").strip()[:160]
        elif res.returncode == 0:
            boot_enabled = "enabled" if res.stdout.strip() in ("enabled", "enabled-runtime") else res.stdout.strip()
        else:
            out = res.stdout.strip().splitlines()
            boot_enabled = out[-1].strip() if out else "disabled"

    available = [n for n, b in backends.items() if b.get("available")]
    unavailable_reason = None
    if not active and not available:
        unavailable_reason = "no supported firewall tool (ufw, firewall-cmd, nft) is available on the target"
    elif not active and any(b.get("state") == "unavailable" for b in backends.values()):
        unavailable_reason = "some firewall tools could not be queried (see backend details)"

    obs.put("backends", backends, "ufw/firewall-cmd/nft", raw=json_summary(backends))
    obs.put("active_backends", active, "firewall collectors", raw=f"active={active or 'none'}")
    obs.put("primary_backend", primary, "firewall collectors", raw=f"primary={primary}")
    source_map = {"ufw": "ufw status verbose", "firewalld": "firewall-cmd --list-all",
                  "nftables": "nft list ruleset"}
    if default_incoming is not None:
        obs.put("default_incoming", default_incoming, source_map.get(primary or "", "firewall collectors"),
                raw=f"default incoming policy: {default_incoming}")
    else:
        obs.unavailable("default_incoming", f"default incoming policy could not be determined"
                        + (f" ({primary} active)" if primary else " (no active firewall)"),
                        f"{primary}" if primary else "firewall collectors")
    if boot_enabled is not None:
        obs.put("boot_enabled", boot_enabled, f"systemctl is-enabled {primary}.service", raw=f"boot: {boot_enabled}")
    else:
        obs.unavailable("boot_enabled", boot_reason or "boot enablement could not be determined", "systemctl")
    if unavailable_reason:
        obs.put("inspection_note", unavailable_reason, "firewall collectors", raw=unavailable_reason)
    return obs


def json_summary(backends: dict) -> str:
    parts = []
    for name, b in backends.items():
        parts.append(f"{name}={b.get('state')}")
    return "; ".join(parts)
