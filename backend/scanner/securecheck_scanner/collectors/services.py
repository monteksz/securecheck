"""systemd service collector (running, failed, enabled inventory)."""
from __future__ import annotations

from ..targets import BaseTarget, CommandResult
from .base import Observation

LEGACY_SERVICES = ("telnet", "telnetd", "telnet.socket", "rsh", "rsh.socket", "rlogin", "rlogin.socket",
                   "vsftpd", "proftpd", "pure-ftpd", "tftp", "tftpd", "tftp.socket", "xinetd")

_LIST_UNITS_FLAGS = ("--no-pager", "--plain", "--no-legend")


def _parse_units(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        parts = s.split()
        # systemctl prefixes failed units with a bullet marker
        tok = parts[1] if parts[0] in ("●", "×", "*") and len(parts) > 1 else parts[0]
        if not tok.endswith(".service"):
            continue
        out.append(tok[: -len(".service")])
    return out


def _systemd_failure(res: CommandResult) -> str | None:
    """Return a reason if systemd is unavailable, else None."""
    text = ((res.stderr or "") + "\n" + (res.stdout or "")).lower()
    if res.error == "command not found" or res.returncode == 127:
        return "systemctl not found"
    for hint in ("not been booted with systemd", "is not running in this container",
                 "failed to connect to bus", "systemd is not running"):
        if hint in text:
            return "systemd is not running on this target (container or non-systemd init)"
    if "not found" in text and res.returncode not in (0, None):
        return "systemctl not found"
    if res.returncode not in (0, None):
        return (res.stderr or res.error or f"systemctl exited {res.returncode}").strip()[:200]
    return None


def collect_services(target: BaseTarget) -> Observation:
    obs = Observation("services")

    running_res = target.run(["systemctl", "list-units", "--type=service", "--state=running",
                              "--no-pager", "--plain", "--no-legend"], timeout=15)
    failure = _systemd_failure(running_res)
    if failure is None:
        running = _parse_units(running_res.stdout)
        if not running:
            failure = "systemctl returned no parseable unit lines"
            # an empty, successful list is possible in theory but not evidence of systemd running
    if failure is not None:
        for key in ("running_services", "failed_services", "enabled_services", "unit_files",
                    "auditd_state", "legacy_active"):
            obs.unavailable(key, failure, "systemctl")
        obs.put("systemd_available", False, "systemctl list-units", raw=failure)
        return obs

    running = _parse_units(running_res.stdout)
    failed_res = target.run(["systemctl", "list-units", "--type=service", "--state=failed",
                             "--no-pager", "--plain", "--no-legend"], timeout=15)
    unit_files_res = target.run(["systemctl", "list-unit-files", "--type=service", "--no-pager",
                                 "--no-legend", "--all"], timeout=15)

    failed = _parse_units(failed_res.stdout) if failed_res.ok else []
    enabled: list[str] = []
    all_units: set[str] = set()
    if unit_files_res.ok:
        for line in unit_files_res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            name = parts[0]
            if name.endswith(".service"):
                name = name[: -len(".service")]
            all_units.add(name)
            if parts[1] in ("enabled", "enabled-runtime"):
                enabled.append(name)
    else:
        obs.unavailable("enabled_services", "systemctl list-unit-files failed: " + (unit_files_res.stderr or "").strip()[:160],
                        "systemctl list-unit-files")

    obs.put("systemd_available", True, "systemctl", raw="systemd is running")
    obs.put("running_services", running, "systemctl list-units --state=running",
            raw=f"{len(running)} running service(s)")
    if failed_res.ok:
        obs.put("failed_services", failed, "systemctl list-units --state=failed",
                raw=f"{len(failed)} failed service(s)")
    else:
        obs.unavailable("failed_services", "systemctl list-units --state=failed failed", "systemctl")
    if unit_files_res.ok:
        obs.put("unit_files", sorted(all_units), "systemctl list-unit-files",
                raw=f"{len(all_units)} unit file(s)")

    running_lower = {r.lower() for r in running}
    legacy = sorted(name for name in LEGACY_SERVICES if name in running_lower)
    obs.put("legacy_active", legacy, "systemctl list-units --state=running",
            raw=f"legacy services active: {legacy or 'none'}")

    if "auditd" in running_lower:
        state = "active"
    elif "auditd" in all_units:
        state = "installed_inactive"
    elif unit_files_res.ok:
        state = "not_installed"
    else:
        state = None
    if state == "active":
        obs.put("auditd_state", "active", "systemctl", raw="auditd.service is running")
    elif state == "installed_inactive":
        obs.put("auditd_state", "installed_inactive", "systemctl", raw="auditd.service is installed but not running")
    elif state == "not_installed":
        obs.put("auditd_state", "not_installed", "systemctl list-unit-files", raw="auditd.service is not installed")
    else:
        obs.unavailable("auditd_state", "auditd unit state could not be determined", "systemctl")
    return obs
