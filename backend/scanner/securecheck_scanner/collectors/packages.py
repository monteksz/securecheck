"""Package inventory and available-update collector (Debian/Ubuntu, RPM, Alpine).

Distinguishes security updates (source repository contains '-security' for apt,
`dnf updateinfo list --security --cacheonly` for RPM) from general updates and
from unknown status. Never claims an outdated package is a vulnerability.
"""
from __future__ import annotations

import re

from ..targets import BaseTarget, CommandResult
from .base import Observation

_SUPPORTED_DPKG = {"ubuntu", "debian", "linuxmint", "pop", "raspbian"}
_SUPPORTED_RPM = {"rhel", "centos", "fedora", "rocky", "almalinux", "oracle", "ol"}
_UPDATE_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.+:-]+)/(?P<source>[A-Za-z0-9_.-]+)\s+(?P<version>\S+)")


def parse_os_release(text: str) -> dict:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _not_installed(res: CommandResult) -> bool:
    return res.returncode == 127 or res.error == "command not found"


def _parse_apt_upgradable(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("Listing", "WARNING", "NOTE")):
            continue
        m = _UPDATE_LINE.match(s)
        if not m:
            continue
        out.append({"name": m.group("name"), "source": m.group("source"), "version": m.group("version")})
    return out


def _parse_dnf_check_update(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.lower().startswith(("last metadata", "updating", "metadata", "security:", "obsoleting")):
            continue
        parts = s.split()
        if len(parts) < 3:
            continue
        name = parts[0].rsplit(".", 1)[0] if "." in parts[0] else parts[0]
        out.append({"name": name, "source": parts[-1], "version": parts[1]})
    return out


def _parse_dnf_security(text: str) -> list[str]:
    names: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or "/Sec." not in s and "Security" not in s and "security" not in s:
            continue
        parts = s.split()
        if len(parts) < 3:
            continue
        pkg = parts[2]
        m = re.match(r"^(.+?)-\d", pkg)
        name = m.group(1) if m else pkg
        if name not in names:
            names.append(name)
    return names


def collect_packages(target: BaseTarget) -> Observation:
    obs = Observation("packages")

    fr = target.read_file("/etc/os-release")
    if fr.ok and fr.content:
        osr = parse_os_release(fr.content)
        obs.put("os_release", osr, "/etc/os-release",
                raw=f"{osr.get('PRETTY_NAME', osr.get('ID', 'unknown'))}")
    else:
        obs.unavailable("os_release", f"cannot read /etc/os-release: {fr.error}", "/etc/os-release")
        osr = {}
    os_id = (osr.get("ID") or "").lower()
    id_like = (osr.get("ID_LIKE") or "").lower().split()

    # ---- detect package manager -----------------------------------------
    manager: str | None = None
    probe = target.run(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Status}\\n"], timeout=20)
    if not _not_installed(probe):
        manager = "dpkg"
        if probe.ok:
            installed = [ln for ln in probe.stdout.splitlines() if "install ok installed" in ln]
            obs.put("inventory_count", len(installed), "dpkg-query -W",
                    raw=f"{len(installed)} installed packages reported by dpkg-query")
        else:
            obs.unavailable("inventory_count", (probe.stderr or probe.error or "dpkg-query failed").strip()[:200],
                            "dpkg-query -W")
    if manager is None:
        probe = target.run(["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\\n"], timeout=20)
        if not _not_installed(probe):
            manager = "rpm"
            if probe.ok:
                lines = [ln for ln in probe.stdout.splitlines() if ln.strip()]
                obs.put("inventory_count", len(lines), "rpm -qa",
                        raw=f"{len(lines)} installed packages reported by rpm -qa")
            else:
                obs.unavailable("inventory_count", (probe.stderr or probe.error or "rpm failed").strip()[:200], "rpm -qa")
    if manager is None:
        probe = target.run(["apk", "info", "-v"], timeout=20)
        if not _not_installed(probe):
            manager = "apk"
            if probe.ok:
                lines = [ln for ln in probe.stdout.splitlines() if ln.strip()]
                obs.put("inventory_count", len(lines), "apk info -v",
                        raw=f"{len(lines)} installed packages reported by apk info -v")
            else:
                obs.unavailable("inventory_count", (probe.stderr or probe.error or "apk failed").strip()[:200],
                                "apk info -v")
    if manager is None:
        obs.unavailable("inventory_count", "no supported package manager (dpkg, rpm, apk) found", "")
    obs.put("package_manager", manager or "none", "package manager detection", raw=f"manager={manager}")

    supported = (manager == "dpkg" and (os_id in _SUPPORTED_DPKG or any(x in _SUPPORTED_DPKG for x in id_like))) or \
                (manager == "rpm" and (os_id in _SUPPORTED_RPM or any(x in _SUPPORTED_RPM for x in id_like))) or \
                (manager == "apk" and os_id == "alpine")
    obs.put("manager_supported", supported, "distribution baseline",
            raw=f"os={os_id or 'unknown'} manager={manager or 'none'} supported={supported}")

    # ---- available updates ----------------------------------------------
    if manager == "dpkg":
        res = target.run(["apt", "list", "--upgradable"], timeout=45)
        if res.ok:
            lines = _parse_apt_upgradable(res.stdout)
            security = [u["name"] for u in lines if "security" in u["source"].lower()]
            obs.put("updates", {"total": len(lines), "security": security, "security_reason": None,
                                "samples": lines[:50]}, "apt list --upgradable",
                    raw=f"{len(lines)} upgradable package(s), {len(security)} from security repositories")
        else:
            obs.unavailable("updates", (res.stderr or res.error or f"apt exited {res.returncode}").strip()[:200],
                            "apt list --upgradable")
    elif manager == "rpm":
        dnf = "dnf" if not _not_installed(target.run(["dnf", "-q", "check-update", "--cacheonly"], timeout=45)) else "yum"
        res = target.run([dnf, "-q", "check-update", "--cacheonly"], timeout=45)
        if res.returncode in (0, 100):
            lines = _parse_dnf_check_update(res.stdout)
            sec_res = target.run([dnf, "-q", "updateinfo", "list", "--security", "--cacheonly"], timeout=45)
            if sec_res.ok:
                security = _parse_dnf_security(sec_res.stdout)
                sec_reason = None
            else:
                security = None
                sec_reason = (sec_res.stderr or sec_res.error or f"{dnf} updateinfo exited {sec_res.returncode}").strip()[:200]
            obs.put("updates", {"total": len(lines), "security": security, "security_reason": sec_reason,
                                "samples": lines[:50]}, f"{dnf} -q check-update --cacheonly",
                    raw=f"{len(lines)} available update(s); security classification "
                        f"{'available' if security is not None else 'unavailable'}")
        elif res.returncode == 1 and ("cacheonly" in (res.stderr or "").lower() or "cache" in (res.stderr or "").lower()):
            obs.unavailable("updates", f"{dnf} metadata cache is not available (--cacheonly used to avoid modifying the host): "
                            + (res.stderr or "").strip()[:120], f"{dnf} check-update --cacheonly")
        elif _not_installed(res):
            obs.unavailable("updates", "dnf/yum not available", "dnf")
        else:
            obs.unavailable("updates", (res.stderr or res.error or f"{dnf} exited {res.returncode}").strip()[:200],
                            f"{dnf} check-update --cacheonly")
    elif manager == "apk":
        res = target.run(["apk", "version", "-l", "<"], timeout=30)
        if res.ok:
            lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
            obs.put("updates", {"total": len(lines), "security": None,
                                "security_reason": "Alpine does not label updates as security updates in apk output",
                                "samples": [{"name": ln.split()[0], "source": "apk", "version": ""} for ln in lines[:50]]},
                    "apk version -l <", raw=f"{len(lines)} available update(s); security classification unavailable")
        else:
            obs.unavailable("updates", "apk version check failed: " + (res.stderr or res.error or str(res.returncode)).strip()[:160],
                            "apk version -l <")
    else:
        obs.unavailable("updates", "no supported package manager available to check updates", "")
    return obs
