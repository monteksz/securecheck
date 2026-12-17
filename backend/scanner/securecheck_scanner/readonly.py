"""Closed allowlist of read-only commands the scanner may execute.

Every argv executed by a Target must pass `assert_allowed(argv)`. The list is
deliberately small: only inspection commands with flags that cannot change
system state. There is no shell, no pipes, no redirection, no editor, no
package manager operation other than read-only listing/simulation.
"""
from __future__ import annotations

import re
from typing import Sequence


class ReadOnlyViolation(RuntimeError):
    """Raised when code attempts a command outside the read-only allowlist."""


_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:\\-]+\.(service|socket|timer|target|mount|path)$")
_ZONE_RE = re.compile(r"^--zone=[A-Za-z0-9_.-]+$")
_DPKG_FMT_RE = re.compile(r"^-f=[A-Za-z0-9${}:._\\ \t\n-]+$")
_RPM_FMT_RE = re.compile(r"^[A-Za-z0-9{}%._\\ \t\n-]+$")

_SYSTEMCTL_SUBCMDS = {
    "list-units",
    "list-unit-files",
    "is-enabled",
    "is-active",
    "show",
    "list-timers",
}
_SYSTEMCTL_FLAGS = {
    "--no-pager",
    "--plain",
    "--no-legend",
    "--all",
    "--value",
    "--quiet",
    "--full",
    "--type=service",
    "--state=running",
    "--state=failed",
    "--state=enabled",
    "--state=active",
    "--state=inactive",
}
_SS_FLAGS = {
    "-t", "-u", "-l", "-n", "-p", "-H", "-x", "-a", "-4", "-6",
    "--tcp", "--udp", "--listening", "--numeric", "--processes", "--no-header",
}
_DNF_TOKENS = {"-q", "--cacheonly", "check-update", "updateinfo", "list", "--security"}


def _all_in(args: Sequence[str], allowed: set[str]) -> bool:
    return all(a in allowed for a in args)


def _systemctl(args: Sequence[str]) -> bool:
    if not args or args[0] not in _SYSTEMCTL_SUBCMDS:
        return False
    sub, rest = args[0], args[1:]
    units = 0
    for a in rest:
        if a in _SYSTEMCTL_FLAGS:
            continue
        if _UNIT_RE.match(a) and sub in {"is-enabled", "is-active", "show"}:
            units += 1
            continue
        return False
    if sub in {"is-enabled", "is-active"} and units != 1:
        return False
    return True


def _firewall_cmd(args: Sequence[str]) -> bool:
    if not args:
        return False
    flags = {"--state", "--list-all", "--list-all-zones", "--get-active-zones", "--get-default-zone",
             "--list-services", "--list-ports", "--get-zones", "--permanent"}
    for a in args:
        if a in flags:
            continue
        if _ZONE_RE.match(a):
            continue
        return False
    return any(a in {"--state", "--list-all", "--list-all-zones", "--get-active-zones",
                     "--get-default-zone", "--list-services", "--list-ports", "--get-zones"} for a in args)


def _nft(args: Sequence[str]) -> bool:
    joined = " ".join(args)
    return joined in {"list ruleset", "list tables", "list table inet filter", "-j list ruleset",
                      "list table ip filter", "-a list ruleset"}


def _dpkg_query(args: Sequence[str]) -> bool:
    if not args:
        return False
    if args[0] not in {"-W", "--show"}:
        return False
    return all(_DPKG_FMT_RE.match(a) for a in args[1:])


def _apt(args: Sequence[str]) -> bool:
    return list(args) in (["list", "--upgradable"], ["list", "--upgradeable"])


def _apt_get(args: Sequence[str]) -> bool:
    # simulation only (-s), no locking
    return list(args) in (
        ["-s", "-o", "Debug::NoLocking=true", "upgrade"],
    )


def _rpm(args: Sequence[str]) -> bool:
    if not args:
        return False
    if args[0] == "-qa":
        if len(args) == 1:
            return True
        return len(args) == 3 and args[1] == "--qf" and bool(_RPM_FMT_RE.match(args[2]))
    return False


def _dnf(args: Sequence[str]) -> bool:
    if not args or not _all_in(args, _DNF_TOKENS):
        return False
    return "check-update" in args or "updateinfo" in args


def _apk(args: Sequence[str]) -> bool:
    return list(args) in (["info", "-v"], ["version", "-l", "<"], ["version"])


def _uname(args: Sequence[str]) -> bool:
    return _all_in(args, {"-a", "-s", "-r", "-m", "-n", "-o", "-v"})


def _ufw(args: Sequence[str]) -> bool:
    return list(args) in (["status"], ["status", "verbose"], ["status", "numbered"], ["show", "listening"])


def _firewalld_state(args: Sequence[str]) -> bool:
    return _firewall_cmd(args)


def _ss(args: Sequence[str]) -> bool:
    if not args:
        return False
    short_ok = set("tulnpHxa46")
    for a in args:
        if a in _SS_FLAGS:
            continue
        if a.startswith("-") and not a.startswith("--") and len(a) > 1 and set(a[1:]) <= short_ok:
            continue
        return False
    return True


def _sshd(args: Sequence[str]) -> bool:
    # -T / -G print the effective configuration and exit (no daemon, no writes)
    return list(args) in (["-T"], ["-G"])


_POLICY = {
    "sshd": _sshd,
    "uname": _uname,
    "systemctl": _systemctl,
    "ss": _ss,
    "ufw": _ufw,
    "firewall-cmd": _firewalld_state,
    "nft": _nft,
    "dpkg-query": _dpkg_query,
    "apt": _apt,
    "apt-get": _apt_get,
    "rpm": _rpm,
    "dnf": _dnf,
    "yum": _dnf,
    "apk": _apk,
}


def allowed_binaries() -> tuple[str, ...]:
    return tuple(sorted(_POLICY))


def is_allowed_command(argv: Sequence[str]) -> bool:
    if not argv:
        return False
    for tok in argv:
        if not isinstance(tok, str) or not tok or "\x00" in tok or "\n" in tok.replace("\\n", ""):
            return False
    binary = argv[0]
    if binary.startswith("/"):
        binary = binary.rsplit("/", 1)[-1]
    checker = _POLICY.get(binary)
    if checker is None:
        return False
    try:
        return bool(checker(list(argv[1:])))
    except Exception:
        return False


def assert_allowed(argv: Sequence[str]) -> None:
    if not is_allowed_command(argv):
        raise ReadOnlyViolation(f"command not in read-only allowlist: {list(argv)!r}")
