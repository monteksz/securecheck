"""SSRF-aware validation for remote target hosts.

Policy:
- input must be an IP literal or a DNS hostname (no scheme, path, userinfo, whitespace, shell chars)
- link-local (169.254.0.0/16, fe80::/10), multicast, reserved and unspecified addresses are rejected
- loopback is rejected unless SECURECHECK_ALLOW_LOOPBACK_TARGETS=true (testbeds only)
- RFC1918 / ULA private ranges are allowed (auditing internal servers is the product), unless
  SECURECHECK_BLOCK_PRIVATE_TARGETS=true
- DNS names are resolved and every returned address is checked; resolution is repeated at
  connect time (probe/auth) so a rebinding answer cannot slip through
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from ..core.config import Settings

_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_FORBIDDEN_CHARS = set(" \t\r\n/\\@?#\"'`;$|&<>()[]{}%^!*")


class TargetValidationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def normalize_host(host: str) -> str:
    if not isinstance(host, str):
        raise TargetValidationError("invalid_hostname", "hostname must be a string")
    h = host.strip().lower().rstrip(".")
    if not h or len(h) > 253:
        raise TargetValidationError("invalid_hostname", "hostname must be 1-253 characters")
    if any(c in _FORBIDDEN_CHARS for c in h):
        raise TargetValidationError("invalid_hostname",
                                    "hostname must be a plain IP address or DNS name (no scheme, path, userinfo or shell characters)")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    labels = h.split(".")
    if not all(_LABEL_RE.match(lbl) for lbl in labels):
        raise TargetValidationError("invalid_hostname", "hostname is not a valid DNS name or IP address")
    return h


def _check_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, settings: "Settings") -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_link_local:
        raise TargetValidationError("target_not_allowed", "link-local / metadata addresses are not permitted targets")
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise TargetValidationError("target_not_allowed", "this address range is not a permitted target")
    if ip.is_loopback and not settings.allow_loopback_targets:
        raise TargetValidationError("loopback_not_allowed",
                                    "loopback targets are disabled (set SECURECHECK_ALLOW_LOOPBACK_TARGETS=true for testbeds)")
    if ip.is_private and not ip.is_loopback and settings.block_private_targets:
        raise TargetValidationError("private_target_not_allowed", "private network targets are disabled by policy")


def resolve_and_validate(host: str, port: int, settings: "Settings") -> list[str]:
    normalized = normalize_host(host)
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        ip = None
    if ip is not None:
        _check_ip(ip, settings)
        return [str(ip)]
    try:
        infos = socket.getaddrinfo(normalized, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetValidationError("dns_failed", f"hostname could not be resolved: {exc.strerror or exc}") from exc
    addrs: list[str] = []
    for info in infos:
        addr = str(info[4][0]).split("%")[0]
        if addr not in addrs:
            addrs.append(addr)
    if not addrs:
        raise TargetValidationError("dns_failed", "hostname did not resolve to any address")
    for addr in addrs:
        _check_ip(ipaddress.ip_address(addr), settings)
    return addrs


async def validate_target_async(host: str, port: int, settings: "Settings") -> list[str]:
    return await asyncio.to_thread(resolve_and_validate, host, port, settings)
