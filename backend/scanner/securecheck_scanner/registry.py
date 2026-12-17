"""Explicit handler registry. YAML only names handlers, never contains code."""
from __future__ import annotations

from typing import Callable, TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from .collectors.base import Observation
    from .models import HandlerResult, Rule

HandlerFn = Callable[["Rule", "Observation", "ScanContext"], "HandlerResult"]

HANDLERS: dict[str, HandlerFn] = {}

#: category -> collector name (resolved lazily to avoid import cycles)
CATEGORY_COLLECTORS: dict[str, str] = {
    "ssh": "ssh.collect_ssh",
    "firewall": "firewall.collect_firewall",
    "users": "users.collect_users",
    "packages": "packages.collect_packages",
    "services": "services.collect_services",
    "files": "files.collect_files",
}


class ScanContext:
    """Read-only context handed to handlers; carries the target description only."""

    def __init__(self, target: object) -> None:
        self.target = target


def register(name: str) -> Callable[[HandlerFn], HandlerFn]:
    if name in HANDLERS:
        raise RuntimeError(f"handler {name!r} registered twice")

    def _wrap(fn: HandlerFn) -> HandlerFn:
        HANDLERS[name] = fn
        return fn

    return _wrap


def get_handler(name: str) -> HandlerFn | None:
    return HANDLERS.get(name)


def load_handler_modules() -> None:
    """Import handler modules so decorators populate HANDLERS."""
    from .handlers import firewall as _fw  # noqa: F401
    from .handlers import files as _files  # noqa: F401
    from .handlers import packages as _pkg  # noqa: F401
    from .handlers import services as _svc  # noqa: F401
    from .handlers import ssh as _ssh  # noqa: F401
    from .handlers import users as _users  # noqa: F401


def load_collectors() -> dict[str, Callable[..., "Observation"]]:
    from .collectors import firewall, files, packages, services, ssh, users

    return {
        "ssh": ssh.collect_ssh,
        "firewall": firewall.collect_firewall,
        "users": users.collect_users,
        "packages": packages.collect_packages,
        "services": services.collect_services,
        "files": files.collect_files,
    }
