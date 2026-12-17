"""Package rule handlers. Never labels a general update as a vulnerability."""
from __future__ import annotations

from ..collectors.base import Observation
from ..models import HandlerResult, Rule
from ..registry import ScanContext, register
from .common import evidence, fact_unavailable, failed, not_applicable, passed, unknown


@register("pkg_supported_distribution")
def pkg_supported_distribution(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    osf = obs.fact("os_release")
    mf = obs.fact("package_manager")
    if not osf.ok:
        return fact_unavailable(osf, "distribution identification")
    osr = osf.value or {}
    pretty = osr.get("PRETTY_NAME") or f"{osr.get('ID', 'unknown')} {osr.get('VERSION_ID', '')}".strip()
    ev = [evidence(osf, "Distribution identification from /etc/os-release", pretty)]
    supported = obs.fact("manager_supported")
    if not mf.ok or not supported.ok:
        return unknown(f"{pretty}: package manager could not be determined", ev)
    if supported.value:
        return passed(f"{pretty} with package manager {mf.value}", ev)
    return unknown(f"{pretty} with package manager {mf.value or 'none'} is outside the supported package baseline "
                  f"(Debian/Ubuntu, RHEL/Fedora family, Alpine)", ev)


@register("pkg_security_updates")
def pkg_security_updates(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    mf = obs.fact("package_manager")
    if mf.ok and mf.value in (None, "none"):
        return not_applicable("no supported package manager available", [evidence(mf, "Package manager")])
    f = obs.fact("updates")
    if not f.ok:
        return fact_unavailable(f, "available update status")
    data = f.value or {}
    security = data.get("security")
    ev = [evidence(f, "Available updates", f"total available: {data.get('total')}; "
                   f"security: {', '.join(security[:20]) if security else ('none' if security == [] else 'not classified')}")]
    if security is None:
        return unknown("security update classification unavailable: "
                       + (data.get("security_reason") or "package manager does not classify security updates"), ev)
    if len(security) == 0:
        return passed(f"no security updates pending ({data.get('total', 0)} general update(s) available)", ev)
    return failed(f"{len(security)} security update(s) pending: {', '.join(security[:15])}", ev)


@register("pkg_inventory_readable")
def pkg_inventory_readable(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("inventory_count")
    if not f.ok:
        return fact_unavailable(f, "package inventory")
    n = f.value
    ev = [evidence(f, "Installed package count")]
    if isinstance(n, int) and n > 0:
        return passed(f"{n} installed package(s) reported", ev)
    return unknown(f"package manager reported {n} installed packages", ev)
