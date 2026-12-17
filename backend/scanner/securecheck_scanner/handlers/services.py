"""Service rule handlers."""
from __future__ import annotations

from ..collectors.base import Observation
from ..models import HandlerResult, Rule
from ..registry import ScanContext, register
from .common import evidence, fact_unavailable, failed, not_applicable, passed, unknown


def _no_systemd(obs: Observation) -> HandlerResult:
    f = obs.fact("systemd_available")
    reason = f.raw or f.value or "systemd unavailable"
    return not_applicable(f"systemd is not running on the target: {reason}", [evidence(f, "systemd availability")])


@register("svc_no_failed_units")
def svc_no_failed_units(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    af = obs.fact("systemd_available")
    if not af.ok:
        return fact_unavailable(af, "systemd availability")
    if af.value is False:
        return _no_systemd(obs)
    f = obs.fact("failed_services")
    if not f.ok:
        return fact_unavailable(f, "failed systemd services")
    failed_units = f.value or []
    ev = [evidence(f, "Failed systemd services", ", ".join(failed_units) or "none")]
    if failed_units:
        return failed(f"{len(failed_units)} failed service(s): {', '.join(failed_units[:15])}", ev)
    return passed("no failed systemd services", ev)


@register("svc_inventory_readable")
def svc_inventory_readable(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    af = obs.fact("systemd_available")
    if not af.ok:
        return fact_unavailable(af, "systemd availability")
    if af.value is False:
        return _no_systemd(obs)
    f = obs.fact("running_services")
    if not f.ok:
        return fact_unavailable(f, "running service inventory")
    running = f.value or []
    ev = [evidence(f, "Running systemd services", f"{len(running)} running service(s)")]
    if running:
        return passed(f"{len(running)} running service(s) enumerated", ev)
    return unknown("systemctl returned no running services", ev)


@register("svc_no_legacy_services")
def svc_no_legacy_services(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    af = obs.fact("systemd_available")
    if not af.ok:
        return fact_unavailable(af, "systemd availability")
    if af.value is False:
        return _no_systemd(obs)
    f = obs.fact("legacy_active")
    if not f.ok:
        return fact_unavailable(f, "legacy service state")
    active = f.value or []
    ev = [evidence(f, "Legacy/cleartext services active", ", ".join(active) or "none")]
    if active:
        return failed(f"legacy or cleartext service(s) active: {', '.join(active)}", ev)
    return passed("none of the known legacy services (telnet, rsh, rlogin, ftp, tftp, xinetd) are active", ev)


@register("svc_auditd_active")
def svc_auditd_active(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    af = obs.fact("systemd_available")
    if not af.ok:
        return fact_unavailable(af, "systemd availability")
    if af.value is False:
        return _no_systemd(obs)
    f = obs.fact("auditd_state")
    if not f.ok:
        return fact_unavailable(f, "auditd state")
    ev = [evidence(f, "auditd.service state")]
    state = f.value
    if state == "active":
        return passed("auditd.service is running", ev)
    if state == "installed_inactive":
        return failed("auditd.service is installed but not running", ev)
    if state == "not_installed":
        return failed("auditd.service is not installed", ev)
    return unknown(f"auditd state {state!r} not recognized", ev)
