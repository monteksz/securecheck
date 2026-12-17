"""Firewall rule handlers."""
from __future__ import annotations

from ..collectors.base import Observation
from ..models import HandlerResult, Rule
from ..registry import ScanContext, register
from .common import evidence, fact_unavailable, failed, not_applicable, passed, unknown


def _summary(backends: dict) -> str:
    return "; ".join(f"{name}={b.get('state')}" for name, b in backends.items())


@register("firewall_active")
def firewall_active(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("active_backends")
    bf = obs.fact("backends")
    if not bf.ok:
        return fact_unavailable(bf, "firewall state")
    backends = bf.value or {}
    active = f.value or []
    ev = [evidence(bf, "Firewall backend states", _summary(backends))]
    if active:
        return passed(f"active firewall: {', '.join(active)}", ev)
    inspected_inactive = any(b.get("state") in ("inactive", "not_running", "empty") for b in backends.values())
    note = obs.fact("inspection_note")
    if inspected_inactive:
        return failed(f"no active firewall detected ({_summary(backends)})", ev)
    reason = note.value if note.ok else "no supported firewall backend is available"
    return unknown(f"no supported firewall could be inspected: {reason} [{_summary(backends)}]", ev)


@register("firewall_default_deny")
def firewall_default_deny(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    pf = obs.fact("primary_backend")
    if pf.unavailable:
        return fact_unavailable(pf, "active firewall backend")
    primary = pf.value
    if not primary:
        return not_applicable("no active firewall; default inbound policy has no effect",
                              [evidence(pf, "Primary firewall backend", pf.raw or "primary=none")])
    f = obs.fact("default_incoming")
    if not f.ok:
        return fact_unavailable(f, "default inbound policy")
    ev = [evidence(f, f"Default inbound policy reported by {primary}")]
    if f.value in ("deny", "reject"):
        return passed(f"{primary} default inbound policy: {f.value}", ev)
    if f.value == "allow":
        return failed(f"{primary} default inbound policy is allow — unsolicited inbound traffic is accepted", ev)
    return unknown(f"unrecognized default policy {f.value!r}", ev)


@register("firewall_boot_enabled")
def firewall_boot_enabled(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    pf = obs.fact("primary_backend")
    if pf.unavailable:
        return fact_unavailable(pf, "active firewall backend")
    primary = pf.value
    if not primary:
        return not_applicable("no active firewall", [evidence(pf, "Primary firewall backend", pf.raw or "primary=none")])
    f = obs.fact("boot_enabled")
    if not f.ok:
        return fact_unavailable(f, "firewall boot enablement")
    ev = [evidence(f, f"{primary} boot enablement")]
    if str(f.value) in ("enabled", "enabled-runtime"):
        return passed(f"{primary} service is enabled at boot ({f.value})", ev)
    return failed(f"{primary} service is not enabled at boot (state: {f.value})", ev)
