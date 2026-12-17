"""SSH rule handlers."""
from __future__ import annotations

from ..collectors.base import Observation
from ..models import HandlerResult, Rule
from ..registry import ScanContext, register
from .common import evidence, fact_unavailable, failed, passed, unknown


@register("ssh_root_login")
def ssh_root_login(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("permit_root_login")
    if not f.ok:
        return fact_unavailable(f, "Effective PermitRootLogin")
    v = str(f.value).lower()
    ev = [evidence(f, "Effective PermitRootLogin value")]
    if v == "no":
        return passed("PermitRootLogin no", ev)
    if v in ("yes", "prohibit-password", "without-password", "forced-commands-only"):
        return failed(f"PermitRootLogin {v} — root login is permitted ({v})", ev)
    return unknown(f"unexpected PermitRootLogin value {v!r}", ev)


@register("ssh_password_auth")
def ssh_password_auth(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("password_authentication")
    if not f.ok:
        return fact_unavailable(f, "Effective PasswordAuthentication")
    ev = [evidence(f, "Effective PasswordAuthentication value")]
    if f.value is False:
        return passed("PasswordAuthentication no", ev)
    if f.value is True:
        return failed("PasswordAuthentication yes — password logins are accepted", ev)
    return unknown(f"unexpected PasswordAuthentication value {f.value!r}", ev)


@register("ssh_pubkey_auth")
def ssh_pubkey_auth(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("pubkey_authentication")
    if not f.ok:
        return fact_unavailable(f, "Effective PubkeyAuthentication")
    ev = [evidence(f, "Effective PubkeyAuthentication value")]
    if f.value is True:
        return passed("PubkeyAuthentication yes", ev)
    if f.value is False:
        return failed("PubkeyAuthentication no — key-based logins are disabled", ev)
    return unknown(f"unexpected PubkeyAuthentication value {f.value!r}", ev)


@register("ssh_protocol")
def ssh_protocol(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("protocol")
    if not f.ok:
        return fact_unavailable(f, "SSH protocol configuration")
    v = str(f.value).strip()
    ev = [evidence(f, "Configured SSH protocol")]
    if v == "2":
        return passed("protocol 2 only", ev)
    if "1" in v:
        return failed(f"protocol {v} — SSH protocol 1 is enabled", ev)
    return unknown(f"unrecognized protocol value {v!r}", ev)


@register("ssh_max_auth_tries")
def ssh_max_auth_tries(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("max_auth_tries")
    if not f.ok:
        return fact_unavailable(f, "Effective MaxAuthTries")
    limit = int(rule.check.get("max_auth_tries", 4))
    ev = [evidence(f, "Effective MaxAuthTries value", f"MaxAuthTries {f.value} (policy maximum {limit})")]
    if not isinstance(f.value, int):
        return unknown(f"unexpected MaxAuthTries value {f.value!r}", ev)
    if f.value <= limit:
        return passed(f"MaxAuthTries {f.value} (<= {limit})", ev)
    return failed(f"MaxAuthTries {f.value} exceeds the policy maximum of {limit}", ev)


@register("ssh_empty_passwords")
def ssh_empty_passwords(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("permit_empty_passwords")
    if not f.ok:
        return fact_unavailable(f, "Effective PermitEmptyPasswords")
    ev = [evidence(f, "Effective PermitEmptyPasswords value")]
    if f.value is False:
        return passed("PermitEmptyPasswords no", ev)
    if f.value is True:
        return failed("PermitEmptyPasswords yes — accounts without passwords can log in", ev)
    return unknown(f"unexpected PermitEmptyPasswords value {f.value!r}", ev)


@register("ssh_x11_forwarding")
def ssh_x11_forwarding(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("x11_forwarding")
    if not f.ok:
        return fact_unavailable(f, "Effective X11Forwarding")
    ev = [evidence(f, "Effective X11Forwarding value")]
    if f.value is False:
        return passed("X11Forwarding no", ev)
    if f.value is True:
        return failed("X11Forwarding yes — X11 forwarding is enabled", ev)
    return unknown(f"unexpected X11Forwarding value {f.value!r}", ev)


@register("ssh_permit_user_environment")
def ssh_permit_user_environment(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("permit_user_environment")
    if not f.ok:
        return fact_unavailable(f, "Effective PermitUserEnvironment")
    ev = [evidence(f, "Effective PermitUserEnvironment value")]
    if f.value is False:
        return passed("PermitUserEnvironment no", ev)
    if f.value is True:
        return failed("PermitUserEnvironment yes — users may set sshd environment options", ev)
    return unknown(f"unexpected PermitUserEnvironment value {f.value!r}", ev)


@register("ssh_login_grace_time")
def ssh_login_grace_time(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("login_grace_time")
    if not f.ok:
        return fact_unavailable(f, "Effective LoginGraceTime")
    limit = int(rule.check.get("max_login_grace_seconds", 60))
    ev = [evidence(f, "Effective LoginGraceTime value", f"LoginGraceTime {f.value}s (policy maximum {limit}s)")]
    if not isinstance(f.value, int):
        return unknown(f"unexpected LoginGraceTime value {f.value!r}", ev)
    if f.value <= limit:
        return passed(f"LoginGraceTime {f.value}s (<= {limit}s)", ev)
    return failed(f"LoginGraceTime {f.value}s exceeds the policy maximum of {limit}s", ev)


@register("ssh_host_key_permissions")
def ssh_host_key_permissions(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("host_key_stats")
    if not f.ok:
        return fact_unavailable(f, "SSH host private key permissions")
    keys = f.value or []
    if not keys:
        return unknown("no /etc/ssh/ssh_host_*_key files found on the target", [evidence(f, "Host private keys")])
    bad = [k for k in keys if (k["mode"] & 0o077) != 0 or k["uid"] != 0]
    listing = "; ".join(f"{k['path']} mode={k['mode']:04o} uid={k['uid']}" for k in keys[:10])
    ev = [evidence(f, "Host private key file permissions", listing)]
    if bad:
        return failed(f"{len(bad)} host private key(s) are accessible by group/other or not owned by root", ev)
    return passed(f"all {len(keys)} host private key(s) are owner-only and owned by root", ev)


@register("sshd_config_permissions")
def sshd_config_permissions(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("sshd_config_stat")
    if not f.ok:
        return fact_unavailable(f, "sshd_config permissions")
    st = f.value or {}
    if not st.get("exists"):
        return unknown("/etc/ssh/sshd_config not found", [evidence(f, "sshd_config stat")])
    mode = int(st.get("mode", 0))
    ev = [evidence(f, "sshd_config file permissions", f"/etc/ssh/sshd_config mode={mode:04o} uid={st.get('uid')} gid={st.get('gid')}")]
    if st.get("uid") != 0:
        return failed(f"sshd_config is owned by uid {st.get('uid')} instead of root", ev)
    if mode & 0o022:
        return failed(f"sshd_config mode {mode:04o} is writable by group or others", ev)
    return passed(f"sshd_config mode {mode:04o}, owned by root, not writable by group/others", ev)
