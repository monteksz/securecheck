"""User, privilege and sudoers rule handlers."""
from __future__ import annotations

from ..collectors.base import Observation
from ..models import HandlerResult, Rule
from ..registry import ScanContext, register
from .common import evidence, fact_unavailable, failed, passed, unknown

_NO_LOGIN_SHELLS = {"", "/bin/false", "/usr/bin/false", "/bin/nologin", "/usr/sbin/nologin", "/sbin/nologin",
                    "/dev/null"}


def _parse_passwd(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[0]:
            try:
                uid = int(parts[2])
            except ValueError:
                continue
            out.append({"name": parts[0], "uid": uid, "gid": parts[3], "home": parts[5], "shell": parts[6]})
    return out


@register("users_uid_zero")
def users_uid_zero(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("passwd_text")
    if not f.ok:
        return fact_unavailable(f, "/etc/passwd")
    accounts = _parse_passwd(f.value)
    if not accounts:
        return unknown("/etc/passwd contained no parseable account entries", [evidence(f, "/etc/passwd")])
    extra = [a["name"] for a in accounts if a["uid"] == 0 and a["name"] != "root"]
    ev = [evidence(f, "Accounts with uid 0 in /etc/passwd",
                   f"uid=0 accounts: {', '.join(['root'] + extra)}")]
    if extra:
        return failed(f"additional uid 0 account(s): {', '.join(extra)}", ev)
    return passed("only root has uid 0", ev)


@register("users_empty_password")
def users_empty_password(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    sf = obs.fact("shadow_entries")
    if not sf.ok:
        return fact_unavailable(sf, "/etc/shadow password state")
    entries = sf.value or []
    passwd = obs.fact("passwd_text")
    shells: dict[str, str] = {}
    if passwd.ok:
        shells = {a["name"]: a["shell"] for a in _parse_passwd(passwd.value)}
    empty = []
    for e in entries:
        if e["state"] != "empty":
            continue
        shell = shells.get(e["name"])
        if shell in _NO_LOGIN_SHELLS:
            continue
        empty.append(e["name"])
    ev = [evidence(sf, "Shadow entries with an empty password field (hash fields are never read into evidence)",
                   f"empty-password login accounts: {', '.join(empty) if empty else 'none'}"
                   + ("; /etc/passwd shells were consulted" if passwd.ok else "; /etc/passwd unavailable, shells not consulted"))]
    if empty:
        return failed(f"account(s) with an empty password and a login shell: {', '.join(empty)}", ev)
    return passed("no login account has an empty password field", ev)


@register("users_privileged_group_members")
def users_privileged_group_members(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("groups")
    if not f.ok:
        return fact_unavailable(f, "/etc/group")
    groups = f.value or {}
    priv = list(rule.check.get("privileged_groups", ["sudo", "wheel", "admin"]))
    max_members = int(rule.check.get("max_members", 1))
    members: dict[str, list[str]] = {}
    for g in priv:
        if g in groups and groups[g]:
            members[g] = groups[g]
    total = sum(len(v) for v in members.values())
    listing = "; ".join(f"{g}: {', '.join(ms)}" for g, ms in members.items()) or "no members in privileged groups"
    ev = [evidence(f, "Members of administrative groups", listing)]
    if total <= max_members:
        return passed(f"{total} account(s) in administrative groups ({', '.join(members) or 'none'}) <= policy maximum {max_members}", ev)
    return failed(f"{total} account(s) in administrative groups (policy maximum {max_members}): {listing}", ev)


@register("users_sudoers_nopasswd")
def users_sudoers_nopasswd(rule: Rule, obs: Observation, ctx: ScanContext) -> HandlerResult:
    f = obs.fact("sudoers_nopasswd")
    if not f.ok:
        return fact_unavailable(f, "sudoers NOPASSWD entries")
    hits = f.value or []
    ev = [evidence(f, "NOPASSWD entries in /etc/sudoers and /etc/sudoers.d",
                   "; ".join(f"{h['file']}:{h['line_no']}: {h['line']}" for h in hits[:10]) or "no NOPASSWD entries")]
    if hits:
        return failed(f"{len(hits)} sudoers entry(ies) grant password-less sudo", ev)
    return passed("no NOPASSWD entries in /etc/sudoers or /etc/sudoers.d", ev)
