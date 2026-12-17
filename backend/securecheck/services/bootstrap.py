"""Startup bootstrap: RBAC seed, ruleset validation/sync, first administrator."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from securecheck_scanner import load_rules, ruleset_hash

from ..core.crypto import EncryptionError, validate_key
from ..core.rbac import PERMISSIONS, ROLES, ROLE_PERMISSIONS
from ..core.security import hash_password
from ..models import Permission, Role, RolePermission, User

log = logging.getLogger("securecheck.bootstrap")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def seed_rbac(db: AsyncSession) -> None:
    roles = {r.name: r for r in (await db.execute(select(Role))).scalars().all()}
    for name, desc in ROLES.items():
        if name not in roles:
            role = Role(name=name, description=desc)
            db.add(role)
            await db.flush()
            roles[name] = role
        elif roles[name].description != desc:
            roles[name].description = desc
    perms = {p.name: p for p in (await db.execute(select(Permission))).scalars().all()}
    for name, desc in PERMISSIONS.items():
        if name not in perms:
            perm = Permission(name=name, description=desc)
            db.add(perm)
            await db.flush()
            perms[name] = perm
    existing = {(rp.role_id, rp.permission_id) for rp in (await db.execute(select(RolePermission))).scalars().all()}
    for role_name, perm_names in ROLE_PERMISSIONS.items():
        rid = roles[role_name].id
        for pname in perm_names:
            key = (rid, perms[pname].id)
            if key not in existing:
                db.add(RolePermission(role_id=rid, permission_id=perms[pname].id))


async def bootstrap_admin(db: AsyncSession, settings) -> None:
    count = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    if count:
        return
    email = (settings.bootstrap_admin_email or "").strip().lower()
    pwd = settings.bootstrap_admin_password or ""
    if not email or not pwd:
        log.warning("no users exist and SECURECHECK_BOOTSTRAP_ADMIN_EMAIL/PASSWORD are not set; "
                    "no administrator was created")
        return
    if len(pwd) < 12:
        log.error("SECURECHECK_BOOTSTRAP_ADMIN_PASSWORD is shorter than 12 characters; refusing to create administrator")
        return
    role = (await db.execute(select(Role).where(Role.name == "admin"))).scalar_one()
    db.add(User(email=email, password_hash=hash_password(pwd), display_name="Administrator", role_id=role.id))
    log.info("created bootstrap administrator %s", email)


async def validate_startup_config(settings) -> list[str]:
    """Validate the ruleset and configuration. Raises on invalid ruleset. Returns warnings."""
    warnings: list[str] = []
    rules = load_rules(settings.rules_dir or None)
    ruleset_hash(rules)
    if settings.encryption_key:
        try:
            validate_key(settings.encryption_key)
        except EncryptionError as exc:
            raise RuntimeError(str(exc)) from exc
    else:
        warnings.append("SECURECHECK_ENCRYPTION_KEY is not set: remote SSH credentials cannot be stored or used")
    if settings.environment == "production" and not settings.cookie_secure:
        warnings.append("SECURECHECK_COOKIE_SECURE is false in production")
    return warnings
