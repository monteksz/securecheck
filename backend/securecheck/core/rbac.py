"""Role-based access control definitions."""
from __future__ import annotations

ROLES: dict[str, str] = {
    "admin": "Full administrative access including user management",
    "analyst": "Manage servers, run audits and generate reports",
    "viewer": "Read-only access to servers, audits, findings and reports",
}

PERMISSIONS: dict[str, str] = {
    "servers:read": "List and view registered servers",
    "servers:write": "Register and modify servers and pin host keys",
    "servers:delete": "Remove registered servers",
    "servers:test": "Test server connections",
    "audits:read": "View audit jobs and results",
    "audits:create": "Start audits",
    "audits:delete": "Delete audit jobs",
    "audits:retry": "Retry failed or interrupted audits",
    "findings:read": "View findings",
    "reports:read": "View and download reports",
    "reports:create": "Generate reports",
    "rules:read": "View security rules",
    "users:manage": "Create and list users",
    "auditlog:read": "View the security audit log",
    "settings:read": "View deployment settings",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": set(PERMISSIONS.keys()),
    "analyst": {
        "servers:read", "servers:write", "servers:test",
        "audits:read", "audits:create", "audits:retry",
        "findings:read", "reports:read", "reports:create",
        "rules:read", "settings:read",
    },
    "viewer": {
        "servers:read", "audits:read", "findings:read", "reports:read", "rules:read", "settings:read",
    },
}


def permissions_for_role(role_name: str) -> set[str]:
    return set(ROLE_PERMISSIONS.get(role_name, set()))
