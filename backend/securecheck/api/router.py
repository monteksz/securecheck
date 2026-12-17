"""API v1 router aggregation."""
from __future__ import annotations

from fastapi import APIRouter

from .v1 import audits, auth, findings, reports, rules, servers, system, users

api_router = APIRouter(prefix="/api/v1")
for _module in (auth, users, servers, audits, findings, reports, rules, system):
    api_router.include_router(_module.router)
