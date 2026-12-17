"""Settings schema (safe, read-only deployment info)."""
from __future__ import annotations

from pydantic import BaseModel


class SettingsOut(BaseModel):
    app_name: str
    environment: str
    local_scan_mode: str
    allow_loopback_targets: bool
    block_private_targets: bool
    session_ttl_seconds: int
    login_max_attempts: int
    login_window_seconds: int
    api_max_requests: int
    api_window_seconds: int
    stale_job_seconds: int
    scanner_command_timeout: float
    scanner_connect_timeout: float
    scanner_version: str
    scanner_schema_version: int
    score_weights: dict
    encryption_configured: bool
    cookie_secure: bool
