"""Application settings (environment-based, prefix SECURECHECK_)."""
from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECURECHECK_", env_file=".env", extra="ignore",
                                      case_sensitive=False)

    app_name: str = "SecureCheck"
    environment: str = "development"

    # datastore
    database_url: str = "postgresql+asyncpg://securecheck:securecheck@localhost:5432/securecheck"
    database_url_sync: str = ""
    redis_url: str = "redis://localhost:6379/0"

    # crypto / sessions
    encryption_key: str = ""
    session_ttl_seconds: int = 12 * 3600
    cookie_name: str = "sc_session"
    csrf_cookie_name: str = "sc_csrf"
    cookie_secure: bool = False

    # web
    cors_origins: list[str] = Field(default_factory=list)
    trust_proxy_headers: bool = False

    # rate limits
    rate_limit_enabled: bool = True
    login_max_attempts: int = 10
    login_window_seconds: int = 300
    api_max_requests: int = 600
    api_window_seconds: int = 60

    # scanner / worker
    rules_dir: str = ""
    local_scan_mode: str = "auto"  # auto|container|host|host-filesystem
    local_root_prefix: str = "/"
    stale_job_seconds: int = 120
    scanner_command_timeout: float = 15.0
    scanner_connect_timeout: float = 10.0
    reports_dir: str = "./data/reports"

    # target policy
    allow_loopback_targets: bool = False
    block_private_targets: bool = False

    # bootstrap (only used when the users table is empty)
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""

    # celery testing
    celery_task_always_eager: bool = False

    @field_validator("local_scan_mode")
    @classmethod
    def _mode(cls, v: str) -> str:
        if v not in ("auto", "container", "host", "host-filesystem"):
            raise ValueError("local_scan_mode must be auto, container, host or host-filesystem")
        return v

    @property
    def sync_database_url(self) -> str:
        if self.database_url_sync:
            return self.database_url_sync
        return self.database_url.replace("+asyncpg", "+psycopg")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
