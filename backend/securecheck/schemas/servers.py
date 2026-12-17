"""Server and connection schemas."""
from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}$")
FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{40,60}$")


class CredentialIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["ssh_password", "ssh_private_key"]
    password: str | None = Field(default=None, max_length=1024)
    private_key: str | None = Field(default=None, max_length=32768)
    passphrase: str | None = Field(default=None, max_length=1024)

    @model_validator(mode="after")
    def _check(self) -> "CredentialIn":
        if self.kind == "ssh_password":
            if not self.password:
                raise ValueError("password is required for ssh_password credentials")
            if self.private_key:
                raise ValueError("private_key must not be provided for ssh_password credentials")
        else:
            if not self.private_key or "PRIVATE KEY" not in self.private_key:
                raise ValueError("private_key is required for ssh_private_key credentials")
            if self.password:
                raise ValueError("password must not be provided for ssh_private_key credentials")
        return self


class ServerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    kind: Literal["local", "remote"]
    hostname: str | None = Field(default=None, max_length=253)
    port: int = Field(default=22, ge=1, le=65535)
    ssh_username: str | None = Field(default=None, max_length=64)
    credential: CredentialIn | None = None
    ownership_confirmed: bool

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v or any(ord(c) < 32 for c in v):
            raise ValueError("name must be a printable non-empty string")
        return v

    @field_validator("ssh_username")
    @classmethod
    def _user(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not USERNAME_RE.match(v):
            raise ValueError("ssh_username must match ^[a-z_][a-z0-9_.-]{0,63}$")
        return v

    @model_validator(mode="after")
    def _kind_fields(self) -> "ServerCreate":
        if not self.ownership_confirmed:
            raise ValueError("ownership_confirmed must be true: you must confirm authorization to audit this target")
        if self.kind == "remote":
            if not self.hostname or not self.ssh_username or self.credential is None:
                raise ValueError("remote servers require hostname, ssh_username and credential")
        else:
            if self.hostname or self.credential is not None or self.ssh_username:
                raise ValueError("local servers must not carry hostname, ssh_username or credential")
        return self


class HostKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    hostname: str
    port: int
    key_type: str
    fingerprint: str
    pinned_at: datetime


class ServerAuditSummary(BaseModel):
    id: uuid.UUID
    status: str
    score: float | None = None
    coverage: float | None = None
    finished_at: datetime | None = None
    created_at: datetime


class ServerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    description: str
    kind: str
    hostname: str | None
    port: int
    ssh_username: str | None
    os_info: dict
    scan_scope: str
    connection_status: str
    last_connection_error: str | None
    last_connection_test_at: datetime | None
    has_credential: bool = False
    has_pinned_host_key: bool = False
    created_at: datetime
    updated_at: datetime


class ServerDetail(ServerOut):
    host_keys: list[HostKeyOut] = Field(default_factory=list)
    recent_audits: list[ServerAuditSummary] = Field(default_factory=list)
    finding_counts: dict[str, int] = Field(default_factory=dict)


class ConnectionTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["probe", "auth"] = "probe"


class ConnectionTestResponse(BaseModel):
    ok: bool
    mode: str
    message: str = ""
    presented_fingerprint: str | None = None
    presented_key_type: str | None = None
    pinned: bool = False
    match: bool = False
    requires_pin: bool = False
    scan_scope: str | None = None
    os_pretty: str | None = None
    kernel: str | None = None
    hostname: str | None = None
    notes: list[str] = Field(default_factory=list)


class HostKeyPinRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fingerprint: str = Field(min_length=10, max_length=128)

    @field_validator("fingerprint")
    @classmethod
    def _fp(cls, v: str) -> str:
        if not FINGERPRINT_RE.match(v):
            raise ValueError("fingerprint must look like SHA256:<base64>")
        return v
