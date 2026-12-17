"""Security hardening tests: no remediation surface, response hygiene, SSRF policy, encryption."""
from __future__ import annotations

import json

import pytest

from securecheck.core.config import Settings
from securecheck.core.crypto import EncryptionError, decrypt_json, encrypt_json, generate_key, validate_key
from securecheck.services import auditlog
from securecheck.services.ssrf import TargetValidationError, normalize_host, resolve_and_validate

from conftest import create_local_server, make_user, run_local_audit, session_for


async def test_openapi_has_no_remediation_or_command_endpoints(app):
    schema = app.openapi()
    forbidden_words = ("remediate", "remediation", "fix", "apply", "exec", "shell", "command", "install",
                       "patch", "upgrade", "run-script", "ssh-exec")
    for path, methods in schema["paths"].items():
        low = path.lower()
        for word in forbidden_words:
            assert word not in low, f"forbidden endpoint in API surface: {path}"
        for method in methods:
            assert method.upper() in ("GET", "POST", "DELETE"), (path, method)
    # findings and rules are read-only surfaces
    assert set(schema["paths"]["/api/v1/findings/{finding_id}"].keys()) == {"get"}
    assert set(schema["paths"]["/api/v1/rules"].keys()) == {"get"}
    assert set(schema["paths"]["/api/v1/rules/{rule_id}"].keys()) == {"get"}
    # the only POST endpoints are the audited operations
    posts = {p for p, m in schema["paths"].items() if "post" in m}
    assert posts == {
        "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/users", "/api/v1/servers",
        "/api/v1/servers/{server_id}/test", "/api/v1/servers/{server_id}/host-key",
        "/api/v1/servers/{server_id}/audits", "/api/v1/audits/{audit_id}/retry",
        "/api/v1/audits/{audit_id}/cancel", "/api/v1/reports",
    }


async def test_no_remediation_routes_are_routable(admin):
    server = await create_local_server(admin, "no-remediate")
    for path in (f"/api/v1/servers/{server['id']}/remediate", f"/api/v1/servers/{server['id']}/exec",
                 "/api/v1/findings/x/fix", "/api/v1/audits/x/apply", "/api/v1/servers/apply"):
        r = await admin.post(path, json={"command": "id"})
        assert r.status_code in (404, 405), (path, r.status_code)


async def test_validation_errors_do_not_echo_secrets(client):
    secret = "UltraSecret-Passw0rd-Value"
    r = await client.post("/api/v1/auth/login", json={"email": "not-an-email", "password": secret})
    assert r.status_code == 422
    assert secret not in r.text
    assert r.json()["error"]["code"] == "validation_error"
    details = r.json()["error"]["details"]
    assert all("input" not in d for d in details)
    assert any(d["loc"] == ["body", "email"] for d in details)


async def test_error_response_shape_and_headers(client, app):
    r = await client.get("/api/v1/does-not-exist")
    assert r.status_code == 404
    assert set(r.json()["error"].keys()) >= {"code", "message"}
    h = await client.get("/healthz")
    assert h.status_code == 200
    assert h.headers["x-content-type-options"] == "nosniff"
    assert h.headers["x-frame-options"] == "DENY"
    assert h.headers["referrer-policy"] == "no-referrer"
    r = await client.post("/api/v1/servers", content=b"not-json", headers={"content-type": "application/json"})
    assert r.status_code == 422
    assert "error" in r.json()


async def test_user_creation_password_never_logged_or_returned(app, admin):
    pwd = "User-Very-Secret-123"
    r = await admin.post("/api/v1/users", json={"email": "u1@example.com", "password": pwd,
                                                "display_name": "u1", "role": "viewer"})
    assert r.status_code == 201
    assert pwd not in r.text
    logs = (await admin.get("/api/v1/audit-logs", params={"action": "user.create"})).json()
    assert logs["total"] == 1
    assert pwd not in json.dumps(logs)
    assert logs["items"][0]["detail"]["email"] == "u1@example.com"
    # duplicate email -> 409
    r = await admin.post("/api/v1/users", json={"email": "u1@example.com", "password": pwd,
                                                "display_name": "u1", "role": "viewer"})
    assert r.status_code == 409
    # weak password rejected by schema
    r = await admin.post("/api/v1/users", json={"email": "u2@example.com", "password": "short",
                                                "display_name": "u2", "role": "viewer"})
    assert r.status_code == 422


# --------------------------------------------------------------------------- SSRF policy units
def _s(**kw) -> Settings:
    base = {"database_url": "postgresql+asyncpg://x:x@localhost/x", "redis_url": "redis://localhost:6379/0"}
    base.update(kw)
    return Settings(**base)


def test_hostname_normalization_rejects_dangerous_forms():
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("203.0.113.7") == "203.0.113.7"
    assert normalize_host("::1") == "::1"
    for bad in ("http://a", "a/b", "u@h", "h h", "h;id", "h$(id)", "h`id`", "h|id", "h&id", "-bad-.com",
                "a" * 254, "", "h\nx", "h:x", "*.example.com"):
        with pytest.raises(TargetValidationError):
            normalize_host(bad)


def test_ip_policy_blocks_metadata_and_honours_toggles():
    strict = _s(allow_loopback_targets=False, block_private_targets=False)
    with pytest.raises(TargetValidationError) as ei:
        resolve_and_validate("169.254.169.254", 22, strict)
    assert ei.value.code == "target_not_allowed"
    with pytest.raises(TargetValidationError) as ei:
        resolve_and_validate("127.0.0.1", 22, strict)
    assert ei.value.code == "loopback_not_allowed"
    assert resolve_and_validate("10.0.0.5", 22, strict) == ["10.0.0.5"]
    with pytest.raises(TargetValidationError) as ei:
        resolve_and_validate("10.0.0.5", 22, _s(block_private_targets=True))
    assert ei.value.code == "private_target_not_allowed"
    assert resolve_and_validate("127.0.0.1", 22, _s(allow_loopback_targets=True)) == ["127.0.0.1"]
    for bad in ("224.0.0.1", "0.0.0.0", "fe80::1", "ff02::1", "::ffff:169.254.169.254"):
        with pytest.raises(TargetValidationError):
            resolve_and_validate(bad, 22, _s(allow_loopback_targets=True))
    with pytest.raises(TargetValidationError) as ei:
        resolve_and_validate("nonexistent.invalid", 22, strict)
    assert ei.value.code in ("dns_failed", "target_not_allowed")


def test_crypto_roundtrip_and_validation():
    key = generate_key()
    validate_key(key)
    blob = encrypt_json({"kind": "ssh_password", "password": "abc"}, key)
    assert b"abc" not in blob and blob.startswith(b"v1:")
    assert decrypt_json(blob, key)["password"] == "abc"
    with pytest.raises(EncryptionError):
        decrypt_json(blob, generate_key())
    with pytest.raises(EncryptionError):
        decrypt_json(b"garbage", key)
    with pytest.raises(EncryptionError):
        validate_key("not-a-key")
    with pytest.raises(EncryptionError):
        validate_key("")


def test_audit_log_detail_redaction():
    cleaned = auditlog._clean({"password": "hunter2", "nested": {"private_key": "x", "ok": "value"},
                               "token": "t", "items": [{"passphrase": "p", "name": "n"}]})
    assert cleaned["password"] == "[REDACTED]" and cleaned["nested"]["private_key"] == "[REDACTED]"
    assert cleaned["nested"]["ok"] == "value" and cleaned["token"] == "[REDACTED]"
    assert cleaned["items"][0]["passphrase"] == "[REDACTED]" and cleaned["items"][0]["name"] == "n"
    assert "hunter2" not in json.dumps(cleaned)


async def test_settings_endpoint_exposes_no_secrets(admin):
    r = await admin.get("/api/v1/settings")
    assert r.status_code == 200
    body = r.json()
    assert body["encryption_configured"] is True
    assert "Qfmd" not in r.text and "postgresql" not in r.text and "redis" not in r.text
    assert body["score_weights"] == {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
