"""Server registration, target validation, credential protection tests."""
from __future__ import annotations

import json
import os
import uuid

import pytest
from cryptography.fernet import Fernet

from securecheck.services.credentials import decrypt_credential

from conftest import create_local_server, fetch_one, run_sql


def _remote_body(**over):
    body = {"name": "web-01", "kind": "remote", "hostname": "203.0.113.10", "port": 22,
            "ssh_username": "audit", "ownership_confirmed": True,
            "credential": {"kind": "ssh_password", "password": "S3cret-Remote-Pass"}}
    body.update(over)
    return body


async def test_create_local_server_and_duplicate_name(admin):
    r = await admin.post("/api/v1/servers", json={"name": "local-1", "kind": "local", "ownership_confirmed": True})
    assert r.status_code == 201
    body = r.json()
    assert body["kind"] == "local" and body["hostname"] is None and body["has_credential"] is False
    r2 = await admin.post("/api/v1/servers", json={"name": "local-1", "kind": "local", "ownership_confirmed": True})
    assert r2.status_code == 409 and r2.json()["error"]["code"] == "server_name_exists"


async def test_ownership_confirmation_is_required(admin):
    r = await admin.post("/api/v1/servers", json={"name": "x", "kind": "local", "ownership_confirmed": False})
    assert r.status_code == 422
    r = await admin.post("/api/v1/servers", json={"name": "x", "kind": "local"})
    assert r.status_code == 422


@pytest.mark.parametrize("hostname,code", [
    ("http://203.0.113.10", "invalid_hostname"),
    ("203.0.113.10/path", "invalid_hostname"),
    ("user@203.0.113.10", "invalid_hostname"),
    ("203.0.113.10; rm -rf /", "invalid_hostname"),
    ("203.0.113.10 -o ProxyCommand=sh", "invalid_hostname"),
    ("169.254.169.254", "target_not_allowed"),
    ("fe80::1", "target_not_allowed"),
    ("0.0.0.0", "target_not_allowed"),
    ("224.0.0.1", "target_not_allowed"),
    ("", "validation_error"),
])
async def test_remote_host_validation_rejects_ssrf_and_injection(admin, hostname, code):
    r = await admin.post("/api/v1/servers", json=_remote_body(name=f"bad-{uuid.uuid4().hex[:6]}", hostname=hostname))
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == code


async def test_remote_requires_credential_username_and_private_key_validation(admin):
    r = await admin.post("/api/v1/servers", json=_remote_body(name="nocred", credential=None))
    assert r.status_code == 422
    r = await admin.post("/api/v1/servers", json=_remote_body(name="nouser", ssh_username=None))
    assert r.status_code == 422
    r = await admin.post("/api/v1/servers", json=_remote_body(name="baduser", ssh_username="root;id"))
    assert r.status_code == 422
    r = await admin.post("/api/v1/servers", json=_remote_body(
        name="badkey", credential={"kind": "ssh_private_key", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nnotakey\n-----END OPENSSH PRIVATE KEY-----"}))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_private_key"
    r = await admin.post("/api/v1/servers", json=_remote_body(
        name="both", credential={"kind": "ssh_password", "password": "x", "private_key": "y"}))
    assert r.status_code == 422


async def test_credential_is_encrypted_at_rest_and_never_returned(admin):
    r = await admin.post("/api/v1/servers", json=_remote_body(name="cred-check"))
    assert r.status_code == 201, r.text
    body_text = r.text
    assert "S3cret-Remote-Pass" not in body_text
    assert "password" not in body_text.lower()
    server_id = r.json()["id"]

    detail = await admin.get(f"/api/v1/servers/{server_id}")
    assert "S3cret-Remote-Pass" not in detail.text
    assert detail.json()["has_credential"] is True

    row = fetch_one("SELECT kind, encrypted_secret FROM server_credentials WHERE server_id = %s", (server_id,))
    assert row[0] == "ssh_password"
    blob: bytes = bytes(row[1])
    assert b"S3cret-Remote-Pass" not in blob and blob.startswith(b"v1:")
    # decryptable with the configured key only
    settings_key = os.environ["SECURECHECK_ENCRYPTION_KEY"]
    assert decrypt_credential(blob, type("S", (), {"encryption_key": settings_key})())["password"] == "S3cret-Remote-Pass"
    with pytest.raises(Exception):
        decrypt_credential(blob, type("S", (), {"encryption_key": Fernet.generate_key().decode()})())

    # audit logs must not carry the secret
    logs = fetch_one("SELECT coalesce(string_agg(detail::text, ' '), '') FROM audit_logs")
    assert "S3cret-Remote-Pass" not in logs[0]


async def test_list_servers_pagination_and_search(admin):
    for i in range(3):
        await create_local_server(admin, f"node-{i}")
    r = await admin.get("/api/v1/servers", params={"limit": 2, "offset": 0})
    assert r.json()["total"] == 3 and len(r.json()["items"]) == 2
    r = await admin.get("/api/v1/servers", params={"search": "node-1"})
    assert r.json()["total"] == 1 and r.json()["items"][0]["name"] == "node-1"
    r = await admin.get("/api/v1/servers", params={"search": "%"})
    assert r.json()["total"] == 0  # LIKE wildcard is escaped


async def test_local_test_endpoint_reports_scan_scope(admin):
    server = await create_local_server(admin, "local-test")
    r = await admin.post(f"/api/v1/servers/{server['id']}/test", json={"mode": "probe"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["scan_scope"] == "container"
    assert body["os_pretty"] and "container" in " ".join(body["notes"]).lower()
    r = await admin.post(f"/api/v1/servers/{server['id']}/test", json={"mode": "auth"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_mode"
    r = await admin.post(f"/api/v1/servers/{server['id']}/test", json={"mode": "exec"})
    assert r.status_code == 422  # only probe|auth exist
    detail = await admin.get(f"/api/v1/servers/{server['id']}")
    assert detail.json()["connection_status"] == "ok" and detail.json()["scan_scope"] == "container"


async def test_remote_auth_without_pinned_key_is_refused(admin):
    r = await admin.post("/api/v1/servers", json=_remote_body(name="nopin"))
    sid = r.json()["id"]
    r = await admin.post(f"/api/v1/servers/{sid}/test", json={"mode": "auth"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "host_key_unverified"
    r = await admin.post(f"/api/v1/servers/{sid}/host-key", json={"fingerprint": "SHA256:" + "A" * 43})
    # nothing is listening on 203.0.113.10:22 in the test environment -> probe fails, nothing pinned
    assert r.status_code in (502, 409), r.text
    assert fetch_one("SELECT count(*) FROM ssh_host_keys")[0] == 0


async def test_delete_server_cascades(admin):
    server = await create_local_server(admin, "to-delete")
    audit = (await admin.post(f"/api/v1/servers/{server['id']}/audits", json={"categories": ["users"]})).json()
    assert audit["status"] == "completed"
    r = await admin.delete(f"/api/v1/servers/{server['id']}")
    assert r.status_code == 204
    assert (await admin.get(f"/api/v1/servers/{server['id']}")).status_code == 404
    assert (await admin.get(f"/api/v1/audits/{audit['id']}")).status_code == 404
    assert fetch_one("SELECT count(*) FROM audit_results")[0] == 0
    assert fetch_one("SELECT count(*) FROM findings")[0] == 0
    log = await admin.get("/api/v1/audit-logs", params={"action": "server.delete"})
    assert log.json()["total"] == 1
