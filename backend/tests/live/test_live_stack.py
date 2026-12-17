"""Live tests against a running SecureCheck deployment (deselected by default).

Environment:
  SECURECHECK_LIVE_BASE_URL   e.g. http://127.0.0.1:8080  (dashboard origin)
  SECURECHECK_LIVE_EMAIL      administrator email
  SECURECHECK_LIVE_PASSWORD   administrator password

Run with:  pytest -m live backend/tests/live -q
"""
from __future__ import annotations

import hashlib
import os
import uuid

import httpx
import pytest

pytestmark = pytest.mark.live

BASE = os.environ.get("SECURECHECK_LIVE_BASE_URL", "")
EMAIL = os.environ.get("SECURECHECK_LIVE_EMAIL", "")
PASSWORD = os.environ.get("SECURECHECK_LIVE_PASSWORD", "")

needs_live = pytest.mark.skipif(not (BASE and EMAIL and PASSWORD),
                                reason="live environment variables are not set")


def _client() -> tuple[httpx.Client, str]:
    c = httpx.Client(base_url=BASE.rstrip("/") + "/api/v1", timeout=120)
    r = c.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 200, r.text[:200]
    csrf = r.json()["csrf_token"]
    c.headers["X-CSRF-Token"] = csrf
    return c, csrf


@needs_live
def test_live_health_and_auth():
    assert httpx.get(BASE + "/healthz", timeout=10).status_code == 200
    c, _ = _client()
    me = c.get("/auth/me")
    assert me.status_code == 200 and me.json()["user"]["email"] == EMAIL


@needs_live
def test_live_local_audit_and_report_roundtrip():
    c, _ = _client()
    r = c.post("/servers", json={"name": f"pytest-live-{uuid.uuid4().hex[:6]}", "kind": "local",
                                 "ownership_confirmed": True})
    assert r.status_code == 201, r.text[:200]
    server = r.json()
    r = c.post(f"/servers/{server['id']}/audits", json={"categories": ["users", "files"]})
    assert r.status_code == 202, r.text[:200]
    audit_id = r.json()["id"]
    for _ in range(90):
        job = c.get(f"/audits/{audit_id}").json()
        if job["status"] not in ("queued", "running"):
            break
        import time
        time.sleep(1)
    assert job["status"] == "completed", job.get("error_message")
    assert job["executed_rules"] == job["total_rules"] == 6
    assert job["score"] is not None and job["coverage"] is not None
    res = c.get(f"/audits/{audit_id}/results", params={"limit": 50}).json()
    assert res["total"] == 6
    for item in res["items"]:
        assert item["status"] in ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE", "ERROR")
        if item["status"] in ("PASS", "FAIL"):
            assert item["evidence"]
    rep = c.post("/reports", json={"audit_id": audit_id, "format": "json"})
    assert rep.status_code == 201, rep.text[:200]
    download_url = rep.json()["download_url"]
    dl = httpx.get(BASE + download_url, cookies=c.cookies, timeout=60)
    assert dl.status_code == 200
    assert hashlib.sha256(dl.content).hexdigest() == rep.json()["sha256"]
    assert dl.json()["report_schema"] == "securecheck.report/1"
    # cleanup: delete the server created for this test
    assert c.delete(f"/servers/{server['id']}").status_code == 204


@needs_live
def test_live_unauthenticated_and_csrf():
    assert httpx.get(BASE + "/api/v1/servers", timeout=10).status_code == 401
    c, _ = _client()
    bare = httpx.Client(base_url=BASE.rstrip("/") + "/api/v1", cookies=c.cookies, timeout=30)
    r = bare.post("/servers", json={"name": "csrf", "kind": "local", "ownership_confirmed": True})
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed"
