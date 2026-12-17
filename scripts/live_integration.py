#!/usr/bin/env python3
"""Live integration harness for a running SecureCheck deployment.

It talks to the deployment over HTTP (use the dashboard origin so the nginx proxy path is
verified too), prints PASS/FAIL/SKIP per check and writes a JSON summary next to a log.

Usage:
  python scripts/live_integration.py --base-url http://127.0.0.1:8080 \
      --email admin@example.com --password '<admin-password>' \
      --ssh-host ssh-target --ssh-port 22 --ssh-user audit --ssh-password '<ssh-password>'

Optional (reliability section): --worker-container, --api-container, --postgres-container,
--redis-container (or --compose-project so names are discovered via `docker ps`).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

ARTIFACTS = Path(__file__).resolve().parents[1] / "artifacts" / "live"


class Skip(Exception):
    pass


class Checker:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(self, name: str, status: str, detail: str = "") -> None:
        line = f"[{status:<4}] {name}" + (f" — {detail}" if detail else "")
        print(line, flush=True)
        self.items.append({"name": name, "status": status, "detail": detail})

    def run(self, name: str, fn) -> "str | None":
        try:
            detail = fn()
            self.add(name, "PASS", detail or "")
            return detail
        except Skip as exc:
            self.add(name, "SKIP", str(exc))
        except AssertionError as exc:
            self.add(name, "FAIL", str(exc) or "assertion failed")
        except Exception as exc:  # noqa: BLE001
            self.add(name, "FAIL", f"{type(exc).__name__}: {exc}")
        return None

    def counts(self) -> dict:
        out = {"PASS": 0, "FAIL": 0, "SKIP": 0}
        for i in self.items:
            out[i["status"]] += 1
        return out


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Api:
    """Small authenticated API helper (cookie session + CSRF header)."""

    def __init__(self, base_url: str, timeout: float = 120.0) -> None:
        self.base = base_url.rstrip("/")
        self.http = httpx.Client(base_url=self.base + "/api/v1", timeout=timeout)
        self.csrf: str | None = None

    def login(self, email: str, password: str) -> dict:
        r = self.http.post("/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, f"login {email} -> {r.status_code}: {r.text[:200]}"
        body = r.json()
        self.csrf = body["csrf_token"]
        self.http.headers["X-CSRF-Token"] = self.csrf
        return body

    def clone_with_cookies(self) -> "Api":
        other = Api(self.base)
        other.http.cookies = self.http.cookies
        other.csrf = self.csrf
        if self.csrf:
            other.http.headers["X-CSRF-Token"] = self.csrf
        return other

    def get(self, path: str, **kw) -> httpx.Response:
        return self.http.get(path, **kw)

    def post(self, path: str, **kw) -> httpx.Response:
        return self.http.post(path, **kw)

    def delete(self, path: str) -> httpx.Response:
        return self.http.delete(path)

    def download(self, url: str) -> httpx.Response:
        """GET an absolute API URL (e.g. a report download_url) against the deployment origin."""
        full = url if url.startswith("http") else self.base + (url if url.startswith("/api/") else f"/api/v1{url}")
        return httpx.get(full, cookies=self.http.cookies, timeout=self.http.timeout)


def poll_audit(api: Api, audit_id: str, timeout: float = 180.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        r = api.get(f"/audits/{audit_id}")
        assert r.status_code == 200, r.text[:200]
        last = r.json()
        if last["status"] not in ("queued", "running"):
            return last
        time.sleep(1.0)
    raise AssertionError(f"audit {audit_id} still {last['status'] if last else '?'} after {timeout}s")


def results_by_rule(api: Api, audit_id: str) -> dict[str, dict]:
    r = api.get(f"/audits/{audit_id}/results", params={"limit": 200})
    assert r.status_code == 200, r.text[:200]
    return {x["rule_id"]: x for x in r.json()["items"]}


def run_audit(api: Api, server_id: str, categories: list[str] | None = None) -> dict:
    r = api.post(f"/servers/{server_id}/audits", json={"categories": categories} if categories else {})
    assert r.status_code == 202, f"start audit -> {r.status_code}: {r.text[:300]}"
    return poll_audit(api, r.json()["id"])


def create_local_server(api: Api, name: str) -> dict:
    r = api.post("/servers", json={"name": name, "kind": "local", "ownership_confirmed": True})
    assert r.status_code == 201, f"create server -> {r.status_code}: {r.text[:300]}"
    return r.json()


def create_remote_server(api: Api, name: str, host: str, port: int, user: str, password: str) -> dict:
    r = api.post("/servers", json={
        "name": name, "kind": "remote", "hostname": host, "port": port, "ssh_username": user,
        "ownership_confirmed": True, "credential": {"kind": "ssh_password", "password": password},
    })
    assert r.status_code == 201, f"create remote server -> {r.status_code}: {r.text[:300]}"
    return r.json()


# --------------------------------------------------------------------------- sections
def section_api(ctx, ck: Checker) -> None:
    def health():
        r = httpx.get(ctx["base_url"] + "/healthz", timeout=10)
        assert r.status_code == 200 and r.json().get("status") == "ok", r.text[:200]
        return "API /healthz via dashboard proxy"

    def ready():
        r = httpx.get(ctx["base_url"] + "/readyz", timeout=20)
        assert r.status_code == 200, r.text[:200]
        c = r.json()["components"]
        assert c["database"] == "ok" and c["redis"] == "ok", c
        return "PostgreSQL and Redis reachable"

    def login():
        body = ctx["admin"].login(ctx["email"], ctx["password"])
        assert body["user"]["role"] == "admin", body["user"]
        me = ctx["admin"].get("/auth/me")
        assert me.status_code == 200 and me.json()["user"]["email"] == ctx["email"]
        return f"signed in as {body['user']['email']} ({body['user']['role']})"

    def proxy_static():
        r = httpx.get(ctx["base_url"] + "/", timeout=15)
        assert r.status_code == 200 and "text/html" in r.headers.get("content-type", ""), r.status_code
        assert "SecureCheck" in r.text
        return "dashboard index served by nginx"

    ck.run("api.healthz", health)
    ck.run("api.readyz", ready)
    ck.run("api.login_and_me", login)
    ck.run("api.frontend_served", proxy_static)


def section_local(ctx, ck: Checker) -> None:
    api: Api = ctx["admin"]
    name = f"live-local-{uuid.uuid4().hex[:6]}"

    server = None

    def register():
        nonlocal server
        server = create_local_server(api, name)
        ctx["local_server"] = server
        return f"{server['name']} ({server['id'][:8]})"

    ck.run("local.register", register)
    if server is None:
        return

    def probe():
        r = api.post(f"/servers/{server['id']}/test", json={"mode": "probe"})
        assert r.status_code == 200, r.text[:300]
        body = r.json()
        assert body["ok"] and body["scan_scope"], body
        scope = body["scan_scope"]
        ctx["local_scope"] = scope
        return f"scan_scope={scope}" + (" (worker container — not the host)" if scope == "container" else "")

    def audit():
        job = run_audit(api, server["id"])
        assert job["status"] == "completed", job.get("error_message")
        assert job["executed_rules"] == job["total_rules"] == 27, (job["executed_rules"], job["total_rules"])
        assert job["score"] is not None and job["coverage"] is not None
        ctx["local_audit"] = job
        res = results_by_rule(api, job["id"])
        decisive = [r for r in res.values() if r["status"] in ("PASS", "FAIL")]
        assert decisive, "no decisive results"
        for r in decisive:
            assert r["evidence"] and all(e["source"] for e in r["evidence"]), f"{r['rule_id']} without evidence"
        counts = job["summary"]["counts"]
        return f"score={job['score']} coverage={job['coverage']}% counts={ {k: v for k, v in counts.items() if v} }"

    def findings():
        r = api.get("/findings", params={"server_id": server["id"], "limit": 200})
        assert r.status_code == 200
        items = r.json()["items"]
        assert items, "expected at least one finding on this host"
        f = items[0]
        assert f["first_seen_at"] and f["last_seen_at"] and f["status"] == "open"
        return f"{len(items)} open finding(s); first={items[0]['rule_id']}"

    def report_json():
        job = ctx["local_audit"]
        r = api.post("/reports", json={"audit_id": job["id"], "format": "json"})
        assert r.status_code == 201, r.text[:300]
        rep = r.json()
        dl = api.download(rep["download_url"])
        assert dl.status_code == 200, dl.text[:200]
        assert hashlib.sha256(dl.content).hexdigest() == rep["sha256"]
        payload = dl.json()
        assert payload["report_schema"] == "securecheck.report/1"
        assert payload["target"]["scan_scope"] == job["scan_scope"]
        assert payload["assessment"]["score"] == job["score"]
        assert payload["limitations"] and len(payload["results"]) == 27
        assert "score = 100" in payload["assessment"]["formula"]
        return f"{rep['size_bytes']} bytes, sha256 verified, scope={payload['target']['scan_scope']}"

    def report_pdf():
        job = ctx["local_audit"]
        r = api.post("/reports", json={"audit_id": job["id"], "format": "pdf"})
        assert r.status_code == 201, r.text[:300]
        rep = r.json()
        dl = api.download(rep["download_url"])
        assert dl.status_code == 200 and dl.content.startswith(b"%PDF-") and len(dl.content) == rep["size_bytes"]
        assert hashlib.sha256(dl.content).hexdigest() == rep["sha256"]
        return f"{rep['size_bytes']} bytes PDF, checksum verified"

    def compare():
        job = ctx["local_audit"]
        job2 = run_audit(api, server["id"])
        r = api.get(f"/audits/{job['id']}/compare/{job2['id']}")
        assert r.status_code == 200, r.text[:200]
        body = r.json()
        assert body["counts"]["unchanged"] == 27, body["counts"]
        assert body["before_score"] == body["after_score"]
        return f"27 rules unchanged, score {body['before_score']} -> {body['after_score']}"

    def filter_results():
        job = ctx["local_audit"]
        r = api.get(f"/audits/{job['id']}/results", params={"status": "UNKNOWN", "limit": 50})
        assert r.status_code == 200
        items = r.json()["items"]
        assert items and all(i["status"] == "UNKNOWN" for i in items)
        r2 = api.get(f"/audits/{job['id']}/results", params={"category": "ssh", "severity": "high", "limit": 50})
        assert r2.status_code == 200 and all(i["category"] == "ssh" and i["severity"] == "high" for i in r2.json()["items"])
        return f"{len(items)} UNKNOWN result(s) filtered server-side; combined category+severity filter works"

    def cancel_flow():
        r = api.post(f"/servers/{server['id']}/audits", json={"categories": ["ssh", "files"]})
        assert r.status_code == 202
        aid = r.json()["id"]
        rc = api.post(f"/audits/{aid}/cancel")
        assert rc.status_code in (200, 409), rc.text[:200]
        final = poll_audit(api, aid)
        assert final["status"] in ("cancelled", "completed"), final["status"]
        return f"cancel -> HTTP {rc.status_code}, final status {final['status']}"

    ck.run("local.test_probe_scope", probe)
    ck.run("local.audit_completes_27_rules", audit)
    ck.run("local.findings_created", findings)
    ck.run("local.report_json_checksum", report_json)
    ck.run("local.report_pdf_checksum", report_pdf)
    ck.run("local.compare_two_audits", compare)
    ck.run("local.results_filter", filter_results)
    ck.run("local.cancel_audit", cancel_flow)


def section_ssh(ctx, ck: Checker) -> None:
    if not ctx["ssh_host"]:
        for name in ("ssh.register", "ssh.audit"):
            ck.add(name, "SKIP", "--ssh-host not provided")
        return
    api: Api = ctx["admin"]
    name = f"live-ssh-{uuid.uuid4().hex[:6]}"
    r = api.post("/servers", json={
        "name": name, "kind": "remote", "hostname": ctx["ssh_host"], "port": ctx["ssh_port"],
        "ssh_username": ctx["ssh_user"], "ownership_confirmed": True,
        "credential": {"kind": "ssh_password", "password": ctx["ssh_password"]},
    })
    if r.status_code != 201:
        ck.add("ssh.register", "FAIL", f"{r.status_code}: {r.text[:200]}")
        return
    server = r.json()
    ctx["ssh_server"] = server
    ck.add("ssh.register", "PASS", f"{server['name']} -> {ctx['ssh_user']}@{ctx['ssh_host']}:{ctx['ssh_port']}")

    def auth_before_pin():
        r = api.post(f"/servers/{server['id']}/test", json={"mode": "auth"})
        assert r.status_code == 409 and r.json()["error"]["code"] == "host_key_unverified", r.text[:200]
        return "refused with host_key_unverified before any pin exists"

    def probe():
        r = api.post(f"/servers/{server['id']}/test", json={"mode": "probe"})
        assert r.status_code == 200, r.text[:300]
        body = r.json()
        assert body["presented_fingerprint"].startswith("SHA256:") and body["requires_pin"] is True, body
        ctx["ssh_fp"] = body["presented_fingerprint"]
        ctx["ssh_key_type"] = body["presented_key_type"]
        return f"presented {body['presented_key_type']} {body['presented_fingerprint']}"

    def pin_wrong():
        r = api.post(f"/servers/{server['id']}/host-key", json={"fingerprint": "SHA256:" + "A" * 43})
        assert r.status_code == 409 and r.json()["error"]["code"] == "fingerprint_mismatch", r.text[:200]
        return "wrong fingerprint rejected (fingerprint_mismatch)"

    def pin():
        r = api.post(f"/servers/{server['id']}/host-key", json={"fingerprint": ctx["ssh_fp"]})
        assert r.status_code == 200, r.text[:300]
        body = r.json()
        assert body["fingerprint"] == ctx["ssh_fp"]
        r2 = api.post(f"/servers/{server['id']}/test", json={"mode": "probe"})
        assert r2.json()["match"] is True and r2.json()["pinned"] is True
        return f"pinned {body['key_type']} {body['fingerprint'][:24]}…"

    def auth():
        r = api.post(f"/servers/{server['id']}/test", json={"mode": "auth"})
        assert r.status_code == 200, f"{r.status_code}: {r.text[:300]}"
        body = r.json()
        assert body["ok"] and body["mode"] == "auth", body
        assert "ubuntu" in (body["os_pretty"] or "").lower(), body
        return f"authenticated; os={body['os_pretty']} kernel={body['kernel']}"

    def audit():
        job = run_audit(api, server["id"])
        assert job["status"] == "completed", job.get("error_message")
        assert job["scan_scope"] == "remote", job["scan_scope"]
        res = results_by_rule(api, job["id"])
        expected = {"SSH-001": "FAIL", "SSH-002": "FAIL", "SSH-003": "PASS", "SSH-005": "FAIL", "SSH-006": "PASS",
                    "SSH-007": "FAIL", "SSH-009": "PASS", "SSH-010": "FAIL", "SSH-011": "FAIL",
                    "SVC-001": "NOT_APPLICABLE", "USR-001": "PASS", "USR-002": "UNKNOWN", "USR-004": "FAIL",
                    "FW-001": "UNKNOWN", "PKG-003": "PASS", "PERM-001": "PASS"}
        mismatches = {k: (v, res[k]["status"]) for k, v in expected.items() if k not in res or res[k]["status"] != v}
        assert not mismatches, f"unexpected statuses (expected, actual): {mismatches}"
        # evidence must point at real collector output; SSHD effective mode comes from sshd -T/-G
        s001 = res["SSH-001"]
        assert s001["evidence"] and s001["evidence"][0]["source"] in ("sshd -T", "sshd -G", "/etc/ssh/sshd_config")
        assert "permitrootlogin" in s001["evidence"][0]["excerpt"].lower()
        u2 = res["USR-002"]
        assert "/etc/shadow" in u2["actual"] and "permission" in u2["actual"].lower(), u2["actual"]
        u4 = res["USR-004"]
        assert "NOPASSWD" in (u4["evidence"][0]["excerpt"] if u4["evidence"] else ""), "sudoers NOPASSWD evidence missing"
        fw = res["FW-001"]
        assert "ufw=unavailable" in fw["actual"] or "firewall tools could not be queried" in fw["actual"], fw["actual"]
        fr = api.get(f"/audits/{job['id']}/results", params={"status": "FAIL", "limit": 50})
        assert fr.status_code == 200 and fr.json()["items"] and all(i["status"] == "FAIL" for i in fr.json()["items"])
        ctx["ssh_audit"] = job
        counts = job["summary"]["counts"]
        return (f"score={job['score']} coverage={job['coverage']}% "
                f"counts={ {k: v for k, v in counts.items() if v} } (16 rule assertions matched; FAIL filter works)")

    def mismatch():
        pg = ctx.get("postgres_container")
        if not pg:
            raise Skip("postgres container not provided (--postgres-container) for the DB-level key swap")
        row = psql_json(ctx, pg, f"SELECT key_type, public_key FROM ssh_host_keys WHERE server_id = '{server['id']}'")
        assert row, "no pinned host key row found"
        try:
            import paramiko
        except Exception as exc:  # noqa: BLE001
            raise Skip(f"paramiko not available in the harness environment: {exc}")
        other = paramiko.Ed25519Key.generate() if hasattr(paramiko.Ed25519Key, "generate") else None
        if other is None:
            from cryptography.hazmat.primitives.asymmetric import ed25519
            raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + raw
            key_type = "ssh-ed25519"
        else:
            blob = other.asbytes()
            key_type = other.get_name()
        b64 = base64.b64encode(blob).decode()
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        psql(ctx, pg, f"UPDATE ssh_host_keys SET public_key='{b64}', fingerprint='{fp}', key_type='{key_type}' "
                      f"WHERE server_id = '{server['id']}'")
        try:
            r = api.post(f"/servers/{server['id']}/test", json={"mode": "auth"})
            assert r.status_code == 409, f"{r.status_code}: {r.text[:200]}"
            err = r.json()["error"]
            assert err["code"] == "host_key_mismatch", err
            presented = (err.get("details") or {}).get("presented_fingerprint")
            assert presented == ctx["ssh_fp"], (presented, ctx["ssh_fp"])
            # the audit path must fail the same way, not connect
            audit_job = api.post(f"/servers/{server['id']}/audits", json={"categories": ["ssh"]})
            assert audit_job.status_code == 202
            final = poll_audit(api, audit_job.json()["id"])
            assert final["status"] == "failed" and "host_key_mismatch" in (final["error_message"] or ""), final["status"]
        finally:
            psql(ctx, pg, f"UPDATE ssh_host_keys SET public_key='{row[0]['public_key']}' "
                          f"WHERE server_id = '{server['id']}'")
        row2 = psql_json(ctx, pg, f"SELECT public_key FROM ssh_host_keys WHERE server_id = '{server['id']}'")
        assert row2[0]["public_key"] == row[0]["public_key"]
        return "auth + audit refused with host_key_mismatch; restored pin"

    ck.run("ssh.auth_requires_pinned_key", auth_before_pin)
    ck.run("ssh.probe_host_key", probe)
    ck.run("ssh.pin_rejects_wrong_fingerprint", pin_wrong)
    ck.run("ssh.pin_verified_key", pin)
    ck.run("ssh.auth_succeeds", auth)
    ck.run("ssh.audit_expected_results", audit)
    ck.run("ssh.host_key_mismatch_refused", mismatch)


def section_reliability(ctx, ck: Checker) -> None:
    api: Api = ctx["admin"]
    worker = ctx.get("worker_container")
    local_server = ctx.get("local_server")
    if not (worker and local_server):
        ck.add("reliability.worker_restart_queue_durability", "SKIP",
               "--worker-container not provided" if not worker else "no local server")
    else:
        def queue_durability():
            docker(["stop", worker], check=True)
            try:
                r = api.post(f"/servers/{local_server['id']}/audits", json={"categories": ["users"]})
                assert r.status_code == 202, r.text[:200]
                aid = r.json()["id"]
                st = api.get(f"/audits/{aid}").json()["status"]
                assert st == "queued", f"expected queued while worker is stopped, got {st}"
            finally:
                docker(["start", worker], check=True)
            final = poll_audit(api, aid, timeout=120)
            assert final["status"] == "completed", final["status"]
            return "job stayed queued while the worker was down, completed after worker start"

        ck.run("reliability.worker_restart_queue_durability", queue_durability)

    ssh_server = ctx.get("ssh_server")
    if ssh_server:
        def cancel_running():
            r = api.post(f"/servers/{ssh_server['id']}/audits", json={})
            assert r.status_code == 202, r.text[:200]
            aid = r.json()["id"]
            saw_running = False
            for _ in range(80):
                st = api.get(f"/audits/{aid}").json()["status"]
                if st == "running":
                    saw_running = True
                    break
                if st not in ("queued",):
                    break
                time.sleep(0.1)
            rc = api.post(f"/audits/{aid}/cancel")
            assert rc.status_code == 200, rc.text[:200]
            final = poll_audit(api, aid)
            assert final["status"] in ("cancelled", "completed"), final["status"]
            return f"cancel requested while {'running' if saw_running else 'queued'}; final={final['status']}"

        ck.run("reliability.cancel_running_audit", cancel_running)

    pg = ctx.get("postgres_container")
    api_container = ctx.get("api_container")
    if not (pg and api_container and local_server):
        ck.add("reliability.stale_job_marked_interrupted", "SKIP", "--postgres-container/--api-container not provided")
    else:
        def stale():
            owner = psql_json(ctx, pg, f"SELECT id FROM users WHERE email = '{ctx['email']}'")[0]["id"]
            jid = str(uuid.uuid4())
            psql(ctx, pg, "INSERT INTO audit_jobs (id, server_id, owner_id, status, categories, progress, total_rules, "
                          "executed_rules, scan_scope, summary, cancel_requested, created_at, started_at, heartbeat_at) "
                          f"VALUES ('{jid}', '{local_server['id']}', '{owner}', 'running', '[\"ssh\"]'::jsonb, 10, 11, 1, "
                          "'', '{}'::jsonb, false, now(), now(), now() - interval '10 minutes')")
            docker(["restart", api_container], check=True)
            wait_readyz(ctx["base_url"])
            st = api.get(f"/audits/{jid}").json()
            assert st["status"] == "interrupted", f"{st['status']} ({st.get('error_message')})"
            r = api.post(f"/audits/{jid}/retry")
            assert r.status_code == 202, r.text[:200]
            final = poll_audit(api, jid)
            assert final["status"] == "completed", final["status"]
            return "stale running job -> interrupted on API start -> retried -> completed"

        ck.run("reliability.stale_job_marked_interrupted", stale)

    pg = ctx.get("postgres_container")
    redis_c = ctx.get("redis_container")
    if not (pg and redis_c):
        ck.add("reliability.postgres_restart", "SKIP", "containers not provided")
        ck.add("reliability.redis_restart", "SKIP", "containers not provided")
    else:
        def postgres_restart():
            docker(["restart", pg], check=True)
            wait_readyz(ctx["base_url"], timeout=90)
            api.login(ctx["email"], ctx["password"])
            r = api.get("/servers")
            assert r.status_code == 200, r.text[:200]
            return f"readyz recovered; {r.json()['total']} servers listed"

        def redis_restart():
            docker(["restart", redis_c], check=True)
            wait_readyz(ctx["base_url"], timeout=60)
            api.login(ctx["email"], ctx["password"])
            if local_server:
                job = run_audit(api, local_server["id"], ["users"])
                assert job["status"] == "completed", job["status"]
                return "queue and API worked after Redis restart; audit completed"
            return "readyz recovered after Redis restart"

        ck.run("reliability.postgres_restart", postgres_restart)
        ck.run("reliability.redis_restart", redis_restart)


def section_security(ctx, ck: Checker) -> None:
    api: Api = ctx["admin"]
    base = ctx["base_url"]

    def unauth():
        r = httpx.get(base + "/api/v1/servers", timeout=15)
        assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated", r.text[:200]
        return "GET /api/v1/servers without a session -> 401"

    def csrf():
        other = api.clone_with_cookies()
        other.http.headers.pop("X-CSRF-Token", None)
        r = other.post("/servers", json={"name": "csrf-should-fail", "kind": "local", "ownership_confirmed": True})
        assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_failed", r.text[:200]
        return "mutation without X-CSRF-Token -> 403 csrf_failed"

    def metadata():
        r = api.post("/servers", json={"name": f"md-{uuid.uuid4().hex[:5]}", "kind": "remote", "hostname": "169.254.169.254",
                                       "port": 22, "ssh_username": "audit", "ownership_confirmed": True,
                                       "credential": {"kind": "ssh_password", "password": "x-Passw0rd-123"}})
        assert r.status_code == 422 and r.json()["error"]["code"] == "target_not_allowed", r.text[:200]
        return "metadata address refused (target_not_allowed)"

    def loopback():
        r = api.post("/servers", json={"name": f"lo-{uuid.uuid4().hex[:5]}", "kind": "remote", "hostname": "127.0.0.1",
                                       "port": 22, "ssh_username": "audit", "ownership_confirmed": True,
                                       "credential": {"kind": "ssh_password", "password": "x-Passw0rd-123"}})
        assert r.status_code == 422 and r.json()["error"]["code"] == "loopback_not_allowed", r.text[:200]
        return "loopback refused with default policy (loopback_not_allowed)"

    def scheme():
        for bad in ("http://ssh-target", "ssh-target;id", "user@ssh-target"):
            r = api.post("/servers", json={"name": f"bad-{uuid.uuid4().hex[:5]}", "kind": "remote", "hostname": bad,
                                           "port": 22, "ssh_username": "audit", "ownership_confirmed": True,
                                           "credential": {"kind": "ssh_password", "password": "x-Passw0rd-123"}})
            assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_hostname", (bad, r.text[:200])
        return "scheme / userinfo / shell characters rejected (invalid_hostname)"

    stamp = uuid.uuid4().hex[:5]

    def viewer():
        r = api.post("/users", json={"email": f"viewer-{stamp}@example.com", "password": "Viewer-Passw0rd-1",
                                     "display_name": "Viewer", "role": "viewer"})
        assert r.status_code == 201, r.text[:200]
        v = Api(base)
        v.login(f"viewer-{stamp}@example.com", "Viewer-Passw0rd-1")
        assert v.get("/servers").status_code == 200
        r = v.post("/servers", json={"name": "nope", "kind": "local", "ownership_confirmed": True})
        assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden", r.text[:200]
        r = v.post("/audits/00000000-0000-0000-0000-000000000000/retry")
        assert r.status_code == 403
        return "viewer reads but every mutation is 403"

    def analyst_isolation():
        for tag in ("a", "b"):
            r = api.post("/users", json={"email": f"analyst-{tag}-{stamp}@example.com", "password": "Analyst-Passw0rd-1",
                                         "display_name": tag, "role": "analyst"})
            assert r.status_code == 201, r.text[:200]
        a = Api(base)
        a.login(f"analyst-a-{stamp}@example.com", "Analyst-Passw0rd-1")
        b = Api(base)
        b.login(f"analyst-b-{stamp}@example.com", "Analyst-Passw0rd-1")
        s = create_local_server(a, f"a-private-{stamp}")
        assert b.get(f"/servers/{s['id']}").status_code == 404
        assert b.get("/servers").json()["total"] == 0
        r = b.post(f"/servers/{s['id']}/audits", json={})
        assert r.status_code == 404
        return "analyst B gets 404 for analyst A's server, audit and list"

    def validation_no_echo():
        c = httpx.Client(base_url=base, timeout=30)
        secret = "Echo-Me-Not-Secret-99"
        r = c.post("/api/v1/auth/login", json={"email": "not-an-email", "password": secret})
        assert r.status_code == 422 and secret not in r.text, r.text[:200]
        return "422 validation error does not echo the submitted password"

    def headers():
        r = httpx.get(base + "/healthz", timeout=15)
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("referrer-policy") == "no-referrer"
        r2 = httpx.get(base + "/api/v1/servers", timeout=15)
        assert r2.headers.get("cache-control") == "no-store"
        return "nosniff, X-Frame-Options DENY, Referrer-Policy, Cache-Control no-store"

    def sqli_search():
        r = api.get("/servers", params={"search": "'; DROP TABLE servers;--"})
        assert r.status_code == 200, r.text[:200]
        r2 = api.get("/servers")
        assert r2.status_code == 200 and "items" in r2.json()
        return "SQL metacharacters in search are treated as data"

    def secrets_not_leaked():
        logs = api.get("/audit-logs", params={"limit": 200}).json()
        blob = json.dumps(logs)
        for secret in (ctx["password"], ctx.get("ssh_password") or "___none___",
                       ctx["admin"].http.cookies.get("sc_session") or "___none___"):
            assert secret not in blob, "secret found in audit log!"
        servers = api.get("/servers", params={"limit": 200}).text
        assert (ctx.get("ssh_password") or "___none___") not in servers
        assert "password" not in servers.lower()
        return "passwords and session tokens absent from audit log and server payloads"

    ck.run("security.unauthenticated_401", unauth)
    ck.run("security.csrf_required", csrf)
    ck.run("security.ssrf_metadata_refused", metadata)
    ck.run("security.ssrf_loopback_refused", loopback)
    ck.run("security.hostname_validation", scheme)
    ck.run("security.rbac_viewer_read_only", viewer)
    ck.run("security.ownership_isolation", analyst_isolation)
    ck.run("security.validation_no_secret_echo", validation_no_echo)
    ck.run("security.headers", headers)
    ck.run("security.sql_injection_search", sqli_search)
    ck.run("security.no_secrets_in_logs_or_responses", secrets_not_leaked)


# --------------------------------------------------------------------------- docker/psql helpers
def docker(args: list[str], check: bool = False) -> subprocess.CompletedProcess:
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
    if check and proc.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)} failed: {proc.stderr[-300:]}")
    return proc


def psql(ctx, container: str, sql: str) -> None:
    proc = docker(["exec", "-i", container, "psql", "-U", "securecheck", "-d", "securecheck", "-v",
                   "ON_ERROR_STOP=1", "-c", sql])
    if proc.returncode != 0:
        raise AssertionError(f"psql failed: {proc.stderr[-300:]}")


def psql_json(ctx, container: str, sql: str) -> list[dict]:
    proc = docker(["exec", "-i", container, "psql", "-U", "securecheck", "-d", "securecheck", "-At", "-c",
                   f"SELECT coalesce(json_agg(t), '[]'::json) FROM ({sql}) t"])
    if proc.returncode != 0:
        raise AssertionError(f"psql failed: {proc.stderr[-300:]}")
    out = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "[]"
    return json.loads(out)


def discover_container(service: str, project: str = "securecheck") -> str | None:
    proc = docker(["ps", "--filter", f"label=com.docker.compose.service={service}",
                   "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.Names}}"])
    name = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else None
    return name or None


def wait_readyz(base_url: str, timeout: float = 90.0) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            r = httpx.get(base_url + "/readyz", timeout=5)
            if r.status_code == 200:
                return
            last = f"{r.status_code} {r.text[:120]}"
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(1.5)
    raise AssertionError(f"readyz did not recover within {timeout}s ({last})")


def main() -> int:
    ap = argparse.ArgumentParser(description="SecureCheck live integration harness")
    ap.add_argument("--base-url", default="http://127.0.0.1:8080")
    ap.add_argument("--email", default="admin@example.com")
    ap.add_argument("--password", default="")
    ap.add_argument("--ssh-host", default="")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-user", default="audit")
    ap.add_argument("--ssh-password", default="")
    ap.add_argument("--worker-container", default="")
    ap.add_argument("--api-container", default="")
    ap.add_argument("--postgres-container", default="")
    ap.add_argument("--redis-container", default="")
    ap.add_argument("--compose-project", default="")
    ap.add_argument("--sections", default="api,local,ssh,reliability,security")
    args = ap.parse_args()

    if not args.password:
        print("--password is required", file=sys.stderr)
        return 2
    if args.compose_project:
        for attr, service in (("worker_container", "worker"), ("api_container", "api"),
                              ("postgres_container", "postgres"), ("redis_container", "redis")):
            if not getattr(args, attr):
                setattr(args, attr, discover_container(service, args.compose_project) or "")

    ctx = {
        "base_url": args.base_url.rstrip("/"), "email": args.email, "password": args.password,
        "admin": Api(args.base_url),
        "ssh_host": args.ssh_host, "ssh_port": args.ssh_port, "ssh_user": args.ssh_user,
        "ssh_password": args.ssh_password,
        "worker_container": args.worker_container, "api_container": args.api_container,
        "postgres_container": args.postgres_container, "redis_container": args.redis_container,
    }
    ck = Checker()
    sections = [s.strip() for s in args.sections.split(",") if s.strip()]
    funcs = {"api": section_api, "local": section_local, "ssh": section_ssh,
             "reliability": section_reliability, "security": section_security}
    started = now_iso()
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    log_path = ARTIFACTS / f"integration-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.log"
    orig_print = print

    class _Tee:
        def __init__(self, fh):
            self.fh = fh

        def write(self, s):
            sys.__stdout__.write(s)
            self.fh.write(s)

        def flush(self):
            sys.__stdout__.flush()
            self.fh.flush()

    with open(log_path, "w", encoding="utf-8") as fh:
        sys.stdout = _Tee(fh)
        try:
            for s in sections:
                if s not in funcs:
                    ck.add(f"section.{s}", "SKIP", "unknown section")
                    continue
                print(f"\n=== section: {s} ===", flush=True)
                funcs[s](ctx, ck)
        finally:
            sys.stdout = sys.__stdout__
    counts = ck.counts()
    summary = {"started_at": started, "finished_at": now_iso(), "base_url": args.base_url,
               "sections": sections, "counts": counts, "checks": ck.items,
               "reality": {
                   "deployment": "docker compose stack on this machine (api, worker, postgres, redis, nginx frontend)",
                   "ssh_target": args.ssh_host or None,
                   "note": "SSH target is a containerised sshd testbed, not a rented VPS; systemd is absent there "
                           "so service rules are NOT_APPLICABLE.",
               }}
    json_path = log_path.with_suffix(".json")
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    orig_print(f"\nSUMMARY: {counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped")
    orig_print(f"log: {log_path}\nsummary: {json_path}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
