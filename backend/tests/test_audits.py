"""Audit lifecycle tests: creation, eager worker, results, findings, retries, cancellation, recovery."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from securecheck.worker.tasks import recover_stale_jobs

from conftest import create_local_server, fetch_one, run_local_audit, run_sql


def _admin_id() -> str:
    return str(fetch_one("SELECT id FROM users WHERE email = 'admin@example.com'")[0])


async def test_full_audit_completes_with_results_findings_and_summary(admin):
    server = await create_local_server(admin, "audit-local")
    r = await admin.post(f"/api/v1/servers/{server['id']}/audits", json={})
    assert r.status_code == 202
    job = r.json()
    assert job["status"] == "completed"  # eager Celery runs inline in tests
    assert job["progress"] == 100 and job["executed_rules"] == job["total_rules"] == 27
    assert job["score"] is not None and 0 <= job["score"] <= 100
    assert job["coverage"] is not None
    assert job["scan_scope"] == "container"
    assert job["summary"]["counts"]["PASS"] + job["summary"]["counts"]["FAIL"] + \
        job["summary"]["counts"]["UNKNOWN"] + job["summary"]["counts"]["ERROR"] + \
        job["summary"]["counts"]["NOT_APPLICABLE"] == 27
    assert job["summary"]["weights"] == {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
    assert "score = 100" in job["summary"]["formula"]

    results = (await admin.get(f"/api/v1/audits/{job['id']}/results", params={"limit": 200})).json()
    assert results["total"] == 27
    for res in results["items"]:
        assert res["status"] in ("PASS", "FAIL", "UNKNOWN", "ERROR", "NOT_APPLICABLE")
        assert res["rule_id"].startswith(("SSH-", "FW-", "USR-", "PKG-", "SVC-", "PERM-"))
        if res["status"] in ("PASS", "FAIL"):
            assert res["evidence"], res["rule_id"]
            assert all(e["source"] for e in res["evidence"])

    findings = (await admin.get("/api/v1/findings")).json()
    attention = job["summary"]["counts"]["FAIL"] + job["summary"]["counts"]["UNKNOWN"] + \
        job["summary"]["counts"]["ERROR"]
    assert findings["total"] == attention

    audit_findings = (await admin.get(f"/api/v1/audits/{job['id']}/findings")).json()
    assert len(audit_findings) == attention
    assert all(f["status"] in ("FAIL", "UNKNOWN", "ERROR") for f in audit_findings)


async def test_audit_categories_filter(admin):
    server = await create_local_server(admin, "audit-cats")
    job = await run_local_audit(admin, server["id"], ["ssh", "users"])
    assert job["categories"] == ["ssh", "users"]
    assert job["total_rules"] == 15  # 11 ssh + 4 users
    results = (await admin.get(f"/api/v1/audits/{job['id']}/results", params={"limit": 200})).json()
    assert {r["category"] for r in results["items"]} == {"ssh", "users"}


async def test_findings_lifecycle_first_last_seen(admin):
    server = await create_local_server(admin, "audit-findings")
    j1 = await run_local_audit(admin, server["id"], ["files"])
    f1 = (await admin.get(f"/api/v1/audits/{j1['id']}/findings")).json()
    rows1 = {f["rule_id"]: fetch_one("SELECT first_seen_at, last_seen_at, times_seen, status FROM findings "
                                     "WHERE rule_id = %s", (f["rule_id"],)) for f in f1}
    j2 = await run_local_audit(admin, server["id"], ["files"])
    f2 = (await admin.get(f"/api/v1/audits/{j2['id']}/findings")).json()
    assert {f["rule_id"] for f in f1} == {f["rule_id"] for f in f2}
    for rule_id in {f["rule_id"] for f in f2}:
        first, last, times, status = fetch_one(
            "SELECT first_seen_at, last_seen_at, times_seen, status FROM findings WHERE rule_id = %s", (rule_id,))
        earlier = rows1[rule_id]
        assert status == "open"
        assert first == earlier[0]          # first_seen preserved
        assert last >= earlier[1]           # last_seen advanced
        assert times >= 2


async def test_audit_in_progress_is_deduplicated(admin):
    server = await create_local_server(admin, "audit-dedupe")
    run_sql("INSERT INTO audit_jobs (id, server_id, owner_id, status, categories, progress, total_rules, "
            "executed_rules, scan_scope, summary, cancel_requested, created_at) "
            "VALUES (gen_random_uuid(), %s, %s, 'queued', '[\"ssh\"]'::jsonb, 0, 11, 0, '', '{}'::jsonb, false, now())",
            (server["id"], _admin_id()))
    r = await admin.post(f"/api/v1/servers/{server['id']}/audits", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "audit_in_progress"
    queued_id = fetch_one("SELECT id FROM audit_jobs WHERE status = 'queued'")[0]
    # a queued audit can be cancelled, then a new one is accepted
    r = await admin.post(f"/api/v1/audits/{queued_id}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    r = await admin.post(f"/api/v1/servers/{server['id']}/audits", json={"categories": ["users"]})
    assert r.status_code == 202 and r.json()["status"] == "completed"


async def test_retry_only_failed_interrupted_cancelled(admin):
    server = await create_local_server(admin, "audit-retry")
    job = await run_local_audit(admin, server["id"], ["users"])
    r = await admin.post(f"/api/v1/audits/{job['id']}/retry")
    assert r.status_code == 409 and r.json()["error"]["code"] == "audit_not_retryable"
    run_sql("UPDATE audit_jobs SET status = 'interrupted', error_message = 'simulated', finished_at = now() "
            "WHERE id = %s", (job["id"],))
    r = await admin.post(f"/api/v1/audits/{job['id']}/retry")
    assert r.status_code == 202 and r.json()["status"] == "completed"
    assert r.json()["executed_rules"] == 4


async def test_failed_audit_records_error_and_server_status(admin):
    body = {"name": "remote-no-key", "kind": "remote", "hostname": "127.0.0.1", "port": 1,
            "ssh_username": "audit", "ownership_confirmed": True,
            "credential": {"kind": "ssh_password", "password": "S3cret-Remote-Pass"}}
    r = await admin.post("/api/v1/servers", json=body)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    r = await admin.post(f"/api/v1/servers/{sid}/audits", json={})
    assert r.status_code == 202
    job = r.json()
    assert job["status"] == "failed"
    assert "host_key_unverified" in (job["error_message"] or "")
    detail = (await admin.get(f"/api/v1/servers/{sid}")).json()
    assert detail["connection_status"] == "host_key_unverified"


async def test_delete_audit_rules(admin):
    server = await create_local_server(admin, "audit-delete")
    job = await run_local_audit(admin, server["id"], ["users"])
    assert (await admin.delete(f"/api/v1/audits/{job['id']}")).status_code == 204
    assert (await admin.get(f"/api/v1/audits/{job['id']}")).status_code == 404
    assert fetch_one("SELECT count(*) FROM audit_results WHERE audit_id = %s", (job["id"],))[0] == 0


async def test_cancel_running_audit_sets_flag(admin):
    server = await create_local_server(admin, "audit-cancel")
    run_sql("INSERT INTO audit_jobs (id, server_id, owner_id, status, categories, progress, total_rules, "
            "executed_rules, scan_scope, summary, cancel_requested, created_at, started_at, heartbeat_at) "
            "VALUES (gen_random_uuid(), %s, %s, 'running', '[\"ssh\"]'::jsonb, 10, 11, 1, '', '{}'::jsonb, false, "
            "now(), now(), now())", (server["id"], _admin_id()))
    job_id = fetch_one("SELECT id FROM audit_jobs WHERE status = 'running'")[0]
    r = await admin.post(f"/api/v1/audits/{job_id}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "running"   # worker picks up the flag
    assert fetch_one("SELECT cancel_requested FROM audit_jobs WHERE id = %s", (job_id,))[0] is True
    r = await admin.delete(f"/api/v1/audits/{job_id}")
    assert r.status_code == 409 and r.json()["error"]["code"] == "audit_active"


async def test_worker_restart_marks_stale_jobs_interrupted(admin, settings):
    server = await create_local_server(admin, "audit-stale")
    server2 = await create_local_server(admin, "audit-fresh")
    old = datetime.now(timezone.utc) - timedelta(seconds=settings.stale_job_seconds + 60)
    run_sql("INSERT INTO audit_jobs (id, server_id, owner_id, status, categories, progress, total_rules, "
            "executed_rules, scan_scope, summary, cancel_requested, created_at, started_at, heartbeat_at) "
            "VALUES (gen_random_uuid(), %s, %s, 'running', '[\"ssh\"]'::jsonb, 10, 11, 1, '', '{}'::jsonb, false, "
            "now(), now(), %s)", (server["id"], _admin_id(), old))
    run_sql("INSERT INTO audit_jobs (id, server_id, owner_id, status, categories, progress, total_rules, "
            "executed_rules, scan_scope, summary, cancel_requested, created_at, started_at, heartbeat_at) "
            "VALUES (gen_random_uuid(), %s, %s, 'running', '[\"ssh\"]'::jsonb, 10, 11, 1, '', '{}'::jsonb, false, "
            "now(), now(), now())", (server2["id"], _admin_id()))
    count = recover_stale_jobs(settings)
    assert count == 1
    stale = (await admin.get("/api/v1/audits", params={"status": "interrupted"})).json()
    fresh = (await admin.get("/api/v1/audits", params={"status": "running"})).json()
    assert stale["total"] == 1 and "interrupted" in stale["items"][0]["error_message"]
    assert fresh["total"] == 1
    # interrupted jobs can be retried
    r = await admin.post(f"/api/v1/audits/{stale['items'][0]['id']}/retry")
    assert r.status_code == 202


async def test_compare_two_audits_and_reject_different_servers(admin):
    s1 = await create_local_server(admin, "cmp-1")
    s2 = await create_local_server(admin, "cmp-2")
    a1 = await run_local_audit(admin, s1["id"], ["users"])
    a2 = await run_local_audit(admin, s1["id"], ["users"])
    r = await admin.get(f"/api/v1/audits/{a1['id']}/compare/{a2['id']}")
    assert r.status_code == 200
    body = r.json()
    assert len(body["entries"]) == 4
    assert body["counts"]["unchanged"] == 4
    assert body["before_score"] == a1["score"] and body["after_score"] == a2["score"]

    a3 = await run_local_audit(admin, s2["id"], ["users"])
    r = await admin.get(f"/api/v1/audits/{a1['id']}/compare/{a3['id']}")
    assert r.status_code == 422 and r.json()["error"]["code"] == "different_servers"


async def test_audit_list_pagination_and_filters(admin):
    server = await create_local_server(admin, "list-audits")
    for _ in range(3):
        await run_local_audit(admin, server["id"], ["users"])
    r = await admin.get("/api/v1/audits", params={"limit": 2, "offset": 0})
    assert r.json()["total"] == 3 and len(r.json()["items"]) == 2
    r = await admin.get("/api/v1/audits", params={"server_id": server["id"], "status": "completed"})
    assert r.json()["total"] == 3
    r = await admin.get("/api/v1/audits", params={"status": "failed"})
    assert r.json()["total"] == 0
    first = (await admin.get("/api/v1/audits")).json()["items"][0]
    assert first["server_name"] == "list-audits"
