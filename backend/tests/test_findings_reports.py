"""Findings, reports and finding lifecycle tests."""
from __future__ import annotations

import hashlib
import json
import uuid

from securecheck.db.session import get_sync_sessionmaker
from securecheck.models import Finding
from securecheck.services import findings_logic
from securecheck.services.findings_logic import apply_findings

from conftest import create_local_server, fetch_one, make_user, run_local_audit, run_sql, session_for


async def test_finding_filters_detail_and_search(admin):
    server = await create_local_server(admin, "findings-local")
    job = await run_local_audit(admin, server["id"], ["ssh", "users", "services", "files"])
    all_open = (await admin.get("/api/v1/findings", params={"limit": 200})).json()
    assert all_open["total"] > 0
    items = all_open["items"]
    assert all(f["status"] == "open" for f in items)
    assert all(f["result_status"] in ("FAIL", "UNKNOWN", "ERROR") for f in items)
    sev = {f["severity"] for f in items}
    one = items[0]
    r = await admin.get("/api/v1/findings", params={"severity": one["severity"]})
    assert all(f["severity"] == one["severity"] for f in r.json()["items"])
    r = await admin.get("/api/v1/findings", params={"category": "ssh"})
    assert r.json()["total"] >= 1 and all(f["category"] == "ssh" for f in r.json()["items"])
    r = await admin.get("/api/v1/findings", params={"server_id": server["id"]})
    assert r.json()["total"] == all_open["total"]
    r = await admin.get("/api/v1/findings", params={"q": one["rule_id"]})
    assert r.json()["total"] >= 1 and any(f["rule_id"] == one["rule_id"] for f in r.json()["items"])
    r = await admin.get("/api/v1/findings", params={"status": "resolved"})
    assert r.json()["total"] == 0
    detail = (await admin.get(f"/api/v1/findings/{one['id']}")).json()
    assert detail["server_name"] == "findings-local"
    assert detail["evidence"] == one["evidence"]
    assert detail["first_seen_at"] and detail["last_seen_at"]
    assert detail["recommendation"]


async def test_findings_are_ownership_scoped(app, admin):
    await make_user(admin, "other@example.com", "analyst", "User-Passw0rd-123")
    server = await create_local_server(admin, "findings-admin")
    await run_local_audit(admin, server["id"], ["users"])
    async with session_for(app, "other@example.com", "User-Passw0rd-123") as other:
        # analysts only see resources they own; the admin-owned findings are invisible to them
        r = await other.get("/api/v1/findings")
        assert r.json()["total"] == 0


async def test_report_generation_json_and_pdf(admin, settings):
    server = await create_local_server(admin, "report-local")
    job = await run_local_audit(admin, server["id"], ["ssh", "files"])
    r = await admin.post("/api/v1/reports", json={"audit_id": job["id"], "format": "json"})
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["format"] == "json" and rep["status"] == "ready" and rep["size_bytes"] > 1000
    assert rep["metadata"]["report_schema"] == "securecheck.report/1"
    assert rep["metadata"]["score"] == job["score"]
    assert rep["metadata"]["scan_scope"] == "container"
    assert rep["metadata"]["server_name"] == "report-local"
    dl = await admin.get(rep["download_url"])
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/json")
    assert hashlib.sha256(dl.content).hexdigest() == rep["sha256"]
    payload = dl.json()
    assert payload["report_schema"] == "securecheck.report/1"
    assert payload["target"]["scan_scope"] == "container"
    assert payload["assessment"]["score"] == job["score"]
    assert payload["assessment"]["coverage"] == job["coverage"]
    assert len(payload["results"]) == job["total_rules"]
    assert payload["limitations"]
    assert payload["generated_by"] == "admin@example.com"
    assert "score = 100" in payload["assessment"]["formula"]

    r = await admin.post("/api/v1/reports", json={"audit_id": job["id"], "format": "pdf"})
    assert r.status_code == 201
    pdf = r.json()
    dl = await admin.get(pdf["download_url"])
    assert dl.status_code == 200 and dl.headers["content-type"] == "application/pdf"
    assert dl.content.startswith(b"%PDF-") and len(dl.content) == pdf["size_bytes"]
    assert hashlib.sha256(dl.content).hexdigest() == pdf["sha256"]

    listing = await admin.get("/api/v1/reports", params={"audit_id": job["id"]})
    assert listing.json()["total"] == 2
    one = await admin.get(f"/api/v1/reports/{rep['id']}")
    assert one.json()["id"] == rep["id"]


async def test_report_requires_completed_audit(admin):
    server = await create_local_server(admin, "report-pending")
    run_sql("INSERT INTO audit_jobs (id, server_id, owner_id, status, categories, progress, total_rules, "
            "executed_rules, scan_scope, summary, cancel_requested, created_at) "
            "VALUES (gen_random_uuid(), %s, (SELECT id FROM users LIMIT 1), 'queued', '[\"ssh\"]'::jsonb, 0, 11, "
            "0, '', '{}'::jsonb, false, now())", (server["id"],))
    job_id = fetch_one("SELECT id FROM audit_jobs WHERE status = 'queued'")[0]
    r = await admin.post("/api/v1/reports", json={"audit_id": str(job_id), "format": "json"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "audit_not_completed"
    r = await admin.post("/api/v1/reports", json={"audit_id": str(uuid.uuid4()), "format": "json"})
    assert r.status_code == 404
    r = await admin.post("/api/v1/reports", json={"audit_id": str(job_id), "format": "html"})
    assert r.status_code == 422


async def test_finding_lifecycle_resolve_and_reopen(admin, settings):
    server = await create_local_server(admin, "lifecycle")
    job = await run_local_audit(admin, server["id"], ["ssh"])
    audit_id = uuid.UUID(job["id"])
    server_id = uuid.UUID(server["id"])
    run_sql("DELETE FROM findings WHERE server_id = %s", (server["id"],))
    creator = get_sync_sessionmaker(settings)
    from securecheck_scanner.models import RuleResult, Severity, Status
    from securecheck_scanner.models import utcnow

    def mk(rule_id, status, severity=Severity.high):
        return RuleResult(rule_id=rule_id, rule_name=rule_id, category="ssh", severity=severity, status=status,
                          title=f"{rule_id} title", description="d", expected="e", actual=f"actual {status.value}",
                          evidence=[], recommendation="r", checked_at=utcnow())

    with creator() as db:
        # 1. open (FAIL)
        stats = apply_findings(db, server_id, audit_id, [mk("SSH-001", Status.FAIL), mk("SSH-002", Status.PASS)])
        db.commit()
        f = db.query(Finding).filter_by(server_id=server_id, rule_id="SSH-001").one()
        assert f.status == "open" and f.result_status == "FAIL" and f.times_seen == 1
        first_seen = f.first_seen_at
        assert stats["opened"] + stats["refreshed"] >= 0
        # 2. refresh (still FAIL)
        apply_findings(db, server_id, audit_id, [mk("SSH-001", Status.FAIL), mk("SSH-002", Status.PASS)])
        db.commit()
        f = db.query(Finding).filter_by(server_id=server_id, rule_id="SSH-001").one()
        assert f.status == "open" and f.times_seen == 2 and f.first_seen_at == first_seen
        # 3. resolve (PASS)
        stats = apply_findings(db, server_id, audit_id, [mk("SSH-001", Status.PASS), mk("SSH-002", Status.PASS)])
        db.commit()
        f = db.query(Finding).filter_by(server_id=server_id, rule_id="SSH-001").one()
        assert f.status == "resolved" and f.resolved_at is not None and stats["resolved"] == 1
        # 4. reopen (UNKNOWN is an attention status)
        apply_findings(db, server_id, audit_id, [mk("SSH-001", Status.UNKNOWN), mk("SSH-002", Status.PASS)])
        db.commit()
        f = db.query(Finding).filter_by(server_id=server_id, rule_id="SSH-001").one()
        assert f.status == "open" and f.resolved_at is None and f.result_status == "UNKNOWN"
        assert f.first_seen_at != first_seen  # reopened findings get a fresh first_seen
    # API view: resolved findings are hidden from the default (open) list
    r = await admin.get("/api/v1/findings", params={"status": "open"})
    assert all(f["status"] == "open" for f in r.json()["items"])


async def test_rules_catalogue_is_read_only(admin):
    r = await admin.get("/api/v1/rules", params={"category": "ssh"})
    assert r.json()["total"] == 11
    one = await admin.get("/api/v1/rules/SSH-001")
    assert one.json()["handler"] == "ssh_root_login" and one.json()["enabled"] is True
    assert "PermitRootLogin" in one.json()["expected"]
    assert (await admin.get("/api/v1/rules/NOPE-999")).status_code == 404
    for method, path in (("POST", "/api/v1/rules"), ("PATCH", "/api/v1/rules/SSH-001"),
                         ("PUT", "/api/v1/rules/SSH-001"), ("DELETE", "/api/v1/rules/SSH-001")):
        r = await admin.request(method, path, json={})
        assert r.status_code in (404, 405), (method, path, r.status_code)


async def test_audit_log_records_mutations(admin):
    server = await create_local_server(admin, "logged")
    r = await admin.get("/api/v1/audit-logs", params={"limit": 100})
    actions = [a["action"] for a in r.json()["items"]]
    assert "server.create" in actions and "auth.login" in actions
    entry = next(a for a in r.json()["items"] if a["action"] == "server.create")
    assert entry["resource_type"] == "server" and entry["resource_id"] == server["id"]
    assert entry["ip_address"]
    await run_local_audit(admin, server["id"], ["users"])
    r = await admin.get("/api/v1/audit-logs", params={"action": "audit.create"})
    assert r.json()["total"] == 1
    r = await admin.get("/api/v1/audit-logs", params={"action": "report.create"})
    assert r.json()["total"] == 0
