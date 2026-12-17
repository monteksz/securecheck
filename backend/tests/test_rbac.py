"""RBAC and ownership isolation tests (enforced server-side, never by frontend filtering)."""
from __future__ import annotations

from conftest import (ADMIN_EMAIL, ADMIN_PASSWORD, create_local_server, make_user, run_local_audit, session_for)

VIEWER = "viewer@example.com"
ANALYST = "analyst@example.com"
ANALYST2 = "analyst2@example.com"
PWD = "User-Passw0rd-123"


async def _seed_users(admin):
    await make_user(admin, VIEWER, "viewer", PWD)
    await make_user(admin, ANALYST, "analyst", PWD)
    await make_user(admin, ANALYST2, "analyst", PWD)


async def test_every_route_requires_authentication(client):
    routes = [("GET", "/api/v1/servers"), ("GET", "/api/v1/audits"), ("GET", "/api/v1/findings"),
              ("GET", "/api/v1/reports"), ("GET", "/api/v1/rules"), ("GET", "/api/v1/settings"),
              ("GET", "/api/v1/users"), ("GET", "/api/v1/audit-logs")]
    for method, path in routes:
        r = await client.request(method, path)
        assert r.status_code == 401, (method, path, r.status_code)


async def test_viewer_is_read_only(app, admin):
    await _seed_users(admin)
    server = await create_local_server(admin, "admin-local")
    audit = await run_local_audit(admin, server["id"])

    async with session_for(app, VIEWER, PWD) as v:
        assert (await v.get("/api/v1/servers")).status_code == 200
        assert (await v.get(f"/api/v1/servers/{server['id']}")).status_code == 200
        assert (await v.get("/api/v1/audits")).status_code == 200
        assert (await v.get(f"/api/v1/audits/{audit['id']}")).status_code == 200
        assert (await v.get("/api/v1/findings")).status_code == 200
        assert (await v.get("/api/v1/rules")).status_code == 200
        assert (await v.get("/api/v1/settings")).status_code == 200
        assert (await v.get("/api/v1/reports")).status_code == 200
        attempts = [
            ("POST", "/api/v1/servers", {"name": "x", "kind": "local", "ownership_confirmed": True}),
            ("POST", f"/api/v1/servers/{server['id']}/audits", {}),
            ("POST", f"/api/v1/servers/{server['id']}/test", {"mode": "probe"}),
            ("POST", "/api/v1/reports", {"audit_id": audit["id"], "format": "json"}),
            ("POST", f"/api/v1/audits/{audit['id']}/retry", {}),
            ("DELETE", f"/api/v1/servers/{server['id']}", None),
            ("DELETE", f"/api/v1/audits/{audit['id']}", None),
            ("POST", "/api/v1/users", {"email": "x@example.com", "password": "Passw0rd-Passw0rd",
                                       "display_name": "x", "role": "admin"}),
            ("GET", "/api/v1/users", None),
            ("GET", "/api/v1/audit-logs", None),
        ]
        for method, path, body in attempts:
            r = await v.request(method, path, json=body)
            assert r.status_code == 403, (method, path, r.status_code, r.text)
            assert r.json()["error"]["code"] == "forbidden"


async def test_analyst_can_operate_but_not_administrate(app, admin):
    await _seed_users(admin)
    async with session_for(app, ANALYST, PWD) as a:
        server = await create_local_server(a, "analyst-local")
        r = await a.post(f"/api/v1/servers/{server['id']}/test", json={"mode": "probe"})
        assert r.status_code == 200
        audit = await run_local_audit(a, server["id"], ["users"])
        assert audit["status"] == "completed"
        r = await a.post("/api/v1/reports", json={"audit_id": audit["id"], "format": "json"})
        assert r.status_code == 201
        # admin-only operations
        assert (await a.post("/api/v1/users", json={"email": "z@example.com", "password": "Passw0rd-Passw0rd",
                                                    "display_name": "z", "role": "viewer"})).status_code == 403
        assert (await a.get("/api/v1/audit-logs")).status_code == 403
        assert (await a.delete(f"/api/v1/servers/{server['id']}")).status_code == 403
        assert (await a.delete(f"/api/v1/audits/{audit['id']}")).status_code == 403


async def test_ownership_isolation_between_users(app, admin):
    await _seed_users(admin)
    async with session_for(app, ANALYST, PWD) as a1:
        server = await create_local_server(a1, "a1-private")
        audit = await run_local_audit(a1, server["id"], ["users"])
        report = (await a1.post("/api/v1/reports", json={"audit_id": audit["id"], "format": "json"})).json()
        findings = (await a1.get("/api/v1/findings")).json()["items"]
        assert findings, "expected the local audit to produce at least one finding"
        finding_id = findings[0]["id"]

    async with session_for(app, ANALYST2, PWD) as a2:
        assert (await a2.get("/api/v1/servers")).json()["total"] == 0
        assert (await a2.get("/api/v1/audits")).json()["total"] == 0
        assert (await a2.get("/api/v1/findings")).json()["total"] == 0
        assert (await a2.get("/api/v1/reports")).json()["total"] == 0
        for path in (f"/api/v1/servers/{server['id']}", f"/api/v1/audits/{audit['id']}",
                     f"/api/v1/findings/{finding_id}", f"/api/v1/reports/{report['id']}"):
            r = await a2.get(path)
            assert r.status_code == 404, (path, r.status_code)
        r = await a2.get(f"/api/v1/reports/{report['id']}/download")
        assert r.status_code == 404
        r = await a2.post(f"/api/v1/servers/{server['id']}/audits", json={})
        assert r.status_code == 404
        r = await a2.delete(f"/api/v1/servers/{server['id']}")
        assert r.status_code in (403, 404)  # analysts lack servers:delete; ownership is checked after RBAC

    # the admin can see everything
    async with session_for(app, ADMIN_EMAIL, ADMIN_PASSWORD) as adm:
        assert (await adm.get("/api/v1/servers")).json()["total"] == 1
        assert (await adm.get(f"/api/v1/reports/{report['id']}/download")).status_code == 200
        assert (await adm.get(f"/api/v1/findings/{finding_id}")).status_code == 200
