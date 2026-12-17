"""Report generation: JSON and PDF (stored under REPORTS_DIR, owned by the requester)."""
from __future__ import annotations

import hashlib
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from securecheck_scanner import __version__ as SCANNER_VERSION
from securecheck_scanner.models import SEVERITY_WEIGHTS

from ..core.errors import ApiError
from ..models import AuditJob, AuditResult, Report, Server
from . import auditlog

REPORT_SCHEMA = "securecheck.report/1"
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
LIMITATION_TEXT = (
    "This report reflects only the rules that were executed at the recorded time. UNKNOWN and ERROR "
    "results were not evaluated and are not passing results. NOT_APPLICABLE results do not apply to "
    "this target. A high score with low coverage is not evidence that the target is secure. "
    "SecureCheck performs read-only inspection and changes nothing on the target."
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _result_dict(r: AuditResult) -> dict:
    return {
        "rule_id": r.rule_id, "rule_name": r.rule_name, "category": r.category, "severity": r.severity,
        "status": r.status, "title": r.title, "description": r.description, "expected": r.expected,
        "actual": r.actual, "evidence": r.evidence, "recommendation": r.recommendation, "error": r.error,
        "weight": r.weight, "checked_at": r.checked_at.isoformat(),
    }


def build_report_payload(audit: AuditJob, server: Server, results: list[AuditResult], generated_by: str) -> dict:
    summary = audit.summary or {}
    return {
        "report_schema": REPORT_SCHEMA,
        "generated_at": utcnow().isoformat(),
        "generated_by": generated_by,
        "scanner_version": SCANNER_VERSION,
        "target": {
            "server_id": str(server.id), "name": server.name, "kind": server.kind,
            "hostname": server.hostname, "port": server.port if server.kind == "remote" else None,
            "ssh_username": server.ssh_username if server.kind == "remote" else None,
            "os_info": server.os_info, "scan_scope": audit.scan_scope or server.scan_scope,
        },
        "audit": {
            "id": str(audit.id), "status": audit.status, "categories": audit.categories,
            "created_at": audit.created_at.isoformat() if audit.created_at else None,
            "started_at": audit.started_at.isoformat() if audit.started_at else None,
            "finished_at": audit.finished_at.isoformat() if audit.finished_at else None,
            "total_rules": audit.total_rules, "executed_rules": audit.executed_rules,
        },
        "assessment": {
            "score": audit.score, "coverage": audit.coverage,
            "counts": summary.get("counts", {}), "weights": summary.get("weights", {k.value: v for k, v in SEVERITY_WEIGHTS.items()}),
            "weighted_total": summary.get("weighted_total"), "weighted_passed": summary.get("weighted_passed"),
            "formula": summary.get("formula", ""), "note": summary.get("note", ""),
        },
        "limitations": LIMITATION_TEXT,
        "results": [_result_dict(r) for r in results],
    }


def _pdf_text(text: str) -> str:
    """Escape XML and force the built-in Helvetica (Latin-1) encoding."""
    s = (text or "").encode("latin-1", "replace").decode("latin-1")
    return escape(s)


def render_pdf(payload: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10))
    styles.add(ParagraphStyle(name="Mono", parent=styles["Code"], fontSize=7.5, leading=9))
    styles.add(ParagraphStyle(name="H1x", parent=styles["Heading1"], fontSize=18, spaceAfter=8))
    styles.add(ParagraphStyle(name="H2x", parent=styles["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=4))

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title="SecureCheck Security Audit Report")
    st: list = []
    target = payload["target"]
    audit = payload["audit"]
    assess = payload["assessment"]

    st.append(Paragraph("SecureCheck Security Audit Report", styles["H1x"]))
    st.append(Paragraph(f"Generated {_pdf_text(payload['generated_at'])} by {_pdf_text(payload['generated_by'])} "
                        f"(scanner {SCANNER_VERSION})", styles["Small"]))
    st.append(Spacer(1, 6))
    tgt_rows = [
        ["Server", _pdf_text(target["name"])],
        ["Kind", _pdf_text(target["kind"])],
        ["Target", _pdf_text(target["hostname"] or "local worker target") + (
            f":{target['port']}" if target.get("port") else "")],
        ["OS", _pdf_text((target.get("os_info") or {}).get("os_pretty") or "unknown")],
        ["Scan scope", _pdf_text(target.get("scan_scope") or "unknown")],
        ["Audit", _pdf_text(str(audit["id"]))],
        ["Categories", _pdf_text(", ".join(audit.get("categories") or []))],
        ["Finished", _pdf_text(audit.get("finished_at") or "not finished")],
    ]
    t = Table(tgt_rows, colWidths=[30 * mm, 130 * mm])
    t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("TEXTCOLOR", (0, 0), (0, -1), colors.grey),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    st.append(t)

    if (target.get("scan_scope") == "container"):
        st.append(Spacer(1, 6))
        st.append(Paragraph("<b>Scope warning:</b> local scanning ran inside the worker container. Files and "
                            "services inspected belong to the container, not the physical host.", styles["Small"]))

    st.append(Paragraph("Assessment", styles["H2x"]))
    score = "n/a" if assess["score"] is None else f"{assess['score']}"
    cov = "n/a" if assess["coverage"] is None else f"{assess['coverage']}%"
    counts = assess.get("counts") or {}
    rows = [["Score (0-100)", score], ["Coverage", cov]] + [
        [f"{k} results", str(counts.get(k, 0))] for k in ("PASS", "FAIL", "UNKNOWN", "ERROR", "NOT_APPLICABLE")]
    t = Table(rows, colWidths=[50 * mm, 40 * mm])
    t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 9), ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                           ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke)]))
    st.append(t)
    st.append(Spacer(1, 4))
    st.append(Paragraph(_pdf_text("Formula: " + assess.get("formula", "")), styles["Small"]))
    st.append(Paragraph(_pdf_text("Note: " + assess.get("note", "")), styles["Small"]))

    st.append(Paragraph("Findings", styles["H2x"]))
    attention = [r for r in payload["results"] if r["status"] in ("FAIL", "UNKNOWN", "ERROR")]
    if not attention:
        st.append(Paragraph("No FAIL, UNKNOWN or ERROR results in this audit.", styles["Small"]))
    for sev in SEVERITY_ORDER:
        group = [r for r in attention if r["severity"] == sev]
        if not group:
            continue
        st.append(Paragraph(f"{sev.upper()} ({len(group)})", styles["Heading4"]))
        for r in group:
            st.append(Paragraph(f"<b>{_pdf_text(r['rule_id'])} &mdash; {_pdf_text(r['title'])}</b> "
                                f"[{_pdf_text(r['status'])}]", styles["Small"]))
            st.append(Paragraph(f"Actual: {_pdf_text(r['actual'])}", styles["Small"]))
            st.append(Paragraph(f"Expected: {_pdf_text(r['expected'])}", styles["Small"]))
            if r.get("error"):
                st.append(Paragraph(f"Error: {_pdf_text(r['error'])}", styles["Small"]))
            st.append(Paragraph(f"Recommendation: {_pdf_text(r['recommendation'])}", styles["Small"]))
            for ev in (r.get("evidence") or [])[:4]:
                st.append(Paragraph(f"Evidence [{_pdf_text(ev.get('source', ''))}] {_pdf_text(ev.get('description', ''))}: "
                                    f"{_pdf_text(ev.get('excerpt', ''))}", styles["Mono"]))
            st.append(Spacer(1, 4))

    st.append(PageBreak())
    st.append(Paragraph("All rule results", styles["H2x"]))
    table_rows = [["Rule", "Severity", "Status", "Title"]]
    for r in payload["results"]:
        table_rows.append([_pdf_text(r["rule_id"]), _pdf_text(r["severity"]), _pdf_text(r["status"]),
                           Paragraph(_pdf_text(r["title"]), styles["Small"])])
    t = Table(table_rows, colWidths=[18 * mm, 18 * mm, 26 * mm, 100 * mm], repeatRows=1)
    t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 7), ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    st.append(t)
    st.append(Spacer(1, 8))
    st.append(Paragraph("Limitations", styles["H2x"]))
    st.append(Paragraph(_pdf_text(payload["limitations"]), styles["Small"]))

    def _footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.drawString(16 * mm, 8 * mm, "SecureCheck read-only security audit report")
        canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(st, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


async def generate_report(db: AsyncSession, ctx, audit: AuditJob, server: Server, fmt: str,
                          settings, request=None) -> Report:
    if audit.status != "completed":
        raise ApiError(409, "audit_not_completed", f"reports can only be generated for completed audits "
                                                    f"(status: {audit.status})")
    results = list((await db.execute(
        select(AuditResult).where(AuditResult.audit_id == audit.id).order_by(AuditResult.rule_id))).scalars().all())
    payload = build_report_payload(audit, server, results, ctx.user.email)
    if fmt == "json":
        content = json.dumps(payload, indent=2, default=str).encode("utf-8")
        media = "application/json"
    elif fmt == "pdf":
        content = render_pdf(payload)
        media = "application/pdf"
    else:  # pragma: no cover - schema restricts
        raise ApiError(422, "invalid_format", "format must be json or pdf")

    report_id = uuid.uuid4()
    reports_dir = Path(settings.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"{report_id}.{fmt}"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    report = Report(id=report_id, audit_id=audit.id, owner_id=ctx.user.id, format=fmt, status="ready",
                    file_path=str(path), size_bytes=len(content), sha256=digest,
                    metadata_={"report_schema": REPORT_SCHEMA, "server_id": str(server.id),
                               "server_name": server.name, "audit_id": str(audit.id),
                               "score": audit.score, "coverage": audit.coverage, "scan_scope": audit.scan_scope,
                               "media_type": media, "generated_by": ctx.user.email,
                               "scanner_version": SCANNER_VERSION})
    db.add(report)
    await auditlog.record(db, "report.create", user_id=ctx.user.id, resource_type="report",
                          resource_id=str(report_id), request=request,
                          detail={"audit_id": str(audit.id), "format": fmt, "sha256": digest})
    return report
