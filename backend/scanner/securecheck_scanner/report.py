"""JSON report generation for scan results."""
from __future__ import annotations

import json
from pathlib import Path

from .models import ScanReport

SCANNER_REPORT_SCHEMA = "securecheck.scan-report/1"


def report_to_dict(report: ScanReport) -> dict:
    data = report.model_dump(mode="json")
    data["report_schema"] = SCANNER_REPORT_SCHEMA
    return data


def report_to_json(report: ScanReport, indent: int = 2) -> str:
    return json.dumps(report_to_dict(report), indent=indent, sort_keys=False)


def write_json_report(report: ScanReport, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(report_to_json(report), encoding="utf-8")
    return p
