"""JSON output helpers."""

from __future__ import annotations

import json
from pathlib import Path

from fettywaf.models.finding import ScanReport


def report_to_json(report: ScanReport) -> str:
    """Serialize a scan report to pretty JSON."""

    return report.model_dump_json(indent=2)


def write_json_report(report: ScanReport, output: Path) -> None:
    """Write a scan report to disk."""

    output.write_text(json.dumps(report.model_dump(mode="json"), indent=2), encoding="utf-8")

