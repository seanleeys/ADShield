"""Reporter — serialises ScanResult to JSON, CSV, and HTML."""

from __future__ import annotations
import csv
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    _JINJA_AVAILABLE = True
except ImportError:
    _JINJA_AVAILABLE = False


class Reporter:
    """Writes scan results to disk in one or more formats."""

    TEMPLATES_DIR = Path(__file__).parent.parent / "templates"

    def __init__(self, output_dir: str | Path = "."):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def save_json(self, scan_result, filename: Optional[str] = None) -> Path:
        path = self._resolve_path(scan_result, "json", filename)
        data = self._result_to_dict(scan_result)
        path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        log.info("JSON report saved: %s", path)
        return path

    def save_csv(self, scan_result, filename: Optional[str] = None) -> Path:
        path = self._resolve_path(scan_result, "csv", filename)
        rows = []
        for f in scan_result.findings:
            if f.affected_objects:
                for obj in f.affected_objects:
                    rows.append({
                        "check_id":       f.id,
                        "title":          f.title,
                        "severity":       f.severity.value,
                        "affected_object": obj,
                        "description":    f.description,
                        "remediation":    f.remediation,
                    })
            else:
                rows.append({
                    "check_id":       f.id,
                    "title":          f.title,
                    "severity":       f.severity.value,
                    "affected_object": "",
                    "description":    f.description,
                    "remediation":    f.remediation,
                })

        if rows:
            with path.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
                writer.writeheader()
                writer.writerows(rows)
        else:
            path.write_text("check_id,title,severity,affected_object,description,remediation\n", encoding="utf-8")

        log.info("CSV report saved: %s", path)
        return path

    def save_html(self, scan_result, filename: Optional[str] = None) -> Path:
        if not _JINJA_AVAILABLE:
            raise RuntimeError("jinja2 is not installed — cannot generate HTML report.")
        path = self._resolve_path(scan_result, "html", filename)
        env = Environment(
            loader=FileSystemLoader(str(self.TEMPLATES_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html.j2")
        html = template.render(
            scan=scan_result,
            data=self._result_to_dict(scan_result),
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
        path.write_text(html, encoding="utf-8")
        log.info("HTML report saved: %s", path)
        return path

    def save_all(self, scan_result) -> dict[str, Path]:
        return {
            "json": self.save_json(scan_result),
            "csv":  self.save_csv(scan_result),
            "html": self.save_html(scan_result),
        }

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    def _resolve_path(self, scan_result, ext: str, filename: Optional[str]) -> Path:
        if filename:
            return self.output_dir / filename
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        name = f"adshield_{scan_result.domain}_{ts}.{ext}"
        return self.output_dir / name

    @staticmethod
    def _result_to_dict(scan_result) -> dict:
        from adshield.core.finding import Severity
        counts = {s.value: 0 for s in Severity}
        for f in scan_result.findings:
            counts[f.severity.value] += 1

        _SEV_ORDER = {
            "Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4,
        }
        sorted_findings = sorted(
            scan_result.findings,
            key=lambda f: (_SEV_ORDER.get(f.severity.value, 99), f.id),
        )

        started_at = getattr(scan_result, "started_at", None)
        partial    = getattr(scan_result, "partial", False)
        return {
            "domain":          scan_result.domain,
            "scan_time":       datetime.now().isoformat(),
            "started_at":      started_at.isoformat() if started_at else None,
            "elapsed_seconds": round(scan_result.elapsed, 1),
            "partial":         partial,
            "counts":          counts,
            "errors":          scan_result.errors,
            "findings": [
                {**f.to_dict(), "_idx": i}
                for i, f in enumerate(sorted_findings)
            ],
        }
