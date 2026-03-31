"""
ForensicReporter — Report Generator
Author: Edward Marez
License: MIT

Court-ready forensic report generation.
Produces full forensic examination reports, evidence inventories,
and investigation timeline reports in HTML and JSON formats.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    HAS_JINJA = True
except ImportError:
    HAS_JINJA = False

from .case_manager import CaseManager, ForensicCase
from .finding_manager import FindingManager, Finding
from .evidence_tracker import EvidenceTracker, EvidenceItem
from .timeline_builder import TimelineBuilder, TimelineEvent
from .legal_engine import LegalEngine
from .utils import (
    ensure_dir,
    now_date,
    now_display,
    SEVERITY_COLORS,
    SEVERITY_LABELS,
    sort_findings_by_severity,
    TEMPLATES_DIR,
)


# ---------------------------------------------------------------------------
# Report Generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """
    Generates court-admissible forensic reports from case data.

    Supported report types:
      - forensic   → Full DOJ/FBI CART forensic examination report
      - executive  → Non-technical executive summary
      - inventory  → Evidence inventory with complete chain of custody
      - timeline   → Investigation timeline report

    Supported formats:
      - html → Print-ready HTML
      - json → Structured machine-readable output
    """

    def __init__(self):
        self._case_mgr = CaseManager()
        self._finding_mgr = FindingManager()
        self._evidence_tracker = EvidenceTracker()
        self._timeline_builder = TimelineBuilder()
        self._legal_engine = LegalEngine()
        self._legal_engine.load()

        if HAS_JINJA:
            self._jinja_env = Environment(
                loader=FileSystemLoader(str(TEMPLATES_DIR)),
                autoescape=select_autoescape(["html"]),
            )
        else:
            self._jinja_env = None

    # ------------------------------------------------------------------
    # Primary entry point
    # ------------------------------------------------------------------

    def generate(
        self,
        case_number: str,
        report_type: str = "forensic",
        output_format: str = "html",
        output_dir: Optional[str] = None,
        filename_prefix: Optional[str] = None,
    ) -> Path:
        """
        Generate a report for the specified case.

        Parameters
        ----------
        case_number : str
            Case number to generate the report for
        report_type : str
            Type of report: 'forensic', 'executive', 'inventory', 'timeline'
        output_format : str
            Output format: 'html', 'json'
        output_dir : str, optional
            Directory to write the report to (defaults to ./reports/)
        filename_prefix : str, optional
            Custom filename prefix

        Returns
        -------
        Path
            The path to the generated report file
        """
        report_type = report_type.lower().strip()
        output_format = output_format.lower().strip()

        valid_types = {"forensic", "executive", "inventory", "timeline"}
        if report_type not in valid_types:
            raise ValueError(
                f"Invalid report type '{report_type}'. "
                f"Must be one of: {', '.join(sorted(valid_types))}"
            )

        valid_formats = {"html", "json"}
        if output_format not in valid_formats:
            raise ValueError(
                f"Invalid format '{output_format}'. Must be 'html' or 'json'."
            )

        # Set up output directory
        out_dir = Path(output_dir) if output_dir else Path("./reports")
        ensure_dir(out_dir)

        # Build report data
        ctx = self._build_context(case_number, report_type)

        # Generate filename
        safe_case = case_number.replace("/", "-").replace(" ", "_")
        prefix = filename_prefix or f"{safe_case}_{report_type}"
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{prefix}_{timestamp}.{output_format}"
        output_path = out_dir / filename

        if output_format == "html":
            self._render_html(report_type, ctx, output_path)
        else:
            self._render_json(ctx, output_path)

        return output_path

    # ------------------------------------------------------------------
    # Context builders
    # ------------------------------------------------------------------

    def _build_context(self, case_number: str, report_type: str) -> Dict[str, Any]:
        """Build the full template rendering context for a case."""
        case = self._case_mgr.load_case(case_number)
        findings_raw = sort_findings_by_severity(case.findings)
        findings = [Finding.from_dict(f) for f in findings_raw]
        evidence_items = [EvidenceItem.from_dict(e) for e in case.evidence_items]
        timeline_events = self._timeline_builder.get_timeline(case_number)
        severity_counts = self._finding_mgr.findings_count_by_severity(case_number)
        critical_count = severity_counts.get("critical", 0)

        # Collect all legal citations from findings
        all_citations: List[str] = []
        for f in findings:
            all_citations.extend(f.legal_references)
        legal_appendix = self._legal_engine.generate_legal_appendix(all_citations)

        # Severity summary for cover table
        severity_summary = []
        descriptions = {
            "critical": "Findings requiring immediate legal and investigative action",
            "high": "Significant findings with major evidentiary value",
            "medium": "Notable findings with moderate evidentiary value",
            "low": "Minor findings with limited evidentiary value",
            "informational": "Contextual information and supporting findings",
        }
        for sev in ["critical", "high", "medium", "low", "informational"]:
            cnt = severity_counts.get(sev, 0)
            if cnt > 0:
                severity_summary.append((sev, cnt, descriptions[sev]))

        date_range = self._timeline_builder.get_date_range(case_number)
        event_type_counts = self._timeline_builder.events_by_type_count(case_number)

        ctx = {
            # Case
            "case": case,
            "report_date": now_date(),
            "report_generated": now_display(),
            # Findings
            "findings": findings,
            "severity_counts": severity_counts,
            "critical_count": critical_count,
            "severity_summary": severity_summary,
            # Evidence
            "evidence_items": evidence_items,
            # Timeline
            "timeline_events": timeline_events,
            "date_range": date_range,
            "event_type_counts": event_type_counts,
            # Legal
            "legal_appendix": legal_appendix,
        }

        # Expert witness specific
        if report_type == "witness":
            daubert_data = self._legal_engine.get_daubert_checklist()
            ctx["daubert_checklist"] = daubert_data.get("checklist", [])

        return ctx

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render_html(
        self, report_type: str, ctx: Dict[str, Any], output_path: Path
    ) -> None:
        """Render an HTML report using Jinja2 templates."""
        if not HAS_JINJA:
            raise RuntimeError(
                "Jinja2 is required for HTML report generation. "
                "Install it with: pip install jinja2"
            )

        template_map = {
            "forensic": "forensic_report.html",
            "executive": "executive_summary.html",
            "inventory": "evidence_inventory.html",
            "timeline": "timeline_report.html",
            "witness": "expert_witness.html",
        }

        template_name = template_map.get(report_type)
        if not template_name:
            raise ValueError(f"No template found for report type '{report_type}'.")

        template = self._jinja_env.get_template(template_name)

        # Jinja2 can't directly access dataclass attributes through __dict__ in all
        # configurations — convert to dicts for safe template access
        safe_ctx = self._make_template_safe(ctx)
        html = template.render(**safe_ctx)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

    def _make_template_safe(self, ctx: Dict[str, Any]) -> Dict[str, Any]:
        """Convert dataclass instances to dicts for Jinja2 rendering."""
        safe = {}
        for key, value in ctx.items():
            if hasattr(value, "to_dict"):
                safe[key] = value.to_dict()
            elif isinstance(value, list):
                safe[key] = [
                    item.to_dict() if hasattr(item, "to_dict") else item
                    for item in value
                ]
            elif isinstance(value, dict):
                safe[key] = value
            else:
                safe[key] = value
        return safe

    def _render_json(self, ctx: Dict[str, Any], output_path: Path) -> None:
        """Render a JSON report."""

        def _serialize(obj):
            if hasattr(obj, "to_dict"):
                return obj.to_dict()
            if isinstance(obj, list):
                return [_serialize(i) for i in obj]
            if isinstance(obj, dict):
                return {k: _serialize(v) for k, v in obj.items()}
            return obj

        json_data = {
            "report_metadata": {
                "generated_at": now_display(),
                "generated_date": now_date(),
                "report_generator": "ForensicReporter v1.0",
                "author": "Edward Marez",
                "compliance": [
                    "DOJ/FBI CART Standards",
                    "NIST SP 800-86",
                    "SWGDE Best Practices",
                    "ISO/IEC 27037:2012",
                ],
            },
            "case": _serialize(ctx.get("case")),
            "findings": _serialize(ctx.get("findings", [])),
            "evidence_items": _serialize(ctx.get("evidence_items", [])),
            "timeline_events": _serialize(ctx.get("timeline_events", [])),
            "severity_counts": ctx.get("severity_counts", {}),
            "legal_appendix": ctx.get("legal_appendix", []),
        }

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=2, default=str)

    # ------------------------------------------------------------------
    # Convenience methods
    # ------------------------------------------------------------------

    def generate_all_reports(
        self,
        case_number: str,
        output_dir: Optional[str] = None,
    ) -> Dict[str, Path]:
        """
        Generate all report types (forensic, executive, inventory, timeline)
        in HTML format.

        Returns
        -------
        dict mapping report_type → output Path
        """
        out_dir = Path(output_dir) if output_dir else Path("./reports")
        results = {}
        for rtype in ["forensic", "executive", "inventory", "timeline"]:
            path = self.generate(
                case_number,
                report_type=rtype,
                output_format="html",
                output_dir=str(out_dir),
            )
            results[rtype] = path
        return results
