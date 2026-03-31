"""
ForensicReporter — Expert Witness Report Generator
Author: Edward Marez
License: MIT

Generates expert witness testimony documentation following Daubert/FRE 702 requirements.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from .case_manager import CaseManager
from .finding_manager import FindingManager, Finding
from .evidence_tracker import EvidenceTracker
from .timeline_builder import TimelineBuilder
from .legal_engine import LegalEngine
from .utils import ensure_dir, now_date, now_display, sort_findings_by_severity

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    HAS_JINJA = True
except ImportError:
    HAS_JINJA = False

from .utils import TEMPLATES_DIR


class WitnessReportGenerator:
    """
    Generates expert witness reports compliant with FRE 702 and the Daubert standard.

    The expert witness report includes:
    1. Expert Qualifications — education, training, certifications, experience
    2. Materials Reviewed — all evidence and documents examined
    3. Methodology — step-by-step forensic process (scientifically valid, peer-accepted)
    4. Opinions — clearly stated expert opinions based on findings
    5. Basis for Opinions — evidence supporting each opinion
    6. Assumptions and Limitations — any limitations of the analysis
    7. Rebuttal Section — space for addressing opposing expert opinions
    8. Daubert Compliance Checklist — FRE 702 compliance documentation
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

    def generate(
        self,
        case_number: str,
        output_format: str = "html",
        output_dir: Optional[str] = None,
        filename_prefix: Optional[str] = None,
    ) -> Path:
        """
        Generate an expert witness report for the specified case.

        Parameters
        ----------
        case_number : str
            Case number to generate the report for
        output_format : str
            'html' or 'json'
        output_dir : str, optional
            Output directory (defaults to ./reports/)
        filename_prefix : str, optional
            Custom filename prefix

        Returns
        -------
        Path
            Path to the generated report file
        """
        from datetime import datetime
        import json

        output_format = output_format.lower().strip()
        if output_format not in {"html", "json"}:
            raise ValueError(f"Invalid format '{output_format}'. Must be 'html' or 'json'.")

        out_dir = Path(output_dir) if output_dir else Path("./reports")
        ensure_dir(out_dir)

        ctx = self._build_context(case_number)

        safe_case = case_number.replace("/", "-").replace(" ", "_")
        prefix = filename_prefix or f"{safe_case}_witness"
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{prefix}_{timestamp}.{output_format}"
        output_path = out_dir / filename

        if output_format == "html":
            self._render_html(ctx, output_path)
        else:
            self._render_json(ctx, output_path)

        return output_path

    # ------------------------------------------------------------------
    # Context builder
    # ------------------------------------------------------------------

    def _build_context(self, case_number: str) -> Dict:
        """Build the template context for the expert witness report."""
        case = self._case_mgr.load_case(case_number)
        findings_raw = sort_findings_by_severity(case.findings)
        findings = [Finding.from_dict(f) for f in findings_raw]
        evidence_items = [
            e for e in [__import__("dataclasses", fromlist=["asdict"])]
        ]
        from .evidence_tracker import EvidenceItem
        evidence_items = [EvidenceItem.from_dict(e) for e in case.evidence_items]

        # Get Daubert checklist
        daubert_data = self._legal_engine.get_daubert_checklist()

        # Collect all legal citations
        all_citations: List[str] = []
        for f in findings:
            all_citations.extend(f.legal_references)
        legal_appendix = self._legal_engine.generate_legal_appendix(all_citations)

        severity_counts = self._finding_mgr.findings_count_by_severity(case_number)

        return {
            "case": case,
            "report_date": now_date(),
            "report_generated": now_display(),
            "findings": findings,
            "evidence_items": evidence_items,
            "severity_counts": severity_counts,
            "daubert_checklist": daubert_data.get("checklist", []),
            "legal_appendix": legal_appendix,
        }

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render_html(self, ctx: Dict, output_path: Path) -> None:
        """Render the expert witness report as HTML."""
        if not HAS_JINJA:
            raise RuntimeError(
                "Jinja2 is required for HTML report generation. "
                "Install it with: pip install jinja2"
            )

        template = self._jinja_env.get_template("expert_witness.html")
        safe_ctx = self._make_template_safe(ctx)
        html = template.render(**safe_ctx)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

    def _render_json(self, ctx: Dict, output_path: Path) -> None:
        """Render the expert witness report as JSON."""
        import json

        def _serialize(obj):
            if hasattr(obj, "to_dict"):
                return obj.to_dict()
            if isinstance(obj, list):
                return [_serialize(i) for i in obj]
            if isinstance(obj, dict):
                return {k: _serialize(v) for k, v in obj.items()}
            return obj

        json_data = {
            "report_type": "expert_witness",
            "report_metadata": {
                "generated_at": now_display(),
                "generated_date": now_date(),
                "report_generator": "ForensicReporter v1.0",
                "compliance": ["FRE 702", "Daubert v. Merrell Dow (1993)", "Kumho Tire v. Carmichael (1999)"],
                "author": "Edward Marez",
            },
            "case": _serialize(ctx.get("case")),
            "expert_qualifications": {
                "name": _serialize(ctx.get("case")).get("examiner_name", ""),
                "title": _serialize(ctx.get("case")).get("examiner_title", ""),
                "agency": _serialize(ctx.get("case")).get("agency", ""),
                "certifications": _serialize(ctx.get("case")).get("examiner_certifications", []),
                "education": _serialize(ctx.get("case")).get("expert_education", []),
                "years_experience": _serialize(ctx.get("case")).get("expert_experience_years", 0),
            },
            "materials_reviewed": _serialize(ctx.get("evidence_items", [])),
            "opinions": _serialize(ctx.get("findings", [])),
            "daubert_compliance": ctx.get("daubert_checklist", []),
            "legal_appendix": ctx.get("legal_appendix", []),
        }

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=2, default=str)

    def _make_template_safe(self, ctx: Dict) -> Dict:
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
            else:
                safe[key] = value
        return safe

    # ------------------------------------------------------------------
    # Qualification update helpers
    # ------------------------------------------------------------------

    def update_expert_qualifications(
        self,
        case_number: str,
        qualifications_text: str = "",
        experience_years: int = 0,
        education: Optional[List[str]] = None,
        certifications: Optional[List[str]] = None,
    ) -> None:
        """
        Update the expert witness qualification fields on a case.

        Parameters
        ----------
        qualifications_text : str
            Narrative description of qualifications
        experience_years : int
            Years of professional forensic experience
        education : list of str
            List of educational credentials
        certifications : list of str
            List of professional certifications
        """
        case = self._case_mgr.load_case(case_number)
        if qualifications_text:
            case.expert_qualifications = qualifications_text
        if experience_years:
            case.expert_experience_years = experience_years
        if education:
            case.expert_education = education
        if certifications:
            case.examiner_certifications = certifications
        self._case_mgr.save_case(case)

    def get_daubert_compliance_text(self) -> str:
        """Return a formatted Daubert compliance checklist as plain text."""
        checklist = self._legal_engine.get_daubert_checklist()
        lines = [
            "FRE 702 / DAUBERT COMPLIANCE CHECKLIST",
            "=" * 60,
        ]
        for item in checklist.get("checklist", []):
            lines.append(f"\n□ {item['criterion']}")
            lines.append(f"  Q: {item['question']}")
            lines.append(f"  → {item['guidance']}")
        return "\n".join(lines)
