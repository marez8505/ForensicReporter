"""
ForensicReporter — Finding Manager
Author: Edward Marez
License: MIT

Document forensic findings with evidence links, severity, and legal implications.
Findings are stored as embedded lists within their parent case JSON files.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

from .utils import (
    generate_id,
    now_iso,
    normalize_severity,
    sort_findings_by_severity,
    SEVERITY_COLORS,
    SEVERITY_LABELS,
)
from .case_manager import CaseManager


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A documented forensic finding within an investigation."""

    # Identity
    finding_id: str = field(default_factory=lambda: generate_id("FIND"))
    title: str = ""

    # Severity and classification
    severity: str = "medium"           # critical, high, medium, low, informational
    category: str = "General"          # Malware, Data Exfiltration, Unauthorized Access, etc.

    # Description fields
    description: str = ""
    technical_details: str = ""
    significance: str = ""             # Why this finding matters legally/forensically
    legal_implications: str = ""

    # Evidence linkage
    evidence_ids: List[str] = field(default_factory=list)   # EV-XXXXXXXX IDs
    artifact_locations: List[str] = field(default_factory=list)  # File paths/offsets

    # Legal references
    legal_references: List[str] = field(default_factory=list)   # e.g. ["18 USC 1030"]
    case_precedents: List[str] = field(default_factory=list)

    # Analyst info
    analyst: str = ""
    analysis_date: str = field(default_factory=now_iso)

    # Supporting data
    supporting_data: List[Dict] = field(default_factory=list)   # Key/value pairs
    recommendations: str = ""

    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "Finding":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABELS.get(self.severity.lower(), self.severity.upper())

    @property
    def severity_color(self) -> str:
        return SEVERITY_COLORS.get(self.severity.lower(), "#6b7280")


# ---------------------------------------------------------------------------
# Finding Manager
# ---------------------------------------------------------------------------

class FindingManager:
    """
    CRUD interface for forensic findings.
    Findings are embedded in the case JSON file and accessed via CaseManager.
    """

    def __init__(self):
        self._case_manager = CaseManager()

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------

    def add_finding(
        self,
        case_number: str,
        title: str,
        severity: str = "medium",
        category: str = "General",
        description: str = "",
        technical_details: str = "",
        significance: str = "",
        legal_implications: str = "",
        evidence_ids: Optional[List[str]] = None,
        legal_references: Optional[List[str]] = None,
        analyst: str = "",
        recommendations: str = "",
        **kwargs,
    ) -> Finding:
        """
        Add a new finding to a forensic case.

        Parameters
        ----------
        case_number : str
            The case to add this finding to
        title : str
            Short, descriptive title (e.g., 'Deleted browser history recovery')
        severity : str
            Severity level: critical, high, medium, low, informational
        category : str
            Finding category (e.g., 'Data Exfiltration', 'Unauthorized Access')
        description : str
            Narrative description of the finding and what was discovered
        technical_details : str
            Technical specifics: file paths, hash values, timestamps, offsets
        significance : str
            Why this finding is forensically and legally significant
        legal_implications : str
            Legal implications, statutes potentially violated
        evidence_ids : list of str
            IDs of evidence items that support this finding
        legal_references : list of str
            Legal citations (e.g., '18 USC § 1030', 'FRE 901')
        analyst : str
            Name of the analyst who made this finding
        recommendations : str
            Recommended follow-on actions

        Returns
        -------
        Finding
            The newly created finding record
        """
        case = self._case_manager.load_case(case_number)

        finding = Finding(
            title=title,
            severity=normalize_severity(severity),
            category=category,
            description=description,
            technical_details=technical_details,
            significance=significance,
            legal_implications=legal_implications,
            evidence_ids=evidence_ids or [],
            legal_references=self._normalize_legal_refs(legal_references or []),
            analyst=analyst or case.examiner_name,
            recommendations=recommendations,
        )

        # Apply any extra known fields
        valid = set(Finding.__dataclass_fields__.keys())  # type: ignore[attr-defined]
        for k, v in kwargs.items():
            if k in valid:
                setattr(finding, k, v)

        case.findings.append(finding.to_dict())
        self._case_manager.save_case(case)
        return finding

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def get_finding(self, case_number: str, finding_id: str) -> Finding:
        """Retrieve a specific finding by ID."""
        case = self._case_manager.load_case(case_number)
        for f in case.findings:
            if f.get("finding_id") == finding_id:
                return Finding.from_dict(f)
        raise KeyError(f"Finding '{finding_id}' not found in case '{case_number}'.")

    def list_findings(
        self,
        case_number: str,
        severity_filter: Optional[str] = None,
        category_filter: Optional[str] = None,
        sort_by_severity: bool = True,
    ) -> List[Finding]:
        """
        List all findings for a case with optional filtering.

        Parameters
        ----------
        case_number : str
            Case to retrieve findings from
        severity_filter : str, optional
            Filter to a specific severity level
        category_filter : str, optional
            Filter to a specific category
        sort_by_severity : bool
            Sort results from most to least severe

        Returns
        -------
        list of Finding
        """
        case = self._case_manager.load_case(case_number)
        findings = case.findings

        if severity_filter:
            sev = normalize_severity(severity_filter)
            findings = [f for f in findings if f.get("severity") == sev]

        if category_filter:
            cat = category_filter.lower()
            findings = [f for f in findings if f.get("category", "").lower() == cat]

        if sort_by_severity:
            findings = sort_findings_by_severity(findings)

        return [Finding.from_dict(f) for f in findings]

    def findings_count_by_severity(self, case_number: str) -> Dict[str, int]:
        """Return a count of findings broken down by severity."""
        case = self._case_manager.load_case(case_number)
        counts: Dict[str, int] = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0
        }
        for f in case.findings:
            sev = f.get("severity", "informational").lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    def update_finding(
        self, case_number: str, finding_id: str, **kwargs
    ) -> Finding:
        """Update fields of an existing finding."""
        case = self._case_manager.load_case(case_number)
        valid = set(Finding.__dataclass_fields__.keys())  # type: ignore[attr-defined]
        updated = None
        for i, f in enumerate(case.findings):
            if f.get("finding_id") == finding_id:
                for k, v in kwargs.items():
                    if k in valid:
                        f[k] = v
                f["updated_at"] = now_iso()
                if "severity" in kwargs:
                    f["severity"] = normalize_severity(kwargs["severity"])
                updated = Finding.from_dict(f)
                case.findings[i] = f
                break
        if updated is None:
            raise KeyError(f"Finding '{finding_id}' not found in case '{case_number}'.")
        self._case_manager.save_case(case)
        return updated

    def link_evidence(
        self, case_number: str, finding_id: str, evidence_id: str
    ) -> Finding:
        """Link an evidence item to an existing finding."""
        case = self._case_manager.load_case(case_number)
        for i, f in enumerate(case.findings):
            if f.get("finding_id") == finding_id:
                if evidence_id not in f.get("evidence_ids", []):
                    f.setdefault("evidence_ids", []).append(evidence_id)
                    f["updated_at"] = now_iso()
                    case.findings[i] = f
                    self._case_manager.save_case(case)
                return Finding.from_dict(f)
        raise KeyError(f"Finding '{finding_id}' not found in case '{case_number}'.")

    # ------------------------------------------------------------------
    # Delete
    # ------------------------------------------------------------------

    def delete_finding(self, case_number: str, finding_id: str) -> None:
        """Remove a finding from the case."""
        case = self._case_manager.load_case(case_number)
        original_count = len(case.findings)
        case.findings = [
            f for f in case.findings if f.get("finding_id") != finding_id
        ]
        if len(case.findings) == original_count:
            raise KeyError(f"Finding '{finding_id}' not found in case '{case_number}'.")
        self._case_manager.save_case(case)

    # ------------------------------------------------------------------
    # Display helpers
    # ------------------------------------------------------------------

    def findings_summary(self, case_number: str) -> str:
        """Return a formatted text summary of all findings for a case."""
        findings = self.list_findings(case_number)
        counts = self.findings_count_by_severity(case_number)

        lines = [
            f"{'='*70}",
            f"FINDINGS SUMMARY — Case {case_number}",
            f"{'='*70}",
            f"Total Findings : {len(findings)}",
            f"  CRITICAL     : {counts['critical']}",
            f"  HIGH         : {counts['high']}",
            f"  MEDIUM       : {counts['medium']}",
            f"  LOW          : {counts['low']}",
            f"  INFORMATIONAL: {counts['informational']}",
            f"{'─'*70}",
        ]

        for f in findings:
            lines.append(
                f"[{f.severity_label:13s}] [{f.finding_id}] {f.title}"
            )
            if f.legal_references:
                lines.append(f"                Legal Refs: {', '.join(f.legal_references)}")

        lines.append(f"{'='*70}")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_legal_refs(refs: List[str]) -> List[str]:
        """Normalize legal reference strings to consistent format."""
        normalized = []
        for ref in refs:
            r = ref.strip()
            if r and r not in normalized:
                normalized.append(r)
        return normalized
