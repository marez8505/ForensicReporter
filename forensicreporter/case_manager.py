"""
ForensicReporter — Case Manager
Author: Edward Marez
License: MIT

Create and manage forensic investigation cases with full metadata and classification.
Cases are persisted as JSON files in the data/cases/ directory.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .utils import (
    case_path,
    cases_dir,
    generate_id,
    load_json,
    now_date,
    now_iso,
    save_json,
    validate_classification,
)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class ForensicCase:
    """Complete forensic investigation case record."""

    # Identity
    case_number: str
    case_name: str
    case_id: str = field(default_factory=lambda: generate_id("CASE"))

    # Personnel
    examiner_name: str = "Unknown Examiner"
    examiner_title: str = "Digital Forensic Examiner"
    examiner_certifications: List[str] = field(default_factory=list)
    agency: str = "Unknown Agency"
    agency_address: str = ""
    requesting_agency: str = ""

    # Legal authority
    legal_authority: str = ""          # Search Warrant, Consent, etc.
    authority_number: str = ""         # Warrant number / case reference
    authorizing_official: str = ""

    # Case classification & status
    classification: str = "UNCLASSIFIED"
    case_type: str = "General Investigation"
    priority: str = "STANDARD"         # ROUTINE, STANDARD, PRIORITY, EMERGENCY
    status: str = "OPEN"               # OPEN, ACTIVE, REVIEW, CLOSED, ARCHIVED

    # Dates
    date_opened: str = field(default_factory=now_date)
    date_received: str = field(default_factory=now_date)
    date_closed: Optional[str] = None
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    # Investigation details
    description: str = ""
    scope: str = ""
    objectives: List[str] = field(default_factory=list)

    # Forensic tools used
    tools: List[Dict] = field(default_factory=list)

    # Summary fields (filled during examination)
    executive_summary: str = ""
    methodology: str = ""
    conclusions: str = ""

    # Expert witness info
    expert_qualifications: str = ""
    expert_experience_years: int = 0
    expert_education: List[str] = field(default_factory=list)

    # References to sub-collections (stored in same JSON file)
    findings: List[Dict] = field(default_factory=list)
    evidence_items: List[Dict] = field(default_factory=list)
    timeline_events: List[Dict] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "ForensicCase":
        # Filter to only known fields to avoid breaking on unknown keys
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


# ---------------------------------------------------------------------------
# Case Manager
# ---------------------------------------------------------------------------

class CaseManager:
    """
    CRUD interface for ForensicReporter cases.
    Persists each case as an individual JSON file under data/cases/.
    """

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------

    def create_case(
        self,
        case_number: str,
        case_name: str,
        examiner_name: str = "Edward Marez",
        examiner_title: str = "Digital Forensic Examiner",
        agency: str = "Unknown Agency",
        legal_authority: str = "",
        authority_number: str = "",
        authorizing_official: str = "",
        classification: str = "UNCLASSIFIED",
        case_type: str = "General Investigation",
        description: str = "",
        scope: str = "",
        **kwargs,
    ) -> ForensicCase:
        """
        Create a new forensic case record and persist it to disk.

        Parameters
        ----------
        case_number : str
            Official case number (e.g. '2026-DF-0089')
        case_name : str
            Descriptive name for the investigation
        examiner_name : str
            Name of the assigned forensic examiner
        examiner_title : str
            Professional title of the examiner
        agency : str
            Examining agency (e.g. 'FBI CART')
        legal_authority : str
            Legal basis for examination (e.g. 'Search Warrant')
        authority_number : str
            Warrant number or other legal authority reference
        authorizing_official : str
            Name/title of the official who authorized the examination
        classification : str
            Case classification level
        case_type : str
            Type of investigation (e.g. 'Corporate Insider Threat')
        description : str
            Narrative description of the case
        scope : str
            Scope of the forensic examination

        Returns
        -------
        ForensicCase
            The newly created case record
        """
        path = case_path(case_number)
        if path.exists():
            raise ValueError(
                f"Case '{case_number}' already exists. "
                "Use load_case() to open it or delete it first."
            )

        case = ForensicCase(
            case_number=case_number,
            case_name=case_name,
            examiner_name=examiner_name,
            examiner_title=examiner_title,
            agency=agency,
            legal_authority=legal_authority,
            authority_number=authority_number,
            authorizing_official=authorizing_official,
            classification=validate_classification(classification),
            case_type=case_type,
            description=description,
            scope=scope,
            **{k: v for k, v in kwargs.items()
               if k in ForensicCase.__dataclass_fields__},  # type: ignore[attr-defined]
        )

        save_json(case.to_dict(), path)
        return case

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def load_case(self, case_number: str) -> ForensicCase:
        """
        Load an existing case from disk.

        Raises
        ------
        FileNotFoundError
            If the case does not exist
        """
        path = case_path(case_number)
        data = load_json(path)
        if data is None:
            raise FileNotFoundError(
                f"Case '{case_number}' not found. "
                "Use 'forensicreporter list-cases' to see available cases."
            )
        return ForensicCase.from_dict(data)

    def case_exists(self, case_number: str) -> bool:
        """Return True if a case file exists for the given case number."""
        return case_path(case_number).exists()

    def list_cases(self) -> List[Dict]:
        """
        Return a summary list of all cases stored on disk.

        Returns
        -------
        list of dict with keys: case_number, case_name, status, examiner_name,
            agency, date_opened, findings_count, evidence_count
        """
        summaries = []
        for p in sorted(cases_dir().glob("*.json")):
            data = load_json(p)
            if not data:
                continue
            summaries.append({
                "case_number": data.get("case_number", ""),
                "case_name": data.get("case_name", ""),
                "status": data.get("status", ""),
                "examiner_name": data.get("examiner_name", ""),
                "agency": data.get("agency", ""),
                "date_opened": data.get("date_opened", ""),
                "findings_count": len(data.get("findings", [])),
                "evidence_count": len(data.get("evidence_items", [])),
                "timeline_events_count": len(data.get("timeline_events", [])),
            })
        return summaries

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    def save_case(self, case: ForensicCase) -> None:
        """Persist case changes to disk (updates updated_at timestamp)."""
        case.updated_at = now_iso()
        save_json(case.to_dict(), case_path(case.case_number))

    def update_case_field(self, case_number: str, **kwargs) -> ForensicCase:
        """
        Update one or more fields of an existing case.

        Example
        -------
        manager.update_case_field("2026-DF-0089", status="CLOSED", conclusions="...")
        """
        case = self.load_case(case_number)
        valid_fields = set(ForensicCase.__dataclass_fields__.keys())  # type: ignore[attr-defined]
        for key, value in kwargs.items():
            if key in valid_fields:
                setattr(case, key, value)
        self.save_case(case)
        return case

    def add_tool(
        self,
        case_number: str,
        tool_name: str,
        version: str,
        vendor: str = "",
        purpose: str = "",
        validation_notes: str = "",
    ) -> ForensicCase:
        """Add a forensic tool to the case equipment list."""
        case = self.load_case(case_number)
        tool = {
            "tool_name": tool_name,
            "version": version,
            "vendor": vendor,
            "purpose": purpose,
            "validation_notes": validation_notes,
        }
        case.tools.append(tool)
        self.save_case(case)
        return case

    def close_case(self, case_number: str, conclusions: str = "") -> ForensicCase:
        """Mark a case as closed with optional conclusions."""
        return self.update_case_field(
            case_number,
            status="CLOSED",
            date_closed=now_date(),
            conclusions=conclusions,
        )

    # ------------------------------------------------------------------
    # Delete
    # ------------------------------------------------------------------

    def delete_case(self, case_number: str, confirm: bool = False) -> None:
        """
        Permanently delete a case file.

        Parameters
        ----------
        confirm : bool
            Must be True to proceed (safety gate)
        """
        if not confirm:
            raise ValueError(
                "Pass confirm=True to permanently delete a case. "
                "This action cannot be undone."
            )
        path = case_path(case_number)
        if not path.exists():
            raise FileNotFoundError(f"Case '{case_number}' not found.")
        path.unlink()

    # ------------------------------------------------------------------
    # Summary / display helpers
    # ------------------------------------------------------------------

    def case_summary(self, case_number: str) -> str:
        """Return a formatted text summary of a case."""
        case = self.load_case(case_number)
        lines = [
            f"{'='*70}",
            f"FORENSIC CASE SUMMARY",
            f"{'='*70}",
            f"Case Number   : {case.case_number}",
            f"Case Name     : {case.case_name}",
            f"Case ID       : {case.case_id}",
            f"Status        : {case.status}",
            f"Classification: {case.classification}",
            f"{'─'*70}",
            f"Examiner      : {case.examiner_name} ({case.examiner_title})",
            f"Agency        : {case.agency}",
            f"{'─'*70}",
            f"Legal Authority : {case.legal_authority}",
            f"Authority No.   : {case.authority_number}",
            f"Auth. Official  : {case.authorizing_official}",
            f"{'─'*70}",
            f"Date Opened   : {case.date_opened}",
            f"Date Received : {case.date_received}",
        ]
        if case.date_closed:
            lines.append(f"Date Closed   : {case.date_closed}")
        lines += [
            f"{'─'*70}",
            f"Findings      : {len(case.findings)}",
            f"Evidence Items: {len(case.evidence_items)}",
            f"Timeline Events: {len(case.timeline_events)}",
            f"{'─'*70}",
            f"Description   : {case.description}",
            f"{'='*70}",
        ]
        return "\n".join(lines)
