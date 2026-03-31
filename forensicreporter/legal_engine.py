"""
ForensicReporter — Legal Engine
Author: Edward Marez
License: MIT

Legal citation database — federal laws, FRE, case precedents, and forensic standards.
Provides citation lookup and generation for forensic reports.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .utils import load_json, LEGAL_DIR


# ---------------------------------------------------------------------------
# Legal Engine
# ---------------------------------------------------------------------------

class LegalEngine:
    """
    Manages the legal reference database and provides citation services.

    Loads from JSON files in the legal_references/ directory.
    Provides:
      - Statute lookup by ID or partial text
      - FRE rule lookup
      - Case precedent lookup
      - Standard lookup
      - Citation generation for reports
      - Automatic citation suggestion based on finding keywords
    """

    def __init__(self, legal_dir: Optional[Path] = None):
        self._dir = Path(legal_dir) if legal_dir else LEGAL_DIR
        self._federal_laws: Dict = {}
        self._rules_of_evidence: Dict = {}
        self._case_precedents: Dict = {}
        self._standards: Dict = {}
        self._loaded = False

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def load(self) -> "LegalEngine":
        """Load all legal reference data from JSON files."""
        self._federal_laws = self._load_file("federal_laws.json") or {}
        self._rules_of_evidence = self._load_file("rules_of_evidence.json") or {}
        self._case_precedents = self._load_file("case_precedents.json") or {}
        self._standards = self._load_file("standards.json") or {}
        self._loaded = True
        return self

    def _load_file(self, filename: str) -> Optional[Dict]:
        path = self._dir / filename
        return load_json(path)

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()

    # ------------------------------------------------------------------
    # Federal Laws
    # ------------------------------------------------------------------

    def get_law(self, law_id: str) -> Optional[Dict]:
        """
        Look up a federal law by ID (e.g., 'CFAA', 'ECPA').

        Parameters
        ----------
        law_id : str
            Law identifier or partial statute text

        Returns
        -------
        dict or None
        """
        self._ensure_loaded()
        laws = self._federal_laws.get("laws", [])

        # Exact ID match
        for law in laws:
            if law.get("id", "").upper() == law_id.upper():
                return law

        # Partial statute text match
        for law in laws:
            statute = law.get("statute", "").lower()
            title = law.get("title", "").lower()
            query = law_id.lower()
            if query in statute or query in title:
                return law

        return None

    def search_laws(self, query: str) -> List[Dict]:
        """Search federal laws by any text field."""
        self._ensure_loaded()
        laws = self._federal_laws.get("laws", [])
        q = query.lower()
        results = []
        for law in laws:
            searchable = " ".join([
                str(law.get("id", "")),
                str(law.get("statute", "")),
                str(law.get("title", "")),
                str(law.get("summary", "")),
            ]).lower()
            if q in searchable:
                results.append(law)
        return results

    def list_laws(self) -> List[Dict]:
        """Return all federal law summaries."""
        self._ensure_loaded()
        laws = self._federal_laws.get("laws", [])
        return [
            {
                "id": l.get("id"),
                "statute": l.get("statute"),
                "title": l.get("title"),
                "summary": l.get("summary", "")[:100] + "...",
            }
            for l in laws
        ]

    # ------------------------------------------------------------------
    # Rules of Evidence
    # ------------------------------------------------------------------

    def get_rule(self, rule_id: str) -> Optional[Dict]:
        """
        Look up a Federal Rule of Evidence.

        Parameters
        ----------
        rule_id : str
            Rule identifier (e.g., 'FRE_702', 'FRE 702', '702')

        Returns
        -------
        dict or None
        """
        self._ensure_loaded()
        rules = self._rules_of_evidence.get("rules", [])

        # Normalize input
        normalized = rule_id.upper().replace(" ", "_").replace("-", "_")
        if not normalized.startswith("FRE_"):
            normalized = f"FRE_{normalized}"

        for rule in rules:
            if rule.get("id", "").upper() == normalized:
                return rule
            # Also match on rule number field
            rule_field = rule.get("rule", "").upper().replace(" ", "_")
            if rule_field == normalized or rule_field == rule_id.upper():
                return rule

        # Partial match
        q = rule_id.lower()
        for rule in rules:
            searchable = " ".join([
                str(rule.get("id", "")),
                str(rule.get("rule", "")),
                str(rule.get("title", "")),
            ]).lower()
            if q in searchable:
                return rule

        return None

    def list_rules(self) -> List[Dict]:
        """Return all FRE rule summaries."""
        self._ensure_loaded()
        rules = self._rules_of_evidence.get("rules", [])
        return [
            {
                "id": r.get("id"),
                "rule": r.get("rule"),
                "title": r.get("title"),
            }
            for r in rules
        ]

    # ------------------------------------------------------------------
    # Case Precedents
    # ------------------------------------------------------------------

    def get_case(self, case_id: str) -> Optional[Dict]:
        """
        Look up a case precedent.

        Parameters
        ----------
        case_id : str
            Case identifier (e.g., 'DAUBERT', 'RILEY') or partial case name
        """
        self._ensure_loaded()
        cases = self._case_precedents.get("cases", [])

        # Exact ID match
        for c in cases:
            if c.get("id", "").upper() == case_id.upper():
                return c

        # Partial case name match
        q = case_id.lower()
        for c in cases:
            name = c.get("case_name", "").lower()
            citation = c.get("citation", "").lower()
            if q in name or q in citation:
                return c

        return None

    def list_cases(self) -> List[Dict]:
        """Return all case precedent summaries."""
        self._ensure_loaded()
        cases = self._case_precedents.get("cases", [])
        return [
            {
                "id": c.get("id"),
                "case_name": c.get("case_name"),
                "year": c.get("year"),
                "citation": c.get("citation"),
                "key_holding": (c.get("key_holding", "")[:120] + "..."),
            }
            for c in cases
        ]

    # ------------------------------------------------------------------
    # Standards
    # ------------------------------------------------------------------

    def get_standard(self, std_id: str) -> Optional[Dict]:
        """Look up a forensic standard by ID or partial text."""
        self._ensure_loaded()
        standards = self._standards.get("standards", [])

        for s in standards:
            if s.get("id", "").upper() == std_id.upper():
                return s

        q = std_id.lower()
        for s in standards:
            searchable = " ".join([
                str(s.get("id", "")),
                str(s.get("standard", "")),
                str(s.get("title", "")),
            ]).lower()
            if q in searchable:
                return s

        return None

    def list_standards(self) -> List[Dict]:
        """Return all standards summaries."""
        self._ensure_loaded()
        standards = self._standards.get("standards", [])
        return [
            {
                "id": s.get("id"),
                "standard": s.get("standard"),
                "title": s.get("title"),
                "issuing_body": s.get("issuing_body"),
            }
            for s in standards
        ]

    # ------------------------------------------------------------------
    # Citation resolution (used by reports)
    # ------------------------------------------------------------------

    def resolve_citation(self, ref: str) -> Optional[Dict]:
        """
        Resolve any citation string to its full record.

        Tries: law ID → statute text → FRE rule → case ID → standard ID

        Parameters
        ----------
        ref : str
            Citation string like '18 USC 1030', 'FRE 702', 'DAUBERT',
            'CFAA', 'NIST_SP_800_86'

        Returns
        -------
        dict with keys: type, id, display_citation, title, summary
        """
        self._ensure_loaded()
        ref_clean = ref.strip()

        # Try federal law by ID
        law = self.get_law(ref_clean)
        if law:
            return {
                "type": "federal_law",
                "id": law.get("id"),
                "display_citation": law.get("statute"),
                "title": law.get("title"),
                "summary": law.get("summary", ""),
            }

        # Try FRE rule
        if re.search(r"(FRE|F\.R\.E\.|rule\s+of\s+evidence)", ref_clean, re.IGNORECASE):
            rule = self.get_rule(ref_clean)
            if rule:
                return {
                    "type": "fre_rule",
                    "id": rule.get("id"),
                    "display_citation": rule.get("rule"),
                    "title": rule.get("title"),
                    "summary": rule.get("text", ""),
                }

        # Try case precedent
        case = self.get_case(ref_clean)
        if case:
            return {
                "type": "case_precedent",
                "id": case.get("id"),
                "display_citation": case.get("citation"),
                "title": case.get("case_name"),
                "summary": case.get("key_holding", ""),
            }

        # Try standard
        std = self.get_standard(ref_clean)
        if std:
            return {
                "type": "standard",
                "id": std.get("id"),
                "display_citation": std.get("standard"),
                "title": std.get("title"),
                "summary": std.get("description", ""),
            }

        # Return unresolved
        return {
            "type": "unresolved",
            "id": ref_clean,
            "display_citation": ref_clean,
            "title": ref_clean,
            "summary": "",
        }

    def resolve_citations(self, refs: List[str]) -> List[Dict]:
        """Resolve a list of citation strings."""
        return [self.resolve_citation(r) for r in refs]

    # ------------------------------------------------------------------
    # Automatic citation suggestion
    # ------------------------------------------------------------------

    # Keyword → citation ID mapping for common forensic finding types
    _KEYWORD_CITATION_MAP: List[Tuple[List[str], List[str]]] = [
        # Unauthorized access
        (
            ["unauthorized access", "unauthorized login", "brute force", "password",
             "credential", "account takeover", "exceed authorized"],
            ["CFAA", "FRE_901", "FRE_702"],
        ),
        # Data exfiltration / theft
        (
            ["exfiltration", "data theft", "stolen data", "upload", "transfer",
             "copy", "download", "intellectual property", "trade secret"],
            ["ECONOMIC_ESPIONAGE", "CFAA", "WIRE_FRAUD"],
        ),
        # Communications
        (
            ["email", "communication", "message", "text", "chat", "wire",
             "wiretap", "intercept"],
            ["ECPA", "SCA", "WIRE_FRAUD"],
        ),
        # Cell phone / mobile
        (
            ["cell phone", "mobile", "smartphone", "iphone", "android",
             "location", "gps", "cell site"],
            ["RILEY", "CARPENTER", "JONES"],
        ),
        # Expert testimony
        (
            ["methodology", "forensic method", "tool", "analysis",
             "expert opinion", "scientific", "peer review"],
            ["DAUBERT", "KUMHO_TIRE", "FRE_702"],
        ),
        # Evidence authentication
        (
            ["hash", "md5", "sha", "integrity", "authentication",
             "forensic image", "chain of custody"],
            ["FRE_901", "FRE_1001_1008", "NIST_SP_800_86"],
        ),
        # Identity theft
        (
            ["identity", "pii", "personal information", "social security",
             "credit card", "phishing"],
            ["IDENTITY_THEFT", "CFAA", "WIRE_FRAUD"],
        ),
        # Money laundering / financial
        (
            ["cryptocurrency", "bitcoin", "wallet", "money", "financial",
             "transaction", "laundering"],
            ["MONEY_LAUNDERING", "WIRE_FRAUD"],
        ),
        # Digital evidence admissibility
        (
            ["admissibility", "evidence", "hearsay", "business record",
             "log", "record", "printout"],
            ["FRE_1001_1008", "FRE_801_807", "FRE_901"],
        ),
    ]

    def suggest_citations(
        self, text: str, max_suggestions: int = 5
    ) -> List[Dict]:
        """
        Suggest relevant legal citations based on the text content.

        Parameters
        ----------
        text : str
            Description or title text to analyze
        max_suggestions : int
            Maximum number of suggestions to return

        Returns
        -------
        list of resolved citation dicts
        """
        self._ensure_loaded()
        text_lower = text.lower()
        scores: Dict[str, int] = {}

        for keywords, citations in self._KEYWORD_CITATION_MAP:
            matches = sum(1 for kw in keywords if kw in text_lower)
            if matches > 0:
                for cid in citations:
                    scores[cid] = scores.get(cid, 0) + matches

        # Sort by score
        top_ids = sorted(scores, key=lambda x: -scores[x])[:max_suggestions]
        results = []
        for cid in top_ids:
            resolved = self.resolve_citation(cid)
            if resolved:
                results.append(resolved)
        return results

    # ------------------------------------------------------------------
    # Report appendix generation
    # ------------------------------------------------------------------

    def generate_legal_appendix(
        self, citations: List[str]
    ) -> List[Dict]:
        """
        Generate a legal appendix section from a list of citation strings.

        Returns a structured list suitable for template rendering.
        """
        self._ensure_loaded()
        resolved = {}
        for ref in citations:
            r = self.resolve_citation(ref)
            if r and r.get("id") not in resolved:
                resolved[r["id"]] = r

        return list(resolved.values())

    def get_daubert_checklist(self) -> Dict:
        """Return the Daubert standard checklist for expert witness reports."""
        self._ensure_loaded()
        rule = self.get_rule("FRE_702")
        case = self.get_case("DAUBERT")
        return {
            "fre_702": rule,
            "daubert_case": case,
            "checklist": [
                {
                    "criterion": "Sufficient Facts or Data",
                    "question": "Is the opinion based on sufficient facts or data?",
                    "guidance": "Document all evidence reviewed, all data sources consulted, and the completeness of data available.",
                },
                {
                    "criterion": "Reliable Principles and Methods",
                    "question": "Is the testimony the product of reliable principles and methods?",
                    "guidance": "Use industry-standard tools (EnCase, FTK, Autopsy, Cellebrite). Reference NIST, SWGDE, or ISO validation documentation.",
                },
                {
                    "criterion": "Reliable Application",
                    "question": "Has the expert reliably applied the principles and methods to the facts?",
                    "guidance": "Document step-by-step methodology. Explain how each tool was used and how findings were derived.",
                },
                {
                    "criterion": "Testability",
                    "question": "Has the theory or technique been tested?",
                    "guidance": "Reference tool validation studies, peer-reviewed publications, or controlled testing results.",
                },
                {
                    "criterion": "Peer Review",
                    "question": "Has the method been subject to peer review and publication?",
                    "guidance": "Reference relevant forensic literature (DFRWS, JDFSL, NIST guidelines, SWGDE documents).",
                },
                {
                    "criterion": "Known Error Rate",
                    "question": "What is the known or potential error rate?",
                    "guidance": "Disclose any known limitations or error rates for tools and methods used.",
                },
                {
                    "criterion": "General Acceptance",
                    "question": "Has the technique been generally accepted in the relevant forensic community?",
                    "guidance": "Reference SWGDE standards, IACIS practices, or ACFE guidelines supporting the methodology.",
                },
            ],
        }

    # ------------------------------------------------------------------
    # Summary display
    # ------------------------------------------------------------------

    def legal_summary(self) -> str:
        """Return a formatted text summary of the legal database."""
        self._ensure_loaded()
        laws = self._federal_laws.get("laws", [])
        rules = self._rules_of_evidence.get("rules", [])
        cases = self._case_precedents.get("cases", [])
        stds = self._standards.get("standards", [])

        lines = [
            f"{'='*60}",
            "FORENSICREPORTER LEGAL REFERENCE DATABASE",
            f"{'='*60}",
            f"Federal Laws      : {len(laws)}",
            f"Rules of Evidence : {len(rules)}",
            f"Case Precedents   : {len(cases)}",
            f"Forensic Standards: {len(stds)}",
            f"{'─'*60}",
            "FEDERAL LAWS:",
        ]
        for law in laws:
            lines.append(f"  {law.get('statute'):25s} — {law.get('title')}")
        lines.append(f"{'─'*60}")
        lines.append("KEY CASE PRECEDENTS:")
        for c in cases:
            lines.append(f"  [{c.get('year')}] {c.get('case_name')} — {c.get('citation')}")
        lines.append(f"{'='*60}")
        return "\n".join(lines)
