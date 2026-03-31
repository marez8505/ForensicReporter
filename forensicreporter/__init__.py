"""
ForensicReporter
================
Forensic Investigation Report Generator and Case Management System
Designed for court-admissible documentation following DOJ/FBI CART standards.

Author: Edward Marez
License: MIT
Course: CSIS-3353 Cyber Law and the Legal System — Austin Community College

Modules
-------
case_manager        Create and manage forensic investigation cases
finding_manager     Document findings with evidence links, severity, legal references
evidence_tracker    Evidence inventory with hash verification and chain of custody
timeline_builder    Investigation timeline with evidence correlation
legal_engine        Legal citation database — federal laws, FRE, case precedents
report_generator    Court-ready forensic report generation
witness_report      Expert witness report and testimony documentation

Standards Compliance
--------------------
- DOJ/FBI CART Forensic Examination Report Standards
- NIST SP 800-86 Guide to Integrating Forensic Techniques into Incident Response
- SWGDE Best Practices for Computer Forensics
- ISO/IEC 27037:2012 Digital Evidence Identification, Collection, and Preservation
- Federal Rules of Evidence (FRE 702, 901, 1001-1008)
- Daubert v. Merrell Dow (1993) / Kumho Tire v. Carmichael (1999) expert testimony standards
"""

__version__ = "1.0.0"
__author__ = "Edward Marez"
__license__ = "MIT"
__email__ = ""
__description__ = (
    "ForensicReporter — Forensic Investigation Report Generator. "
    "Court-admissible documentation following DOJ/FBI CART standards."
)

from .case_manager import CaseManager, ForensicCase
from .finding_manager import FindingManager, Finding
from .evidence_tracker import EvidenceTracker, EvidenceItem, ChainOfCustodyEntry
from .timeline_builder import TimelineBuilder, TimelineEvent
from .legal_engine import LegalEngine
from .report_generator import ReportGenerator
from .witness_report import WitnessReportGenerator

__all__ = [
    # Case management
    "CaseManager",
    "ForensicCase",
    # Findings
    "FindingManager",
    "Finding",
    # Evidence
    "EvidenceTracker",
    "EvidenceItem",
    "ChainOfCustodyEntry",
    # Timeline
    "TimelineBuilder",
    "TimelineEvent",
    # Legal
    "LegalEngine",
    # Reports
    "ReportGenerator",
    "WitnessReportGenerator",
]
