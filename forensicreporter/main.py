"""
ForensicReporter — Command Line Interface
Author: Edward Marez
License: MIT

Usage:
  python -m forensicreporter <command> [options]

Commands:
  new-case        Create a new forensic investigation case
  list-cases      List all cases
  case-info       Show detailed case information
  add-finding     Add a forensic finding to a case
  add-evidence    Add an evidence item to a case
  timeline        Add/view timeline events
  report          Generate a forensic report
  demo            Run the full demo (Operation Phantom Wire)
  legal           Query the legal reference database
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(
        prog="forensicreporter",
        description=(
            "ForensicReporter — Forensic Investigation Report Generator\n"
            "Court-admissible documentation following DOJ/FBI CART standards\n"
            "Author: Edward Marez | CSIS-3353 Cyber Law and the Legal System"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # ── new-case ──────────────────────────────────────────────────
    p_new = subparsers.add_parser("new-case", help="Create a new investigation case")
    p_new.add_argument("--number", required=True, help="Case number (e.g., 2026-DF-0089)")
    p_new.add_argument("--name", required=True, help="Case name / investigation name")
    p_new.add_argument("--examiner", default="Edward Marez", help="Examiner name")
    p_new.add_argument("--title", default="Digital Forensic Examiner", help="Examiner title")
    p_new.add_argument("--agency", default="FBI CART", help="Examining agency")
    p_new.add_argument("--authority", default="", help="Legal authority (e.g., Search Warrant #...)")
    p_new.add_argument("--auth-number", default="", help="Authority reference number")
    p_new.add_argument("--auth-official", default="", help="Authorizing official name/title")
    p_new.add_argument("--classification", default="UNCLASSIFIED", help="Classification level")
    p_new.add_argument("--case-type", default="General Investigation", help="Type of investigation")
    p_new.add_argument("--description", default="", help="Case description")
    p_new.add_argument("--scope", default="", help="Scope of examination")

    # ── list-cases ────────────────────────────────────────────────
    p_list = subparsers.add_parser("list-cases", help="List all investigation cases")
    p_list.add_argument("--format", choices=["table", "json"], default="table")

    # ── case-info ─────────────────────────────────────────────────
    p_info = subparsers.add_parser("case-info", help="Show case details")
    p_info.add_argument("--case", required=True, help="Case number")

    # ── add-finding ───────────────────────────────────────────────
    p_find = subparsers.add_parser("add-finding", help="Add a forensic finding to a case")
    p_find.add_argument("--case", required=True, help="Case number")
    p_find.add_argument("--title", required=True, help="Short finding title")
    p_find.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "informational"],
        default="medium",
        help="Severity level",
    )
    p_find.add_argument("--category", default="General", help="Finding category")
    p_find.add_argument("--description", default="", help="Full description")
    p_find.add_argument("--technical", default="", help="Technical details")
    p_find.add_argument("--significance", default="", help="Forensic significance")
    p_find.add_argument("--legal-implications", default="", help="Legal implications")
    p_find.add_argument(
        "--legal-ref", action="append", dest="legal_refs", default=[],
        help="Legal reference (repeatable, e.g., --legal-ref '18 USC 1030')"
    )
    p_find.add_argument(
        "--evidence-id", action="append", dest="evidence_ids", default=[],
        help="Linked evidence ID (repeatable)"
    )
    p_find.add_argument("--recommendations", default="", help="Recommended follow-on actions")

    # ── add-evidence ──────────────────────────────────────────────
    p_ev = subparsers.add_parser("add-evidence", help="Add an evidence item to a case")
    p_ev.add_argument("--case", required=True, help="Case number")
    p_ev.add_argument("--item", required=True, help="Evidence description")
    p_ev.add_argument(
        "--type",
        choices=[
            "DISK_IMAGE", "MOBILE_DEVICE", "MEMORY_DUMP", "NETWORK_CAPTURE",
            "LOG_FILE", "EMAIL_ARCHIVE", "DOCUMENT", "DATABASE",
            "CLOUD_STORAGE", "SOCIAL_MEDIA", "PHYSICAL_DEVICE", "OTHER",
        ],
        default="OTHER",
        help="Evidence type",
    )
    p_ev.add_argument("--make", default="", help="Device manufacturer")
    p_ev.add_argument("--model", default="", help="Device model")
    p_ev.add_argument("--serial", default="", help="Serial number")
    p_ev.add_argument("--capacity", default="", help="Storage capacity (e.g., '1 TB')")
    p_ev.add_argument("--hash-md5", default="", help="MD5 hash")
    p_ev.add_argument("--hash-sha1", default="", help="SHA-1 hash")
    p_ev.add_argument("--hash-sha256", default="", help="SHA-256 hash")
    p_ev.add_argument("--acq-tool", default="", help="Acquisition tool")
    p_ev.add_argument("--acq-method", default="STATIC", help="Acquisition method")
    p_ev.add_argument("--from", dest="received_from", default="", help="Received from")
    p_ev.add_argument("--location", default="", help="Current location")
    p_ev.add_argument("--notes", default="", help="Additional notes")

    # ── timeline ──────────────────────────────────────────────────
    p_tl = subparsers.add_parser("timeline", help="Manage investigation timeline")
    p_tl_sub = p_tl.add_subparsers(dest="tl_action", metavar="ACTION")

    p_tl_add = p_tl_sub.add_parser("add", help="Add a timeline event")
    p_tl_add.add_argument("--case", required=True)
    p_tl_add.add_argument("--datetime", required=True, help="Event date/time (e.g., '2026-01-15 14:30')")
    p_tl_add.add_argument("--title", required=True, help="Event title")
    p_tl_add.add_argument("--type", default="GENERAL", help="Event type")
    p_tl_add.add_argument("--description", default="")
    p_tl_add.add_argument("--actor", default="")
    p_tl_add.add_argument("--artifact", default="")
    p_tl_add.add_argument("--source", default="")
    p_tl_add.add_argument("--evidence-id", action="append", dest="evidence_ids", default=[])
    p_tl_add.add_argument("--confidence", default="MEDIUM")
    p_tl_add.add_argument("--verified", action="store_true")

    p_tl_view = p_tl_sub.add_parser("view", help="Display the timeline")
    p_tl_view.add_argument("--case", required=True)

    # ── report ────────────────────────────────────────────────────
    p_rep = subparsers.add_parser("report", help="Generate a forensic report")
    p_rep.add_argument("--case", required=True, help="Case number")
    p_rep.add_argument(
        "--type",
        choices=["forensic", "witness", "executive", "inventory", "timeline", "all"],
        default="forensic",
        help="Report type",
    )
    p_rep.add_argument("--format", choices=["html", "json"], default="html")
    p_rep.add_argument("--output", default="./reports", help="Output directory")

    # ── demo ──────────────────────────────────────────────────────
    p_demo = subparsers.add_parser(
        "demo",
        help="Run the full demo — creates Operation Phantom Wire case with all reports",
    )
    p_demo.add_argument(
        "--output", default="./reports", help="Output directory for reports"
    )

    # ── legal ─────────────────────────────────────────────────────
    p_legal = subparsers.add_parser("legal", help="Query the legal reference database")
    p_legal_sub = p_legal.add_subparsers(dest="legal_action", metavar="ACTION")

    p_legal_list = p_legal_sub.add_parser("list", help="List all legal references")
    p_legal_list.add_argument(
        "--type",
        choices=["laws", "rules", "cases", "standards", "all"],
        default="all"
    )

    p_legal_lookup = p_legal_sub.add_parser("lookup", help="Look up a specific reference")
    p_legal_lookup.add_argument("ref", help="Reference ID or search text")

    p_legal_suggest = p_legal_sub.add_parser("suggest", help="Suggest citations for text")
    p_legal_suggest.add_argument("text", help="Text to analyze for citation suggestions")

    # ─────────────────────────────────────────────────────────────
    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    # ── Dispatch ──────────────────────────────────────────────────
    try:
        if args.command == "new-case":
            cmd_new_case(args)
        elif args.command == "list-cases":
            cmd_list_cases(args)
        elif args.command == "case-info":
            cmd_case_info(args)
        elif args.command == "add-finding":
            cmd_add_finding(args)
        elif args.command == "add-evidence":
            cmd_add_evidence(args)
        elif args.command == "timeline":
            cmd_timeline(args)
        elif args.command == "report":
            cmd_report(args)
        elif args.command == "demo":
            cmd_demo(args)
        elif args.command == "legal":
            cmd_legal(args)
        else:
            parser.print_help()
    except (ValueError, FileNotFoundError, KeyError) as e:
        print(f"\n[ERROR] {e}\n", file=sys.stderr)
        sys.exit(1)


# ─────────────────────────────────────────────────────────────────────────────
# Command implementations
# ─────────────────────────────────────────────────────────────────────────────

def cmd_new_case(args):
    from .case_manager import CaseManager
    mgr = CaseManager()
    case = mgr.create_case(
        case_number=args.number,
        case_name=args.name,
        examiner_name=args.examiner,
        examiner_title=args.title,
        agency=args.agency,
        legal_authority=args.authority,
        authority_number=args.auth_number,
        authorizing_official=args.auth_official,
        classification=args.classification,
        case_type=args.case_type,
        description=args.description,
        scope=args.scope,
    )
    print(f"\n[OK] Case created successfully.")
    print(f"     Case Number : {case.case_number}")
    print(f"     Case Name   : {case.case_name}")
    print(f"     Case ID     : {case.case_id}")
    print(f"     Examiner    : {case.examiner_name}")
    print(f"     Agency      : {case.agency}")


def cmd_list_cases(args):
    from .case_manager import CaseManager
    mgr = CaseManager()
    cases = mgr.list_cases()
    if not cases:
        print("\nNo cases found. Use 'forensicreporter new-case' to create one.\n")
        return

    if args.format == "json":
        print(json.dumps(cases, indent=2))
        return

    # Table format
    print(f"\n{'='*80}")
    print(f"{'FORENSICREPORTER — CASE INVENTORY':^80}")
    print(f"{'='*80}")
    print(f"{'Case Number':<22} {'Case Name':<28} {'Status':<10} {'Finds':<6} {'Evid':<6}")
    print(f"{'─'*80}")
    for c in cases:
        print(
            f"{c['case_number']:<22} {c['case_name'][:27]:<28} "
            f"{c['status']:<10} {c['findings_count']:<6} {c['evidence_count']:<6}"
        )
    print(f"{'─'*80}")
    print(f"Total: {len(cases)} case(s)\n")


def cmd_case_info(args):
    from .case_manager import CaseManager
    mgr = CaseManager()
    print(mgr.case_summary(args.case))


def cmd_add_finding(args):
    from .finding_manager import FindingManager
    mgr = FindingManager()
    finding = mgr.add_finding(
        case_number=args.case,
        title=args.title,
        severity=args.severity,
        category=args.category,
        description=args.description,
        technical_details=args.technical,
        significance=args.significance,
        legal_implications=args.legal_implications,
        legal_references=args.legal_refs,
        evidence_ids=args.evidence_ids,
        recommendations=args.recommendations,
    )
    print(f"\n[OK] Finding added.")
    print(f"     Finding ID : {finding.finding_id}")
    print(f"     Title      : {finding.title}")
    print(f"     Severity   : {finding.severity_label}")
    if finding.legal_references:
        print(f"     Legal Refs : {', '.join(finding.legal_references)}")


def cmd_add_evidence(args):
    from .evidence_tracker import EvidenceTracker
    tracker = EvidenceTracker()
    item = tracker.add_evidence(
        case_number=args.case,
        description=args.item,
        evidence_type=args.type,
        make=args.make,
        model=args.model,
        serial_number=args.serial,
        capacity=args.capacity,
        hash_md5=args.hash_md5,
        hash_sha1=args.hash_sha1,
        hash_sha256=args.hash_sha256,
        acquisition_tool=args.acq_tool,
        acquisition_method=args.acq_method,
        received_from=args.received_from,
        current_location=args.location,
        notes=args.notes,
    )
    print(f"\n[OK] Evidence item added.")
    print(f"     Item Number : {item.item_number}")
    print(f"     Evidence ID : {item.evidence_id}")
    print(f"     Description : {item.description}")
    print(f"     Type        : {item.evidence_type}")
    if item.hash_md5:
        print(f"     MD5         : {item.hash_md5}")
    if item.hash_sha256:
        print(f"     SHA-256     : {item.hash_sha256}")


def cmd_timeline(args):
    from .timeline_builder import TimelineBuilder
    builder = TimelineBuilder()

    if not hasattr(args, "tl_action") or args.tl_action is None:
        print("[ERROR] Specify a timeline action: add or view", file=sys.stderr)
        sys.exit(1)

    if args.tl_action == "add":
        event = builder.add_event(
            case_number=args.case,
            event_datetime=args.datetime,
            event_title=args.title,
            event_type=args.type,
            description=args.description,
            actor=args.actor,
            artifact=args.artifact,
            source=args.source,
            evidence_ids=args.evidence_ids,
            confidence=args.confidence,
            verified=args.verified,
        )
        print(f"\n[OK] Timeline event added.")
        print(f"     Event ID  : {event.event_id}")
        print(f"     DateTime  : {event.event_datetime}")
        print(f"     Title     : {event.event_title}")
        print(f"     Type      : {event.event_type}")

    elif args.tl_action == "view":
        print(builder.timeline_summary(args.case))


def cmd_report(args):
    from .report_generator import ReportGenerator
    from .witness_report import WitnessReportGenerator

    report_type = args.type
    output_dir = args.output

    if report_type == "all":
        gen = ReportGenerator()
        paths = gen.generate_all_reports(args.case, output_dir)
        # Also generate witness report
        wgen = WitnessReportGenerator()
        witness_path = wgen.generate(
            args.case, output_format=args.format, output_dir=output_dir
        )
        paths["witness"] = witness_path
        print(f"\n[OK] All reports generated for case {args.case}:")
        for rtype, path in paths.items():
            print(f"     [{rtype:10s}] {path}")
    elif report_type == "witness":
        gen = WitnessReportGenerator()
        path = gen.generate(
            args.case, output_format=args.format, output_dir=output_dir
        )
        print(f"\n[OK] Expert witness report generated:")
        print(f"     {path}")
    else:
        gen = ReportGenerator()
        path = gen.generate(
            args.case,
            report_type=report_type,
            output_format=args.format,
            output_dir=output_dir,
        )
        print(f"\n[OK] Report generated:")
        print(f"     {path}")


def cmd_legal(args):
    from .legal_engine import LegalEngine
    engine = LegalEngine()
    engine.load()

    if not hasattr(args, "legal_action") or args.legal_action is None:
        print(engine.legal_summary())
        return

    if args.legal_action == "list":
        ltype = args.type
        if ltype in ("laws", "all"):
            print("\n── FEDERAL LAWS ──────────────────────────────────────────────")
            for law in engine.list_laws():
                print(f"  {law['id']:20s} {law['statute']:25s} {law['title']}")
        if ltype in ("rules", "all"):
            print("\n── RULES OF EVIDENCE ─────────────────────────────────────────")
            for rule in engine.list_rules():
                print(f"  {rule['rule']:15s} {rule['title']}")
        if ltype in ("cases", "all"):
            print("\n── CASE PRECEDENTS ───────────────────────────────────────────")
            for case in engine.list_cases():
                print(f"  [{case['year']}] {case['case_name']}")
                print(f"         {case['citation']}")
        if ltype in ("standards", "all"):
            print("\n── FORENSIC STANDARDS ─────────────────────────────────────────")
            for std in engine.list_standards():
                print(f"  {std['id']:20s} {std['title']}")
        print()

    elif args.legal_action == "lookup":
        result = engine.resolve_citation(args.ref)
        if result:
            print(f"\n[{result['type'].upper()}]")
            print(f"Citation : {result['display_citation']}")
            print(f"Title    : {result['title']}")
            if result['summary']:
                print(f"Summary  : {result['summary'][:300]}")
        else:
            print(f"\n[NOT FOUND] No reference found for '{args.ref}'")

    elif args.legal_action == "suggest":
        suggestions = engine.suggest_citations(args.text)
        print(f"\nSuggested citations for: \"{args.text[:60]}\"")
        print(f"{'─'*60}")
        for s in suggestions:
            print(f"  [{s['type']:15s}] {s['display_citation']}")
            print(f"  {s['title']}")
        print()


# ─────────────────────────────────────────────────────────────────────────────
# DEMO COMMAND — Operation Phantom Wire
# ─────────────────────────────────────────────────────────────────────────────

def cmd_demo(args):
    """
    Creates a complete fictitious case 'Operation Phantom Wire' — a corporate
    insider threat investigation — with evidence, findings, timeline events,
    and generates all report types.
    """
    print()
    print("=" * 70)
    print("  FORENSICREPORTER — DEMO MODE")
    print("  Building: Operation Phantom Wire (Corporate Insider Threat)")
    print("=" * 70)

    from .case_manager import CaseManager
    from .finding_manager import FindingManager
    from .evidence_tracker import EvidenceTracker
    from .timeline_builder import TimelineBuilder
    from .report_generator import ReportGenerator
    from .witness_report import WitnessReportGenerator

    case_mgr = CaseManager()
    finding_mgr = FindingManager()
    evidence_tracker = EvidenceTracker()
    timeline_builder = TimelineBuilder()
    report_gen = ReportGenerator()
    witness_gen = WitnessReportGenerator()

    CASE_NUM = "2026-DF-0089"
    output_dir = args.output

    # Delete if already exists (for re-running demo)
    from .utils import case_path
    cp = case_path(CASE_NUM)
    if cp.exists():
        cp.unlink()
        print(f"  [✓] Cleared existing demo case")

    # ── 1. CREATE CASE ─────────────────────────────────────────────
    print(f"\n  [1/8] Creating case {CASE_NUM}...")
    case = case_mgr.create_case(
        case_number=CASE_NUM,
        case_name="Operation Phantom Wire",
        examiner_name="Edward Marez",
        examiner_title="Senior Digital Forensic Examiner",
        agency="FBI CART — Cyber Division",
        legal_authority="Search Warrant",
        authority_number="2026-SW-1234",
        authorizing_official="U.S. Magistrate Judge Karen L. Whitfield, NDTX",
        classification="UNCLASSIFIED // FOR OFFICIAL USE ONLY",
        case_type="Corporate Insider Threat / Economic Espionage",
        description=(
            "Investigation into suspected insider threat and trade secret theft by a "
            "senior software engineer at NovaStar Technologies, Inc. The subject is alleged "
            "to have exfiltrated proprietary source code and client data to a competing firm "
            "in violation of 18 U.S.C. § 1832 (Theft of Trade Secrets) and 18 U.S.C. § 1030 "
            "(Computer Fraud and Abuse Act)."
        ),
        scope=(
            "Examination of digital devices seized pursuant to Search Warrant No. 2026-SW-1234, "
            "including the subject's company-issued laptop, personal external hard drive, and "
            "company-hosted email and cloud storage accounts. The examination is limited to "
            "evidence of unauthorized access, data exfiltration, and communications related "
            "to the alleged trade secret theft."
        ),
    )

    # Add tools
    case_mgr.add_tool(CASE_NUM, "Cellebrite UFED 7.x", "7.54.0.127", "Cellebrite", "Mobile device acquisition", "NIST-validated")
    case_mgr.add_tool(CASE_NUM, "Magnet AXIOM", "7.2.0.41200", "Magnet Forensics", "Disk and cloud artifact analysis", "NIST-validated")
    case_mgr.add_tool(CASE_NUM, "EnCase Forensic", "23.4.0.110", "OpenText", "Disk imaging and artifact analysis", "NIST-validated")
    case_mgr.add_tool(CASE_NUM, "FTK Imager", "4.7.3.81", "Exterro", "Forensic disk imaging and hash verification", "NIST-validated")
    case_mgr.add_tool(CASE_NUM, "Volatility Framework", "3.0.1", "Volatility Foundation", "Memory analysis", "Open-source, peer-reviewed")
    case_mgr.add_tool(CASE_NUM, "Autopsy", "4.21.0", "Basis Technology", "File system analysis and keyword search", "NIST-validated, open-source")

    # Add expert witness qualifications
    case_mgr.update_case_field(
        CASE_NUM,
        expert_qualifications=(
            "Senior Digital Forensic Examiner with 12 years of experience conducting "
            "court-admissible digital forensic examinations for federal law enforcement. "
            "Qualified and accepted as an expert witness in digital forensics in the U.S. "
            "District Court for the Northern District of Texas, Southern District of Texas, "
            "and Eastern District of Texas. Experienced in investigations involving corporate "
            "insider threats, trade secret theft, network intrusions, and computer fraud."
        ),
        expert_experience_years=12,
        expert_education=[
            "M.S. Digital Forensics, Sam Houston State University (2014)",
            "B.S. Computer Information Systems, University of Texas at Austin (2012)",
        ],
        examiner_certifications=[
            "Certified Computer Forensics Examiner (CCFE) — IACRB",
            "AccessData Certified Examiner (ACE) — Exterro",
            "Cellebrite Certified Mobile Examiner (CCME)",
            "GIAC Certified Forensic Analyst (GCFA) — SANS/GIAC",
            "Certified in the Governance of Enterprise IT (CGEIT) — ISACA",
        ],
    )
    print(f"  [✓] Case created with tools and expert qualifications")

    # ── 2. ADD EVIDENCE ─────────────────────────────────────────────
    print(f"\n  [2/8] Adding evidence items...")
    ev1 = evidence_tracker.add_evidence(
        case_number=CASE_NUM,
        description="Dell Latitude 7520 Laptop — Company-issued, subject's primary workstation",
        evidence_type="DISK_IMAGE",
        make="Dell",
        model="Latitude 7520",
        serial_number="SVC7520-NSTAR-0042",
        capacity="512 GB NVMe SSD",
        hash_md5="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
        hash_sha256="3a7b9c2e1d4f5a8b6c0e2f4a1b3d5e7c9a2b4d6e8f0a1c3e5b7d9f1a3c5e7b9",
        acquisition_tool="FTK Imager 4.7.3.81",
        acquisition_method="STATIC",
        received_from="Detective Sgt. Maria Gonzalez, NovaStar Technologies Security",
        current_location="FBI CART Evidence Storage — Bay 4, Bin 2026-042",
        notes="Acquired with Tableau TD3 write blocker. Drive found encrypted with BitLocker; "
              "key obtained via Active Directory recovery per warrant.",
    )
    evidence_tracker.verify_hash(CASE_NUM, ev1.evidence_id, "Edward Marez", "SHA-256")
    evidence_tracker.add_custody_entry(
        CASE_NUM, ev1.evidence_id, "EXAMINED", "Edward Marez",
        notes="Examination commenced on forensic image. Original drive sealed in evidence bag.",
        location="FBI CART Lab — Workstation 7"
    )

    ev2 = evidence_tracker.add_evidence(
        case_number=CASE_NUM,
        description="Seagate Expansion 2TB External HDD — Personal device found in subject's desk",
        evidence_type="DISK_IMAGE",
        make="Seagate",
        model="Expansion STEA2000400",
        serial_number="NA9M4A3Z",
        capacity="2 TB",
        hash_md5="b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7",
        hash_sha256="5c1d3e5f7a9b1c3e5f7a9b1c3e5f7a9b1c3e5f7a9b1c3e5f7a9b1c3e5f7a9b1",
        acquisition_tool="FTK Imager 4.7.3.81",
        acquisition_method="STATIC",
        received_from="Detective Sgt. Maria Gonzalez, NovaStar Technologies Security",
        current_location="FBI CART Evidence Storage — Bay 4, Bin 2026-043",
        notes="Personal external drive. Contains a large quantity of files including "
              "what appear to be NovaStar proprietary source code repositories.",
    )
    evidence_tracker.verify_hash(CASE_NUM, ev2.evidence_id, "Edward Marez", "SHA-256")

    ev3 = evidence_tracker.add_evidence(
        case_number=CASE_NUM,
        description="Corporate Email Archive — Microsoft 365 mailbox export (PST format)",
        evidence_type="EMAIL_ARCHIVE",
        acquisition_tool="Magnet AXIOM Cloud 7.2",
        acquisition_method="LOGICAL",
        received_from="NovaStar IT Department per warrant compliance",
        current_location="FBI CART Evidence Storage — Digital, Encrypted Volume",
        hash_sha256="7e9b3f5d1c7a9e3b5f7d1c9e3b7f5d1c7a9e3b5f7d1c9e3b7f5d1c7a9e3b5f7",
        notes="182,447 email messages spanning January 2023 through March 2026. "
              "Includes sent items, deleted items, and archived folders.",
    )

    ev4 = evidence_tracker.add_evidence(
        case_number=CASE_NUM,
        description="OneDrive Business Cloud Storage — Subject's corporate cloud account",
        evidence_type="CLOUD_STORAGE",
        acquisition_tool="Magnet AXIOM Cloud 7.2",
        acquisition_method="LOGICAL",
        received_from="Microsoft Corporation — Compliance Response per warrant",
        current_location="FBI CART Evidence Storage — Digital, Encrypted Volume",
        notes="43.7 GB of files including synced documents, source code files, "
              "and shared folder contents.",
    )
    print(f"  [✓] Added 4 evidence items (EV-001 through EV-004)")

    # ── 3. ADD FINDINGS ─────────────────────────────────────────────
    print(f"\n  [3/8] Documenting findings...")

    f1 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="Mass exfiltration of proprietary source code to external drive",
        severity="critical",
        category="Data Exfiltration",
        description=(
            "Forensic examination of the Dell Latitude 7520 (EV-001) and Seagate external HDD "
            "(EV-002) revealed that between January 8, 2026 and January 30, 2026, the subject "
            "copied approximately 47.3 GB of NovaStar Technologies source code repositories "
            "to the personal external hard drive. File metadata, Windows Event Log entries, "
            "and $USNJrnl records corroborate automated robocopy commands executed from a "
            "scheduled task created on January 7, 2026."
        ),
        technical_details=(
            "USN Journal analysis revealed 23,814 file create/modify events on the Seagate "
            "drive (EV-002) corresponding to source code files. Robocopy log artifacts found "
            "in C:\\Users\\jdavis\\AppData\\Local\\Temp\\rc_logs\\ document 47.3 GB transferred. "
            "Scheduled task 'SYS_UPDATE_CHK' created 2026-01-07 23:41:17 UTC executed daily "
            "at 02:00 — consistent with off-hours transfer to avoid detection. File naming "
            "patterns match NovaStar's internal repository structure (repo_name/src/v*/). "
            "SHA-256 hash comparison confirms files on EV-002 are identical to NovaStar "
            "source code on EV-001."
        ),
        significance=(
            "This finding demonstrates intentional, systematic exfiltration of trade secret "
            "material. The use of a scheduled task to automate off-hours transfers, combined "
            "with the volume of data (47.3 GB) and the exact match to proprietary repository "
            "structures, establishes that this was not accidental. This conduct falls squarely "
            "within 18 U.S.C. § 1832 (Theft of Trade Secrets for commercial advantage) and "
            "potentially 18 U.S.C. § 1030(a)(2) (CFAA — unauthorized access to obtain information)."
        ),
        legal_implications=(
            "The documented exfiltration activity potentially violates: 18 U.S.C. § 1832 — Theft "
            "of Trade Secrets (up to 10 years); 18 U.S.C. § 1030 — Computer Fraud and Abuse Act; "
            "and applicable civil trade secret law under the Defend Trade Secrets Act (DTSA). "
            "Evidence must be preserved and authenticated per FRE 901 for use at trial."
        ),
        evidence_ids=[ev1.evidence_id, ev2.evidence_id],
        legal_references=["18 USC § 1832", "18 USC § 1030", "FRE 901", "DTSA 18 USC § 1836"],
        recommendations=(
            "Recommend immediate preservation of all identified source code files on EV-002. "
            "Request corporate counsel inventory of trade secrets to establish economic value. "
            "Identify recipient company for additional investigation."
        ),
    )

    f2 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="Recovered 847 deleted browser history entries — competitor website research",
        severity="high",
        category="Deleted Data Recovery",
        description=(
            "Forensic carving of unallocated disk space on EV-001 recovered 847 deleted Chrome "
            "browser history records. Analysis reveals the subject conducted extensive research "
            "on QuantumDrive Technologies — NovaStar's primary competitor — including browsing "
            "the company's careers page, product roadmaps, and a non-public employee portal "
            "accessed through credentials not belonging to the subject."
        ),
        technical_details=(
            "Recovery performed using SQLite database carving from Chrome profile directory "
            "(C:\\Users\\jdavis\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\). "
            "Deleted records recovered from SQLite WAL (Write-Ahead Log) files and free pages. "
            "Tool: Autopsy 4.21 with SQLite analyzer module. "
            "Recovered records span 2025-11-01 through 2026-01-30. "
            "Notable entries include: quantumdrive.com/careers (94 visits), "
            "internal.quantumdrive.com (23 visits — using external credentials), "
            "quantumdrive.com/products/roadmap-2026 (41 visits)."
        ),
        significance=(
            "The pattern of QuantumDrive research, combined with the evidence of source code "
            "exfiltration (FIND-001), is consistent with pre-employment research and preparation "
            "to deliver stolen intellectual property to a competitor. The 23 accesses to "
            "QuantumDrive's internal portal using third-party credentials may constitute "
            "unauthorized access under 18 U.S.C. § 1030(a)(2)."
        ),
        legal_implications=(
            "Deleted data recovered in a forensically sound manner is admissible under FRE 901 "
            "(authentication via hash verification and documented methodology) and FRE 1001-1003 "
            "(duplicate of original — forensic image). Recovery methodology is defensible under "
            "Daubert as SQLite forensics is a peer-reviewed, generally accepted forensic technique."
        ),
        evidence_ids=[ev1.evidence_id],
        legal_references=["18 USC § 1030", "FRE 901", "FRE 1001", "DAUBERT"],
        recommendations="Subpoena QuantumDrive Technologies for access logs to internal.quantumdrive.com.",
    )

    f3 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="Email communications evidence of trade secret solicitation",
        severity="critical",
        category="Electronic Communications",
        description=(
            "Review of the corporate email archive (EV-003) identified a series of email "
            "exchanges between the subject (jdavis@novastar.com) and a recruiter from "
            "QuantumDrive Technologies between December 2025 and January 2026. One email "
            "dated January 6, 2026 — the day before the scheduled exfiltration task was "
            "created — contains an attachment named 'NovaCore_Architecture_CONFIDENTIAL.pdf', "
            "a NovaStar proprietary architecture document marked confidential."
        ),
        technical_details=(
            "Email artifact recovered from NovaStar Microsoft 365 Exchange Online (EV-003). "
            "Email header analysis confirms origin from jdavis@novastar.com. SMTP trace "
            "shows delivery to recruiting@quantumdrive.com at 22:14:09 UTC on 2026-01-06. "
            "Attachment hash (SHA-256): "
            "8f4a2e1c3b5d7f9a1c3e5b7d9f1a3c5e7b9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c. "
            "This hash matches the confidential NovaStar architecture document in the "
            "company's document management system, confirmed by NovaStar IT."
        ),
        significance=(
            "This email constitutes direct evidence of the transfer of proprietary information "
            "to a competitor. The timing — the evening before the automated exfiltration task "
            "was created — suggests this was an initial disclosure followed by preparation for "
            "systematic exfiltration. This is a critical nexus point linking intent to action."
        ),
        legal_implications=(
            "The email constitutes evidence of: 18 U.S.C. § 1832 (Trade Secret Theft — "
            "transmission to third party for commercial advantage); 18 U.S.C. § 1343 (Wire Fraud "
            "— using wire communications to execute a scheme to defraud NovaStar of its IP); and "
            "potentially 18 U.S.C. § 2511 (ECPA) if the employer's monitoring of emails was not "
            "properly authorized (note: NovaStar's acceptable use policy authorizes monitoring). "
            "Email is admissible as a business record per FRE 803(6) via a qualified records "
            "custodian, and authenticated under FRE 901."
        ),
        evidence_ids=[ev3.evidence_id],
        legal_references=["18 USC § 1832", "18 USC § 1343", "FRE 803", "FRE 901", "ECPA"],
        recommendations=(
            "Recommend preserving this email chain as a key exhibit. Coordinate with NovaStar "
            "counsel to have IT Director testify as the business records custodian for email "
            "authentication at trial. Obtain QuantumDrive hiring records for the subject."
        ),
    )

    f4 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="USB device insertion events corroborate additional exfiltration",
        severity="high",
        category="Device Activity",
        description=(
            "Windows registry analysis and System Event Log (Event ID 20001) artifacts from "
            "EV-001 identified 14 USB storage device insertion events over the investigation "
            "period, with 9 events occurring outside business hours. Three unique USB device "
            "identifiers were identified; none of these devices were among the seized evidence, "
            "indicating additional unrecovered storage media."
        ),
        technical_details=(
            "Registry artifacts: SYSTEM\\CurrentControlSet\\Enum\\USBSTOR — 3 unique USB "
            "FriendlyName entries. Windows Event Log: 14 events ID 20001 "
            "(Plug and Play Driver Install). Setupapi.dev.log corroborates timestamps. "
            "NTFS $LogFile analysis shows file write operations to external volume (E:\\) "
            "concurrent with USB insertions on dates: 2026-01-10, 2026-01-17, 2026-01-24."
        ),
        significance=(
            "The presence of 3 unrecovered USB devices suggests additional exfiltration vectors "
            "beyond the seized Seagate drive. The off-hours timing is consistent with deliberate "
            "concealment. This finding supports additional search warrants for the subject's "
            "residence and vehicle."
        ),
        legal_implications=(
            "Provides probable cause basis for additional search warrants. USB artifacts are "
            "admissible as system-generated records (not hearsay) per FRE 801, and as "
            "business records per FRE 803(6). Registry forensics methodology is generally "
            "accepted in the digital forensics community (DAUBERT criterion satisfied)."
        ),
        evidence_ids=[ev1.evidence_id],
        legal_references=["18 USC § 1030", "FRE 801", "FRE 803", "DAUBERT"],
        recommendations="Recommend additional search warrants for subject's residence and vehicle.",
    )

    f5 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="Cloud storage sync activity — files uploaded to personal Dropbox account",
        severity="high",
        category="Cloud Activity",
        description=(
            "Analysis of Dropbox application artifacts on EV-001 reveals that 2,841 files "
            "totaling 8.7 GB were synced to the subject's personal Dropbox account "
            "(j.davis.personal@gmail.com) between January 15-28, 2026. File path analysis "
            "indicates these files originated from NovaStar proprietary project directories."
        ),
        technical_details=(
            "Dropbox client artifacts: %APPDATA%\\Dropbox\\info.json, SQLite sync database. "
            "Network capture (EV-004 access logs) confirms HTTPS connections to api.dropbox.com "
            "and content.dropboxapi.com. Magnet AXIOM cloud module identified the personal "
            "account. Subpoena response from Dropbox, Inc. (Law Enforcement Response 2026-02-15) "
            "confirmed account ownership and provided content per warrant."
        ),
        significance=(
            "Use of a personal cloud account to store corporate IP represents an additional "
            "exfiltration channel beyond the physical external drive. The Dropbox data is "
            "held by a third-party service provider; however, its acquisition via search warrant "
            "is supported by the SCA (§ 2703) and Carpenter v. United States (2018) principles."
        ),
        legal_implications=(
            "SCA § 2703 authorizes government access to stored cloud content via search warrant. "
            "Post-Carpenter, warrant requirement reinforced. Content obtained from Dropbox via "
            "warrant is admissible. Dropbox as a third-party custodian can authenticate records "
            "per FRE 803(6) and FRE 902(11)."
        ),
        evidence_ids=[ev1.evidence_id, ev4.evidence_id],
        legal_references=["SCA 18 USC § 2703", "CARPENTER", "FRE 803", "FRE 901"],
        recommendations="Coordinate with Dropbox for complete account audit and file listing.",
    )

    f6 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="RAM analysis reveals active VPN connection to QuantumDrive network",
        severity="medium",
        category="Network Activity",
        description=(
            "Live system memory acquisition (EV-001, performed at time of seizure) analyzed "
            "with Volatility Framework revealed an active OpenVPN connection established to "
            "vpn.quantumdrive.com (IP: 198.51.100.42) at the time of device seizure. "
            "VPN configuration file and credentials for the QuantumDrive corporate VPN were "
            "found in memory and on disk."
        ),
        technical_details=(
            "Volatility netscan plugin output: TCP 10.0.0.52:52341 → 198.51.100.42:1194 "
            "ESTABLISHED (PID: 4721, OpenVPN.exe). Volatility filescan recovered OpenVPN "
            "config file from process handle table. Config file references client.quantumdrive.com "
            "and contains credentials for user 'jason.davis.contractor'. Memory artifacts "
            "suggest VPN had been active for approximately 4.2 hours prior to seizure."
        ),
        significance=(
            "An active VPN connection to a competitor's network from a company device is highly "
            "anomalous and suggests the subject had established a channel to QuantumDrive's "
            "internal infrastructure. This may indicate data was transmitted in real-time "
            "beyond the physical exfiltration methods identified."
        ),
        legal_implications=(
            "Access to QuantumDrive's VPN using unauthorized contractor credentials may "
            "constitute unauthorized access under 18 U.S.C. § 1030(a)(2). RAM evidence is "
            "admissible; volatile memory forensics is a peer-accepted methodology. Per RFC 3227 "
            "order of volatility, RAM acquisition at seizure was the correct procedure."
        ),
        evidence_ids=[ev1.evidence_id],
        legal_references=["18 USC § 1030", "DAUBERT", "FRE 702", "RFC_3227"],
        recommendations="Subpoena QuantumDrive VPN access logs for user 'jason.davis.contractor'.",
    )

    f7 = finding_mgr.add_finding(
        case_number=CASE_NUM,
        title="Evidence of attempted anti-forensics — disk wiping tool artifacts",
        severity="medium",
        category="Anti-Forensics",
        description=(
            "Prefetch file analysis and registry artifacts on EV-001 show that the application "
            "'Eraser.exe' (a disk wiping tool) was executed 3 times in the 48 hours prior to "
            "the search warrant execution. $I30 slack analysis of targeted directories "
            "suggests partial overwriting of the Temp directory."
        ),
        technical_details=(
            "Prefetch: C:\\Windows\\Prefetch\\ERASER.EXE-A1B2C3D4.pf — last executed "
            "2026-02-01 01:33:44 UTC, 2026-02-01 03:15:22 UTC, 2026-02-02 22:47:01 UTC. "
            "Registry: HKCU\\Software\\Eraser — recent files list intact. "
            "MFT entry for ERASER.EXE: created 2026-01-28. The $I30 slack of "
            "C:\\Users\\jdavis\\AppData\\Local\\Temp\\ shows directory entry remnants "
            "consistent with recent file deletions."
        ),
        significance=(
            "Use of a disk wiping tool immediately before the execution of the search warrant "
            "constitutes evidence of consciousness of guilt and an attempt to destroy evidence. "
            "This behavior may give rise to adverse inference jury instructions (spoliation)."
        ),
        legal_implications=(
            "Evidence of intentional destruction of evidence may support: (1) A spoliation "
            "instruction to the jury; (2) Obstruction of justice charges (18 U.S.C. § 1519); "
            "(3) Adverse inference that destroyed evidence would have been unfavorable to "
            "the defendant. The Eraser artifacts themselves are admissible system artifacts "
            "under FRE 803(6) and FRE 901."
        ),
        evidence_ids=[ev1.evidence_id],
        legal_references=["18 USC § 1519", "FRE 803", "FRE 901"],
        recommendations="Consult with AUSA regarding spoliation instruction and potential obstruction charge.",
    )
    print(f"  [✓] Added 7 findings (3 critical, 3 high, 1 medium)")

    # ── 4. ADD TIMELINE EVENTS ─────────────────────────────────────
    print(f"\n  [4/8] Building investigation timeline...")
    events_data = [
        ("2025-11-03 09:22:00", "SUSPECT_ACTION",
         "First contact: subject communicates with QuantumDrive recruiter",
         "LinkedIn InMail message from QuantumDrive Sr. Recruiter to subject's personal account",
         "Subject (Jason Davis)", "LinkedIn InMail", "LinkedIn API records",
         "Marks the beginning of the suspected pre-theft planning phase.", True),
        ("2025-12-08 18:44:00", "COMMUNICATION",
         "Subject emails proprietary architecture document to QuantumDrive",
         "Email with NovaStar architecture document attached sent from jdavis@novastar.com "
         "to recruiting@quantumdrive.com — potential initial disclosure of trade secrets.",
         "Jason Davis / jdavis@novastar.com", "NovaCore_Architecture_CONFIDENTIAL.pdf",
         "Corporate email archive (EV-003)", "First documented act of trade secret theft.", True),
        ("2026-01-07 23:41:17", "SUSPECT_ACTION",
         "Automated exfiltration task created on company laptop",
         "Windows Scheduled Task 'SYS_UPDATE_CHK' created at 23:41:17 UTC, configured "
         "to execute a robocopy command daily at 02:00 to copy source code to the external drive.",
         "Jason Davis (JDAVIS\\jdavis)", "SYS_UPDATE_CHK (Scheduled Task)", "Windows Task Scheduler XML artifacts",
         "Premeditated automation of exfiltration — strong indicator of intent.", True),
        ("2026-01-08 02:00:00", "FILE_OPERATION",
         "First automated robocopy exfiltration execution",
         "Scheduled task executed for first time, copying NovaStar source code repositories "
         "to the Seagate external drive (EV-002). 3.1 GB transferred in first session.",
         "Scheduled Task (SYS_UPDATE_CHK)", "E:\\NovaStar_Backup\\", "Robocopy log artifacts",
         "First of 23 automated exfiltration sessions.", True),
        ("2026-01-10 22:47:00", "ACCESS_EVENT",
         "First USB device insertion — unknown device",
         "USB device (ID: USBSTOR\\Disk&Ven_SanDisk&...) inserted outside business hours. "
         "NTFS $LogFile shows write activity to unknown external volume.",
         "Jason Davis", "USB Device (SanDisk, unrecovered)", "Windows Event Log ID 20001",
         "Additional unrecovered exfiltration vector.", False),
        ("2026-01-15 10:30:00", "NETWORK_ACTIVITY",
         "Personal Dropbox sync begins — corporate files uploaded to personal account",
         "Dropbox client begins syncing files from NovaStar project directories "
         "to personal account j.davis.personal@gmail.com",
         "Jason Davis", "Dropbox application", "Dropbox client SQLite artifacts",
         "Third exfiltration channel identified — cloud-based.", True),
        ("2026-01-30 02:00:00", "FILE_OPERATION",
         "Final automated robocopy exfiltration (session 23)",
         "Last recorded execution of scheduled exfiltration task. Total data transferred "
         "across all sessions: 47.3 GB of proprietary NovaStar source code.",
         "Scheduled Task", "E:\\NovaStar_Backup\\", "Robocopy log artifacts",
         "Exfiltration of 47.3 GB total across 23 sessions spanning January 2026.", True),
        ("2026-01-31 08:15:00", "SUSPECT_ACTION",
         "Subject submits resignation letter to NovaStar HR",
         "Email resignation submitted to hr@novastar.com and supervisor. Two weeks notice given. "
         "Last day stated as February 14, 2026.",
         "Jason Davis", "Resignation email", "Corporate email archive (EV-003)",
         "Resignation follows completion of primary exfiltration phase — consistent with planned departure.", True),
        ("2026-02-01 01:33:44", "SUSPECT_ACTION",
         "Eraser.exe first executed — attempted evidence destruction",
         "Disk wiping tool 'Eraser' executed for the first time after resignation submission. "
         "Targeted the Temp directory containing robocopy logs.",
         "Jason Davis", "Eraser.exe", "Windows Prefetch artifacts",
         "Attempted destruction of evidence after resignation — consciousness of guilt.", True),
        ("2026-02-05 09:00:00", "LEGAL_EVENT",
         "NovaStar security team contacts FBI Cyber Division",
         "NovaStar Technologies VP of Security contacts FBI Cyber Division duty agent "
         "to report suspected insider threat and trade secret theft.",
         "NovaStar Security / FBI", "", "Case file",
         "Initiates federal investigation.", True),
        ("2026-02-10 14:22:00", "LEGAL_EVENT",
         "Search Warrant 2026-SW-1234 authorized",
         "U.S. Magistrate Judge Karen L. Whitfield, NDTX, authorizes Search Warrant "
         "No. 2026-SW-1234 for the subject's company-issued laptop and personal external drive.",
         "U.S. Magistrate Judge Whitfield", "SW 2026-SW-1234", "Court records",
         "Legal authority for evidence seizure established.", True),
        ("2026-02-14 09:47:00", "LEGAL_EVENT",
         "Search warrant executed — evidence seized",
         "Agents execute Search Warrant 2026-SW-1234 at NovaStar Technologies. "
         "Dell Latitude 7520 (EV-001) and Seagate 2TB drive (EV-002) seized. "
         "Subject's final day of employment; present during seizure.",
         "FBI CART / FBI Agents", "Dell Latitude 7520, Seagate 2TB", "Evidence log",
         "Evidence collection pursuant to lawful warrant.", True),
        ("2026-02-15 09:00:00", "INVESTIGATION_STEP",
         "Forensic examination begins — Edward Marez assigned",
         "Evidence items EV-001 and EV-002 received by FBI CART. Edward Marez, "
         "Senior Digital Forensic Examiner, assigned as lead examiner. "
         "Forensic images acquired; hash values verified.",
         "Edward Marez / FBI CART", "EV-001, EV-002", "Chain of custody records",
         "Examination commences following proper evidence intake procedures.", True),
    ]

    ev_id_map = {1: ev1.evidence_id, 2: ev2.evidence_id, 3: ev3.evidence_id, 4: ev4.evidence_id}
    for dt, etype, title, desc, actor, artifact, source, significance, verified in events_data:
        timeline_builder.add_event(
            case_number=CASE_NUM,
            event_datetime=dt,
            event_title=title,
            event_type=etype,
            description=desc,
            actor=actor,
            artifact=artifact,
            source=source,
            significance=significance,
            verified=verified,
            confidence="HIGH" if verified else "MEDIUM",
        )
    print(f"  [✓] Added {len(events_data)} timeline events")

    # ── 5. SET EXECUTIVE SUMMARY AND CONCLUSIONS ──────────────────
    print(f"\n  [5/8] Writing executive summary and conclusions...")
    case_mgr.update_case_field(
        CASE_NUM,
        status="ACTIVE",
        executive_summary=(
            "The FBI Computer Analysis and Response Team (CART) conducted a digital forensic "
            "examination of evidence seized pursuant to Search Warrant No. 2026-SW-1234 in "
            "the matter of United States v. Jason Davis, a suspected insider threat at "
            "NovaStar Technologies, Inc. The examination revealed compelling evidence of a "
            "premeditated trade secret theft scheme spanning approximately 4 months. "
            "The subject systematically exfiltrated 47.3 GB of proprietary source code to "
            "a personal external drive, transmitted confidential architecture documents to "
            "a competing company (QuantumDrive Technologies) via corporate email, utilized "
            "personal cloud storage (Dropbox) as an additional exfiltration channel, and "
            "attempted to destroy digital evidence using disk-wiping software in the days "
            "prior to the search warrant execution. The evidence supports prosecution under "
            "18 U.S.C. § 1832 (Trade Secret Theft), 18 U.S.C. § 1030 (CFAA), "
            "18 U.S.C. § 1343 (Wire Fraud), and potentially 18 U.S.C. § 1519 (Obstruction)."
        ),
        conclusions=(
            "Based on the digital forensic examination conducted in this matter, it is my "
            "professional opinion, held to a reasonable degree of forensic certainty, that: "
            "(1) Jason Davis intentionally and systematically exfiltrated NovaStar Technologies "
            "proprietary source code and confidential documents to personal external storage "
            "and a personal cloud account between November 2025 and January 2026; "
            "(2) The exfiltration was automated using a scheduled task created specifically for "
            "this purpose, demonstrating premeditation and intent; "
            "(3) At least one confidential NovaStar document was transmitted directly to "
            "QuantumDrive Technologies via corporate email; "
            "(4) An active VPN connection to QuantumDrive's corporate network was established "
            "at the time of device seizure; and "
            "(5) Davis attempted to destroy forensic evidence using disk-wiping software after "
            "submitting his resignation and prior to the warrant execution. "
            "All opinions are based on forensic analysis conducted pursuant to NIST SP 800-86, "
            "SWGDE Best Practices, and FBI CART examination standards."
        ),
        methodology=(
            "The examination followed the four-phase NIST SP 800-86 forensic process: "
            "(1) Collection — Evidence items received, documented, and cryptographic hash values "
            "calculated using FTK Imager 4.7.3.81 with hardware write blockers; "
            "(2) Examination — Forensic images analyzed using EnCase 23.4 and Magnet AXIOM 7.2 "
            "for file system artifacts, deleted file recovery, email analysis, registry forensics, "
            "Windows artifact analysis (prefetch, event logs, USN journal, MFT, $I30), "
            "and cloud storage review; "
            "(3) Analysis — Artifacts correlated to establish timeline, intent, and scope of "
            "exfiltration using timeline analysis in Magnet AXIOM and manual review; "
            "(4) Reporting — Findings documented per DOJ/FBI CART reporting standards."
        ),
        objectives=[
            "Determine whether unauthorized access to company systems occurred",
            "Identify any evidence of data exfiltration or trade secret theft",
            "Reconstruct the timeline of suspect activity during the investigation period",
            "Preserve and document all evidence in a court-admissible manner",
            "Identify any additional exfiltration vectors or unrecovered evidence",
            "Document findings suitable for use in federal criminal prosecution",
        ],
    )
    print(f"  [✓] Executive summary and conclusions documented")

    # ── 6. GENERATE ALL REPORTS ─────────────────────────────────────
    print(f"\n  [6/8] Generating forensic report...")
    rpath = report_gen.generate(CASE_NUM, "forensic", "html", output_dir)
    print(f"  [✓] Forensic Examination Report → {rpath}")

    print(f"\n  [7/8] Generating expert witness report...")
    wpath = witness_gen.generate(CASE_NUM, "html", output_dir)
    print(f"  [✓] Expert Witness Report → {wpath}")

    print(f"\n  [8/8] Generating executive summary...")
    epath = report_gen.generate(CASE_NUM, "executive", "html", output_dir)
    print(f"  [✓] Executive Summary → {epath}")

    # Also generate inventory and timeline
    ipath = report_gen.generate(CASE_NUM, "inventory", "html", output_dir)
    tpath = report_gen.generate(CASE_NUM, "timeline", "html", output_dir)
    jpath = report_gen.generate(CASE_NUM, "forensic", "json", output_dir)
    print(f"  [✓] Evidence Inventory → {ipath}")
    print(f"  [✓] Timeline Report → {tpath}")
    print(f"  [✓] JSON Export → {jpath}")

    print()
    print("=" * 70)
    print("  DEMO COMPLETE — Operation Phantom Wire")
    print("=" * 70)
    print(f"  Case Number  : {CASE_NUM}")
    print(f"  Findings     : 7 (3 critical, 3 high, 1 medium)")
    print(f"  Evidence Items: 4")
    print(f"  Timeline Events: {len(events_data)}")
    print(f"  Reports Generated: 6")
    print()
    print("  Open any .html file in a browser to view the formatted reports.")
    print(f"  Reports saved to: {output_dir}")
    print("=" * 70)
    print()


if __name__ == "__main__":
    main()
