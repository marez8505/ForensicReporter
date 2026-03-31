# ForensicReporter

**Forensic Investigation Report Generator and Case Management System**

A professional Python tool for generating court-admissible digital forensic reports following DOJ/FBI CART standards. Designed for digital forensic examiners, legal professionals, and students of cyber law.

**Author:** Edward Marez  
**Course:** CSIS-3353 Cyber Law and the Legal System — Austin Community College  
**License:** MIT  

---

## Overview

ForensicReporter automates the creation of professional forensic documentation that satisfies federal evidentiary standards. It enforces structured documentation practices aligned with NIST SP 800-86, SWGDE Best Practices, and the Federal Rules of Evidence — the same standards used by the FBI Computer Analysis and Response Team (CART) and other federal digital forensic units.

The tool generates:

| Report Type | Description |
|---|---|
| **Forensic Examination Report** | Full DOJ/FBI CART-format report with all 10 required sections |
| **Expert Witness Report** | Daubert/FRE 702-compliant expert testimony documentation |
| **Executive Summary** | Non-technical overview for decision-makers |
| **Evidence Inventory** | Complete evidence log with chain of custody |
| **Investigation Timeline** | Chronological event reconstruction |
| **JSON Export** | Machine-readable structured data export |

---

## Installation

```bash
git clone https://github.com/edwardmarez/forensicreporter
cd forensicreporter
pip install -r requirements.txt
pip install -e .
```

**Requirements:** Python 3.9+ and `jinja2>=3.1.0`

---

## Quick Start — Demo

Run the complete demo to see ForensicReporter in action. It creates a full fictitious case — **Operation Phantom Wire** — a corporate insider threat investigation:

```bash
cd ForensicReporter
python -m forensicreporter demo --output ./reports
```

This generates a complete case with:
- 4 evidence items with hash values and chain of custody
- 7 forensic findings (3 critical, 3 high, 1 medium)
- 13 timeline events from initial contact through warrant execution
- All 6 report types as formatted HTML and JSON

Open any `.html` file in a browser for a print-ready, professionally formatted forensic report.

---

## CLI Usage

### Create a Case

```bash
python -m forensicreporter new-case \
  --number "2026-DF-0089" \
  --name "Operation Phantom Wire" \
  --examiner "Edward Marez" \
  --title "Senior Digital Forensic Examiner" \
  --agency "FBI CART" \
  --authority "Search Warrant" \
  --auth-number "2026-SW-1234" \
  --auth-official "U.S. Magistrate Judge K.L. Whitfield, NDTX" \
  --case-type "Corporate Insider Threat"
```

### Add Evidence

```bash
python -m forensicreporter add-evidence \
  --case "2026-DF-0089" \
  --item "Dell Latitude 7520 Laptop S/N: ABC123" \
  --type DISK_IMAGE \
  --make Dell --model "Latitude 7520" \
  --serial "SVC7520-0042" \
  --hash-md5 "a1b2c3d4e5f6..." \
  --hash-sha256 "3a7b9c2e1d4f..." \
  --acq-tool "FTK Imager 4.7.3.81"
```

### Add a Finding

```bash
python -m forensicreporter add-finding \
  --case "2026-DF-0089" \
  --title "Deleted browser history recovery" \
  --severity critical \
  --description "Recovered 847 deleted browser history entries..." \
  --legal-ref "18 USC § 1030" \
  --legal-ref "FRE 901"
```

### Add Timeline Events

```bash
python -m forensicreporter timeline add \
  --case "2026-DF-0089" \
  --datetime "2026-01-15 14:30" \
  --title "Suspect accessed classified documents" \
  --type ACCESS_EVENT \
  --actor "Jane Doe" \
  --evidence-id "EV-001"

python -m forensicreporter timeline view --case "2026-DF-0089"
```

### Generate Reports

```bash
# Full forensic examination report
python -m forensicreporter report --case "2026-DF-0089" --type forensic --format html --output ./reports

# Expert witness report (FRE 702 / Daubert compliant)
python -m forensicreporter report --case "2026-DF-0089" --type witness --format html --output ./reports

# Executive summary (non-technical)
python -m forensicreporter report --case "2026-DF-0089" --type executive --format html --output ./reports

# All reports at once
python -m forensicreporter report --case "2026-DF-0089" --type all --output ./reports
```

### Legal Reference Database

```bash
# List all references
python -m forensicreporter legal list --type all

# Look up a specific citation
python -m forensicreporter legal lookup CFAA
python -m forensicreporter legal lookup "FRE 702"
python -m forensicreporter legal lookup DAUBERT

# Get citation suggestions from text
python -m forensicreporter legal suggest "unauthorized access to corporate servers"
```

---

## Python API

```python
from forensicreporter import (
    CaseManager, FindingManager, EvidenceTracker,
    TimelineBuilder, LegalEngine, ReportGenerator, WitnessReportGenerator
)

# Create a case
case_mgr = CaseManager()
case = case_mgr.create_case(
    case_number="2026-DF-0001",
    case_name="Example Investigation",
    examiner_name="Edward Marez",
    agency="FBI CART",
    legal_authority="Search Warrant",
    authority_number="2026-SW-100",
)

# Add evidence
tracker = EvidenceTracker()
item = tracker.add_evidence(
    case_number="2026-DF-0001",
    description="Dell Laptop — company issued",
    evidence_type="DISK_IMAGE",
    hash_sha256="abc123...",
)

# Add findings
finding_mgr = FindingManager()
finding = finding_mgr.add_finding(
    case_number="2026-DF-0001",
    title="Mass data exfiltration to external drive",
    severity="critical",
    legal_references=["18 USC § 1832", "FRE 901"],
)

# Query legal database
engine = LegalEngine()
cfaa = engine.get_law("CFAA")
fre702 = engine.get_rule("FRE_702")
daubert = engine.get_case("DAUBERT")
suggestions = engine.suggest_citations("unauthorized access")

# Generate reports
gen = ReportGenerator()
path = gen.generate("2026-DF-0001", report_type="forensic", output_format="html")
print(f"Report saved to: {path}")
```

---

## Project Structure

```
ForensicReporter/
├── forensicreporter/
│   ├── __init__.py             # Package entry point and exports
│   ├── __main__.py             # Enables python -m forensicreporter
│   ├── main.py                 # CLI: new-case, add-finding, add-evidence, timeline, report, demo
│   ├── case_manager.py         # Case CRUD with full metadata and classification
│   ├── finding_manager.py      # Document findings with evidence links, severity, legal references
│   ├── evidence_tracker.py     # Evidence inventory with hash verification and CoC
│   ├── timeline_builder.py     # Investigation timeline with event sequencing
│   ├── legal_engine.py         # Legal citation database and citation services
│   ├── report_generator.py     # Court-ready report generation (forensic, executive, inventory, timeline)
│   ├── witness_report.py       # Expert witness report and testimony documentation
│   ├── templates/
│   │   ├── forensic_report.html    # Full forensic examination report
│   │   ├── expert_witness.html     # Expert witness report template
│   │   ├── evidence_inventory.html # Evidence inventory with full CoC
│   │   ├── timeline_report.html    # Investigation timeline report
│   │   └── executive_summary.html  # Non-technical executive summary
│   └── utils.py                # Utilities: hashing, JSON persistence, date helpers
├── legal_references/
│   ├── federal_laws.json       # 9 federal statutes with provisions and penalties
│   ├── rules_of_evidence.json  # 9 FRE rules with digital forensics application notes
│   ├── case_precedents.json    # 7 landmark cases with forensic relevance
│   ├── standards.json          # 6 forensic standards (NIST, SWGDE, ISO, FBI CART)
│   └── README.md
├── tests/
│   ├── __init__.py
│   ├── test_case_manager.py    # CaseManager CRUD tests
│   ├── test_finding_manager.py # FindingManager tests
│   ├── test_timeline_builder.py # TimelineBuilder tests
│   └── test_legal_engine.py   # LegalEngine lookup and suggestion tests
├── requirements.txt            # jinja2 only
├── setup.py
├── LICENSE
└── README.md
```

---

## Legal Framework

### Federal Digital Forensics Standards

#### DOJ/FBI CART Report Format

The FBI Computer Analysis and Response Team (CART) is the federal standard for digital forensic documentation in criminal investigations. CART reports must include:

1. Cover page with case number, examiner credentials, agency, and classification
2. Authorization section documenting the legal basis for examination
3. Executive summary understandable by non-technical decision-makers
4. Scope and objectives defining what was examined and why
5. Equipment and tools list with versions and validation status
6. Evidence received with hash values and custody status
7. Examination methodology documented step-by-step
8. Findings organized by forensic significance
9. Timeline of events reconstructed from digital artifacts
10. Conclusions stated to a reasonable degree of forensic certainty

ForensicReporter generates all 10 sections automatically from structured case data.

#### NIST SP 800-86

[NIST SP 800-86](https://csrc.nist.gov/publications/detail/sp/800-86/final) establishes the four-phase forensic process:

| Phase | Activities |
|---|---|
| **Collection** | Identify, label, record, and acquire data while preserving integrity |
| **Examination** | Process collected data using automated and manual methods |
| **Analysis** | Analyze results using legally justifiable methods |
| **Reporting** | Report results in a manner appropriate for the audience |

---

### The Daubert Standard and FRE 702

The admissibility of expert witness testimony in federal court is governed by **Federal Rule of Evidence 702** as interpreted by the Supreme Court in *Daubert v. Merrell Dow Pharmaceuticals, Inc.*, 509 U.S. 579 (1993).

#### The Four FRE 702 Requirements

For expert testimony to be admissible, the proponent must demonstrate:

1. **Qualifications** — The witness is qualified as an expert by knowledge, skill, experience, training, or education
2. **Sufficient Facts** — The testimony is based on sufficient facts or data
3. **Reliable Methods** — The testimony is the product of reliable principles and methods
4. **Reliable Application** — The expert has reliably applied the methods to the facts of the case

#### The Daubert Factors

Courts evaluate reliability using these factors (*Daubert*, 509 U.S. at 593–94):

| Factor | Digital Forensics Application |
|---|---|
| **Testability** | Forensic tools (EnCase, FTK, Autopsy) have been tested and validated |
| **Peer Review** | Methods documented in SWGDE, DFRWS publications, NIST guidelines |
| **Known Error Rate** | Tool validation studies provide documented error rates |
| **Standards and Controls** | SWGDE, NIST, ISO 27037, FBI CART define controlling standards |
| **General Acceptance** | IACIS, ACFE, ISFCE practitioner communities accept standard forensic methods |

*Kumho Tire Co. v. Carmichael*, 526 U.S. 137 (1999) extended Daubert to all expert testimony, including technical experts like digital forensic examiners.

ForensicReporter's Expert Witness Report includes a built-in Daubert compliance checklist covering all seven criteria.

---

### Chain of Custody Requirements

Chain of custody (CoC) is the documented record of every person who had possession of evidence from the moment of seizure through trial. Breaks in the chain of custody can:

- Result in evidence suppression motions
- Allow opposing counsel to attack evidence integrity
- Create reasonable doubt regarding evidence authenticity

**ForensicReporter CoC tracking includes:**
- Time-stamped log of every custody transfer
- Person performing each action
- Location of evidence at each stage
- Condition of evidence at transfer
- Hash verification records (MD5 and SHA-256)

Under **FRE 901**, digital evidence must be authenticated before admission. Hash verification — proving the forensic image is bit-for-bit identical to the original — is the gold standard authentication method for digital evidence. Per **FRE 1001-1003**, a hash-verified forensic image is treated as an "original" for evidentiary purposes.

---

### Key Federal Statutes

| Statute | Title | Common Digital Forensics Context |
|---|---|---|
| 18 U.S.C. § 1030 | Computer Fraud and Abuse Act (CFAA) | Unauthorized computer access, hacking |
| 18 U.S.C. §§ 2510-2522 | Electronic Communications Privacy Act | Wiretapping, intercepted communications |
| 18 U.S.C. §§ 2701-2712 | Stored Communications Act | Stored emails, cloud data |
| 18 U.S.C. § 1343 | Wire Fraud | Internet-based fraud schemes |
| 18 U.S.C. §§ 1028/1028A | Identity Theft | PII theft, credential fraud |
| 18 U.S.C. § 1956 | Money Laundering | Cryptocurrency investigations |
| 18 U.S.C. §§ 1831-1839 | Economic Espionage Act | Trade secret theft |
| 18 U.S.C. § 2252A | Child Exploitation (reference only) | CSAM investigations |

---

### Key Case Law

| Case | Year | Holding | Forensic Impact |
|---|---|---|---|
| *Daubert v. Merrell Dow* | 1993 | FRE 702 governs expert testimony; judges are gatekeepers | Forensic methods must satisfy reliability factors |
| *Kumho Tire v. Carmichael* | 1999 | Daubert extends to all expert testimony, including technical | Digital forensic examiners are subject to full Daubert scrutiny |
| *United States v. Comprehensive Drug Testing* | 2009 | Digital search warrants must limit scope; avoid over-seizure | Forensic searches must stay within warrant scope |
| *Riley v. California* | 2014 | Warrant required before searching a cell phone | Always verify warrant authorizes mobile device examination |
| *Carpenter v. United States* | 2018 | Warrant required for cell-site location information | Third-party doctrine has limits for comprehensive digital records |
| *United States v. Jones* | 2012 | GPS tracking is a Fourth Amendment search | Physical tracking devices require warrants |

---

## CSIS-3353 Cyber Law Course Connections

This project directly maps to the following CSIS-3353 course topics:

| Course Topic | ForensicReporter Feature |
|---|---|
| Computer Fraud and Abuse Act | CFAA citations in `legal_engine.py`; enforced in finding documentation |
| Electronic Communications Privacy Act | ECPA/SCA references; communication evidence handling |
| Fourth Amendment in the Digital Age | Riley, Carpenter, Jones cases in `case_precedents.json` |
| Expert Witness Standards | FRE 702, Daubert checklist in `witness_report.py` |
| Chain of Custody | Full CoC tracking in `evidence_tracker.py` |
| Rules of Evidence for Digital Evidence | FRE 901, 1001-1008 in `rules_of_evidence.json` |
| Federal Forensic Documentation Standards | DOJ/FBI CART format in `forensic_report.html` |
| Trade Secret Law | Economic Espionage Act; DTSA references |

---

## Running Tests

```bash
cd ForensicReporter
pip install pytest
pytest tests/ -v
```

Expected output: All tests passing. The test suite covers:
- **CaseManager**: CRUD operations, persistence, metadata
- **FindingManager**: Severity levels, filtering, evidence linking
- **TimelineBuilder**: Chronological sorting, filtering, date ranges
- **LegalEngine**: Citation lookup, suggestion, Daubert checklist

---

## Sample Report Output

After running `python -m forensicreporter demo`, open the generated HTML files to see:

- **Forensic Report**: Full 10-section DOJ/FBI CART format report with cover page, table of contents, evidence inventory, color-coded findings, visual timeline, and legal appendix
- **Expert Witness Report**: FRE 702-compliant report with Daubert compliance checklist, expert qualifications, methodology, and signed certification
- **Executive Summary**: Dashboard-style non-technical overview with severity metrics, key findings, and timeline snapshot

---

## Federal Examiner Documentation Standards

The FBI CART standard requires forensic reports to:

1. **Be objective** — Report what the evidence shows, not what investigators want to hear
2. **Be reproducible** — Another examiner with the same evidence should reach the same conclusions
3. **Document methodology** — Every step must be documented so the examination can be reviewed
4. **Report limitations** — All assumptions and limitations must be disclosed
5. **Use verified tools** — Only NIST-validated or peer-accepted tools should be cited
6. **Maintain chain of custody** — Every evidence transfer must be documented and signed

These requirements directly correspond to the Daubert reliability factors — ensuring forensic evidence meets both scientific and legal admissibility standards simultaneously.

---

## Disclaimer

ForensicReporter is designed for educational purposes and professional practice support. It does not constitute legal advice. All reports should be reviewed by qualified legal counsel before use in actual legal proceedings. Laws and procedural requirements vary by jurisdiction and change over time.

---

*ForensicReporter v1.0 — Edward Marez — CSIS-3353 Cyber Law and the Legal System — MIT License*
