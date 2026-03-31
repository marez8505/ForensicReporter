# Legal References

This directory contains the ForensicReporter legal reference database — a curated collection of federal statutes, rules of evidence, case precedents, and forensic standards relevant to digital forensic investigations.

## Files

| File | Contents |
|------|----------|
| `federal_laws.json` | Federal statutes relevant to computer crimes and digital investigations |
| `rules_of_evidence.json` | Federal Rules of Evidence applicable to digital and electronic evidence |
| `case_precedents.json` | Landmark court decisions shaping digital forensic practice |
| `standards.json` | Industry and government forensic standards (NIST, SWGDE, ISO, FBI CART) |

## Federal Laws Covered

- **18 U.S.C. § 1030** — Computer Fraud and Abuse Act (CFAA)
- **18 U.S.C. §§ 2510-2522** — Electronic Communications Privacy Act (ECPA)
- **18 U.S.C. §§ 2701-2712** — Stored Communications Act (SCA)
- **18 U.S.C. § 1343** — Wire Fraud
- **18 U.S.C. §§ 1028/1028A** — Identity Theft / Aggravated Identity Theft
- **18 U.S.C. § 1956** — Money Laundering
- **18 U.S.C. § 2252A** — Child Exploitation (reference only)
- **18 U.S.C. §§ 1831-1839** — Economic Espionage Act
- **Texas Penal Code Chapter 33** — Texas Computer Crimes

## Rules of Evidence Covered

- **FRE 401/402** — Relevance
- **FRE 403** — Unfair Prejudice
- **FRE 702** — Expert Testimony (Daubert Standard)
- **FRE 703** — Bases of Expert Opinion
- **FRE 801-807** — Hearsay and Exceptions
- **FRE 901** — Authentication
- **FRE 902** — Self-Authentication (including 902(13) and 902(14) for digital evidence)
- **FRE 1001-1008** — Best Evidence Rule

## Case Precedents Covered

- **Daubert v. Merrell Dow (1993)** — Expert testimony standard (FRE 702 gatekeeping)
- **Kumho Tire Co. v. Carmichael (1999)** — Extended Daubert to all expert/technical testimony
- **United States v. Comprehensive Drug Testing (2009)** — Digital evidence seizure scope
- **Riley v. California (2014)** — Warrant requirement for cell phone searches
- **Carpenter v. United States (2018)** — Warrant requirement for cell-site location information
- **United States v. Jones (2012)** — GPS tracking and Fourth Amendment
- **United States v. Ganias (2016)** — Retention and later search of forensic images

## Standards Covered

- **NIST SP 800-86** — Guide to Integrating Forensic Techniques into Incident Response
- **SWGDE Best Practices** — Scientific Working Group on Digital Evidence standards
- **ISO/IEC 27037:2012** — Digital evidence identification, collection, acquisition, preservation
- **DOJ/FBI CART Standards** — Federal law enforcement digital forensic standards
- **ACPO Good Practice Guide** — Four principles of digital evidence
- **RFC 3227** — Order of volatility and evidence collection guidelines

## Usage in ForensicReporter

These reference files are loaded by the `LegalEngine` class (`forensicreporter/legal_engine.py`) and used to:

1. Attach relevant legal citations to findings
2. Generate the legal references appendix in forensic reports
3. Provide the legal authority framework for expert witness reports
4. Validate that report content addresses applicable legal standards

## Disclaimer

This reference database is provided for educational and informational purposes only. It does not constitute legal advice. Laws and regulations change — always consult current official sources and qualified legal counsel for active investigations or legal proceedings.
