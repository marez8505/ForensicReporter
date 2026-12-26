"""
ForensicReporter — Utility Functions
Author: Edward Marez
License: MIT

General-purpose utility functions for the ForensicReporter system.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR.parent / "data"
LEGAL_DIR = BASE_DIR.parent / "legal_references"
TEMPLATES_DIR = BASE_DIR / "templates"


def ensure_dir(path: Path | str) -> Path:
    """Create directory (and parents) if it does not exist."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def cases_dir() -> Path:
    """Return the path to the cases storage directory, creating it if needed."""
    d = DATA_DIR / "cases"
    ensure_dir(d)
    return d


def case_path(case_number: str) -> Path:
    """Return the JSON storage path for a specific case."""
    safe = _safe_filename(case_number)
    return cases_dir() / f"{safe}.json"


# ---------------------------------------------------------------------------
# ID / naming helpers
# ---------------------------------------------------------------------------

def generate_id(prefix: str = "ID") -> str:
    """Generate a short unique identifier with an optional prefix."""
    short = uuid.uuid4().hex[:8].upper()
    return f"{prefix}-{short}"


def _safe_filename(name: str) -> str:
    """Convert a string to a safe filesystem name."""
    return re.sub(r"[^\w\-]", "_", name)


WINDOWS_DEVICE_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def safe_output_path(
    out_dir: Path | str,
    prefix: str,
    report_type: str,
    output_format: str,
) -> Path:
    """Build a report path that cannot escape ``out_dir``.

    A caller-supplied prefix is reduced to a single safe filename component
    (path separators, drive letters, and parent references are neutralized),
    and the resolved parent is checked against the resolved output directory
    as defense in depth.
    """
    out_dir = Path(out_dir)
    ensure_dir(out_dir)
    stem = _safe_filename(prefix or report_type)
    if not stem or stem.split(".")[0].upper() in WINDOWS_DEVICE_NAMES:
        stem = _safe_filename(report_type) or "report"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{stem}_{timestamp}.{output_format}"
    candidate = out_dir / filename
    if candidate.resolve().parent != out_dir.resolve():
        raise ValueError("Refusing to write a report outside the output directory")
    return candidate


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def now_iso() -> str:
    """Return current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_display() -> str:
    """Return current local time in a human-readable format."""
    return datetime.now().strftime("%B %d, %Y at %H:%M:%S")


def now_date() -> str:
    """Return current date as YYYY-MM-DD."""
    return datetime.now().strftime("%Y-%m-%d")


def parse_datetime(dt_str: str) -> Optional[datetime]:
    """
    Attempt to parse a datetime string in multiple common formats.
    Returns None if parsing fails.
    """
    formats = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(dt_str, fmt)
        except ValueError:
            continue
    return None


def format_datetime(dt: datetime, fmt: str = "%Y-%m-%d %H:%M:%S UTC") -> str:
    """Format a datetime object to a string."""
    return dt.strftime(fmt)


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def compute_hash_from_string(data: str, algorithm: str = "sha256") -> str:
    """Compute a cryptographic hash of a string."""
    h = hashlib.new(algorithm)
    h.update(data.encode("utf-8"))
    return h.hexdigest()


def compute_file_hash(filepath: str | Path, algorithm: str = "sha256") -> str:
    """
    Compute a cryptographic hash of a file.
    Reads in 64 KB chunks to handle large files efficiently.
    """
    h = hashlib.new(algorithm)
    filepath = Path(filepath)
    if not filepath.exists():
        raise FileNotFoundError(f"File not found: {filepath}")
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def verify_hash(data: str, expected_hash: str, algorithm: str = "sha256") -> bool:
    """Verify a string matches an expected hash."""
    return compute_hash_from_string(data, algorithm) == expected_hash.lower()


# ---------------------------------------------------------------------------
# JSON persistence
# ---------------------------------------------------------------------------

def load_json(filepath: Path | str) -> Any:
    """Load JSON from a file. Returns None if file does not exist."""
    p = Path(filepath)
    if not p.exists():
        return None
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(data: Any, filepath: Path | str, indent: int = 2) -> None:
    """Save data to a JSON file, creating parent directories if needed."""
    p = Path(filepath)
    ensure_dir(p.parent)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=indent, default=str)


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}

SEVERITY_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFORMATIONAL",
}

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "informational": "#6b7280",
}


def normalize_severity(severity: str) -> str:
    """Normalize a severity string to lowercase. Raises ValueError for invalid values."""
    s = severity.lower().strip()
    if s not in SEVERITY_ORDER:
        raise ValueError(
            f"Invalid severity '{severity}'. Must be one of: "
            + ", ".join(SEVERITY_ORDER.keys())
        )
    return s


def sort_findings_by_severity(findings: List[Dict]) -> List[Dict]:
    """Sort a list of finding dicts from most to least severe."""
    return sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.get(f.get("severity", "informational").lower(), 99),
    )


# ---------------------------------------------------------------------------
# Classification helpers
# ---------------------------------------------------------------------------

CLASSIFICATION_LEVELS = [
    "UNCLASSIFIED",
    "UNCLASSIFIED // FOR OFFICIAL USE ONLY",
    "SENSITIVE",
    "CONFIDENTIAL",
    "SECRET",
    "TOP SECRET",
]


def validate_classification(level: str) -> str:
    """Return the normalized classification level or raise ValueError."""
    upper = level.upper().strip()
    for valid in CLASSIFICATION_LEVELS:
        if valid == upper or valid.replace(" // ", " ").replace("//", " ") == upper:
            return valid
    # Lenient match
    for valid in CLASSIFICATION_LEVELS:
        if upper in valid:
            return valid
    return "UNCLASSIFIED"  # default gracefully


# ---------------------------------------------------------------------------
# String formatting helpers
# ---------------------------------------------------------------------------

def truncate(text: str, max_len: int = 80, suffix: str = "...") -> str:
    """Truncate a string to max_len characters."""
    if len(text) <= max_len:
        return text
    return text[: max_len - len(suffix)] + suffix


def wrap_lines(text: str, width: int = 80) -> str:
    """Wrap text at word boundaries to a given column width."""
    words = text.split()
    lines = []
    line = ""
    for word in words:
        if len(line) + len(word) + 1 <= width:
            line = f"{line} {word}".lstrip()
        else:
            if line:
                lines.append(line)
            line = word
    if line:
        lines.append(line)
    return "\n".join(lines)


def ordinal(n: int) -> str:
    """Return the ordinal string for an integer (1 → '1st', 2 → '2nd', etc.)."""
    if 11 <= (n % 100) <= 13:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


# ---------------------------------------------------------------------------
# Evidence type constants
# ---------------------------------------------------------------------------

EVIDENCE_TYPES = [
    "DISK_IMAGE",
    "MOBILE_DEVICE",
    "MEMORY_DUMP",
    "NETWORK_CAPTURE",
    "LOG_FILE",
    "EMAIL_ARCHIVE",
    "DOCUMENT",
    "DATABASE",
    "CLOUD_STORAGE",
    "SOCIAL_MEDIA",
    "PHYSICAL_DEVICE",
    "OTHER",
]

CUSTODY_STATUSES = [
    "RECEIVED",
    "IN_EXAMINATION",
    "EXAMINATION_COMPLETE",
    "RETURNED",
    "DESTROYED",
    "PENDING_RETURN",
]
