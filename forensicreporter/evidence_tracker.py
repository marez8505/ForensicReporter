"""
ForensicReporter — Evidence Tracker
Author: Edward Marez
License: MIT

Evidence inventory with hash verification and chain of custody documentation.
Evidence items are embedded in the case JSON file.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .utils import (
    compute_file_hash,
    generate_id,
    now_iso,
    now_display,
    EVIDENCE_TYPES,
    CUSTODY_STATUSES,
)
from .case_manager import CaseManager


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class ChainOfCustodyEntry:
    """A single entry in the chain of custody log for an evidence item."""
    entry_id: str = field(default_factory=lambda: generate_id("COC"))
    action: str = ""             # RECEIVED, TRANSFERRED, EXAMINED, RETURNED, etc.
    date_time: str = field(default_factory=now_iso)
    performed_by: str = ""
    received_from: str = ""
    transferred_to: str = ""
    location: str = ""
    notes: str = ""
    condition: str = ""          # Condition of evidence at time of transfer

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "ChainOfCustodyEntry":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class EvidenceItem:
    """A single evidence item in the forensic investigation."""

    # Identity
    evidence_id: str = field(default_factory=lambda: generate_id("EV"))
    item_number: str = ""        # Sequential evidence item number (EV-001, EV-002, ...)
    description: str = ""
    evidence_type: str = "OTHER"

    # Physical / Device details
    make: str = ""
    model: str = ""
    serial_number: str = ""
    capacity: str = ""           # e.g. "1 TB", "256 GB"
    condition: str = ""

    # Hash verification (forensic integrity)
    hash_md5: str = ""
    hash_sha1: str = ""
    hash_sha256: str = ""
    hash_verified: bool = False
    hash_verification_date: str = ""

    # Acquisition details
    acquisition_tool: str = ""
    acquisition_method: str = ""  # STATIC, LIVE, LOGICAL, PHYSICAL
    acquisition_date: str = ""
    forensic_image_path: str = ""
    forensic_image_hash_sha256: str = ""

    # Custody status
    custody_status: str = "RECEIVED"
    date_received: str = field(default_factory=now_iso)
    received_from: str = ""
    current_location: str = ""
    storage_location: str = ""
    seal_number: str = ""

    # Chain of custody log
    chain_of_custody: List[Dict] = field(default_factory=list)

    # Metadata
    notes: str = ""
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "EvidenceItem":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    @property
    def coc_entries(self) -> List[ChainOfCustodyEntry]:
        return [ChainOfCustodyEntry.from_dict(e) for e in self.chain_of_custody]

    @property
    def has_hashes(self) -> bool:
        return bool(self.hash_md5 or self.hash_sha1 or self.hash_sha256)

    def hash_summary(self) -> str:
        parts = []
        if self.hash_md5:
            parts.append(f"MD5: {self.hash_md5}")
        if self.hash_sha1:
            parts.append(f"SHA-1: {self.hash_sha1}")
        if self.hash_sha256:
            parts.append(f"SHA-256: {self.hash_sha256}")
        return " | ".join(parts) if parts else "No hashes recorded"


# ---------------------------------------------------------------------------
# Evidence Tracker
# ---------------------------------------------------------------------------

class EvidenceTracker:
    """
    CRUD interface for evidence tracking and chain of custody management.
    Evidence items are embedded in the case JSON file.
    """

    def __init__(self):
        self._case_manager = CaseManager()

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------

    def add_evidence(
        self,
        case_number: str,
        description: str,
        evidence_type: str = "OTHER",
        make: str = "",
        model: str = "",
        serial_number: str = "",
        capacity: str = "",
        hash_md5: str = "",
        hash_sha1: str = "",
        hash_sha256: str = "",
        acquisition_tool: str = "",
        acquisition_method: str = "STATIC",
        received_from: str = "",
        current_location: str = "",
        notes: str = "",
        **kwargs,
    ) -> EvidenceItem:
        """
        Add a new evidence item to a case with optional hash values and CoC entry.

        Parameters
        ----------
        case_number : str
            Case to add this evidence to
        description : str
            Full description of the evidence item
        evidence_type : str
            Type: DISK_IMAGE, MOBILE_DEVICE, MEMORY_DUMP, NETWORK_CAPTURE,
                  LOG_FILE, EMAIL_ARCHIVE, DOCUMENT, DATABASE, CLOUD_STORAGE,
                  SOCIAL_MEDIA, PHYSICAL_DEVICE, OTHER
        make : str
            Device manufacturer
        model : str
            Device model
        serial_number : str
            Device serial number
        capacity : str
            Storage capacity (e.g., '1 TB')
        hash_md5 : str
            MD5 hash of the evidence/forensic image
        hash_sha1 : str
            SHA-1 hash of the evidence/forensic image
        hash_sha256 : str
            SHA-256 hash of the evidence/forensic image
        acquisition_tool : str
            Forensic tool used for acquisition
        acquisition_method : str
            Acquisition method: STATIC, LIVE, LOGICAL, PHYSICAL
        received_from : str
            Who transferred the evidence to the examiner
        current_location : str
            Current physical location of the evidence
        notes : str
            Additional notes

        Returns
        -------
        EvidenceItem
            The newly created evidence record
        """
        case = self._case_manager.load_case(case_number)

        # Validate evidence type
        etype = evidence_type.upper()
        if etype not in EVIDENCE_TYPES:
            etype = "OTHER"

        # Generate sequential item number
        item_num = f"EV-{(len(case.evidence_items) + 1):03d}"

        item = EvidenceItem(
            item_number=item_num,
            description=description,
            evidence_type=etype,
            make=make,
            model=model,
            serial_number=serial_number,
            capacity=capacity,
            hash_md5=hash_md5.lower() if hash_md5 else "",
            hash_sha1=hash_sha1.lower() if hash_sha1 else "",
            hash_sha256=hash_sha256.lower() if hash_sha256 else "",
            acquisition_tool=acquisition_tool,
            acquisition_method=acquisition_method.upper(),
            received_from=received_from,
            current_location=current_location,
            notes=notes,
        )

        # Apply any extra known fields
        valid = set(EvidenceItem.__dataclass_fields__.keys())  # type: ignore[attr-defined]
        for k, v in kwargs.items():
            if k in valid:
                setattr(item, k, v)

        # Add initial CoC entry
        initial_coc = ChainOfCustodyEntry(
            action="RECEIVED",
            date_time=now_iso(),
            performed_by=case.examiner_name,
            received_from=received_from or "Case submission",
            location=current_location or case.agency,
            notes=f"Evidence item received and entered into inventory as {item_num}.",
            condition="As received",
        )
        item.chain_of_custody.append(initial_coc.to_dict())

        case.evidence_items.append(item.to_dict())
        self._case_manager.save_case(case)
        return item

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def get_evidence(self, case_number: str, evidence_id: str) -> EvidenceItem:
        """Retrieve a specific evidence item by ID or item number."""
        case = self._case_manager.load_case(case_number)
        for e in case.evidence_items:
            if e.get("evidence_id") == evidence_id or e.get("item_number") == evidence_id:
                return EvidenceItem.from_dict(e)
        raise KeyError(
            f"Evidence item '{evidence_id}' not found in case '{case_number}'."
        )

    def list_evidence(self, case_number: str) -> List[EvidenceItem]:
        """List all evidence items for a case."""
        case = self._case_manager.load_case(case_number)
        return [EvidenceItem.from_dict(e) for e in case.evidence_items]

    def get_chain_of_custody(
        self, case_number: str, evidence_id: str
    ) -> List[ChainOfCustodyEntry]:
        """Return the complete chain of custody for an evidence item."""
        item = self.get_evidence(case_number, evidence_id)
        return item.coc_entries

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    def add_custody_entry(
        self,
        case_number: str,
        evidence_id: str,
        action: str,
        performed_by: str,
        notes: str = "",
        received_from: str = "",
        transferred_to: str = "",
        location: str = "",
        condition: str = "",
    ) -> EvidenceItem:
        """
        Add a chain of custody transfer event to an evidence item.

        Parameters
        ----------
        action : str
            Action performed (EXAMINED, TRANSFERRED, RETURNED, STORED, etc.)
        performed_by : str
            Name of person performing the action
        """
        case = self._case_manager.load_case(case_number)
        for i, e in enumerate(case.evidence_items):
            if e.get("evidence_id") == evidence_id or e.get("item_number") == evidence_id:
                entry = ChainOfCustodyEntry(
                    action=action.upper(),
                    date_time=now_iso(),
                    performed_by=performed_by,
                    received_from=received_from,
                    transferred_to=transferred_to,
                    location=location,
                    notes=notes,
                    condition=condition,
                )
                e.setdefault("chain_of_custody", []).append(entry.to_dict())

                # Update status if action implies a status change
                action_status_map = {
                    "EXAMINED": "IN_EXAMINATION",
                    "EXAMINATION_COMPLETE": "EXAMINATION_COMPLETE",
                    "RETURNED": "RETURNED",
                    "DESTROYED": "DESTROYED",
                }
                if action.upper() in action_status_map:
                    e["custody_status"] = action_status_map[action.upper()]

                e["updated_at"] = now_iso()
                case.evidence_items[i] = e
                self._case_manager.save_case(case)
                return EvidenceItem.from_dict(e)

        raise KeyError(
            f"Evidence item '{evidence_id}' not found in case '{case_number}'."
        )

    def verify_hash(
        self,
        case_number: str,
        evidence_id: str,
        examiner: str,
        verification_method: str = "SHA-256",
    ) -> EvidenceItem:
        """Verify the forensic image digest and record the result.

        The item's ``forensic_image_path`` is hashed and compared with the
        stored ``forensic_image_hash_sha256``. Verification fails closed: if
        no image path, no expected digest, no image file, or an unsupported
        algorithm is present, the item is marked unverified and the
        chain-of-custody entry says so. This replaces the previous behavior
        of marking every item verified without computing a digest.
        """
        case = self._case_manager.load_case(case_number)
        for i, e in enumerate(case.evidence_items):
            if e.get("evidence_id") == evidence_id or e.get("item_number") == evidence_id:
                algo_name = (verification_method or "").strip().upper()
                algo = {"SHA-256": "sha256", "SHA256": "sha256"}.get(algo_name)
                image_path = e.get("forensic_image_path") or ""
                expected = (e.get("forensic_image_hash_sha256") or "").strip().lower()

                verified = False
                if algo is None:
                    detail = (
                        "Hash verification not performed: unsupported algorithm "
                        f"{verification_method!r}; only SHA-256 forensic image "
                        "digests are stored."
                    )
                elif not image_path:
                    detail = (
                        "Hash verification not performed: no forensic image path "
                        "is recorded for this item."
                    )
                elif not expected:
                    detail = (
                        "Hash verification not performed: no expected SHA-256 "
                        "digest is recorded for the forensic image."
                    )
                elif not Path(image_path).is_file():
                    detail = (
                        "Hash verification not performed: forensic image not "
                        f"found at {image_path!r}."
                    )
                else:
                    actual = compute_file_hash(image_path, algo)
                    if actual == expected:
                        verified = True
                        detail = (
                            "Hash verification performed using SHA-256; "
                            f"digest matches ({actual})."
                        )
                    else:
                        detail = (
                            "Hash verification FAILED using SHA-256: "
                            f"expected {expected}, computed {actual}."
                        )

                e["hash_verified"] = verified
                e["hash_verification_date"] = now_iso()
                e["updated_at"] = now_iso()

                if verified:
                    action = "HASH_VERIFIED"
                    condition = "Verified intact"
                elif algo is not None and image_path and expected and Path(image_path).is_file():
                    action = "HASH_MISMATCH"
                    condition = "Mismatch - do not use"
                else:
                    action = "HASH_NOT_VERIFIED"
                    condition = "Not verified"

                entry = ChainOfCustodyEntry(
                    action=action,
                    date_time=now_iso(),
                    performed_by=examiner,
                    notes=detail,
                    condition=condition,
                )
                e.setdefault("chain_of_custody", []).append(entry.to_dict())
                case.evidence_items[i] = e
                self._case_manager.save_case(case)
                return EvidenceItem.from_dict(e)

        raise KeyError(
            f"Evidence item '{evidence_id}' not found in case '{case_number}'."
        )

    # ------------------------------------------------------------------
    # Display helpers
    # ------------------------------------------------------------------

    def evidence_summary(self, case_number: str) -> str:
        """Return a formatted text summary of all evidence items."""
        items = self.list_evidence(case_number)

        lines = [
            f"{'='*70}",
            f"EVIDENCE INVENTORY — Case {case_number}",
            f"{'='*70}",
            f"Total Evidence Items: {len(items)}",
            f"{'─'*70}",
        ]

        for item in items:
            lines.append(f"{item.item_number} [{item.evidence_type}]")
            lines.append(f"  Description : {item.description}")
            if item.make or item.model:
                lines.append(f"  Device      : {item.make} {item.model}".rstrip())
            if item.serial_number:
                lines.append(f"  Serial No.  : {item.serial_number}")
            lines.append(f"  Status      : {item.custody_status}")
            lines.append(f"  Hash (MD5)  : {item.hash_md5 or 'Not recorded'}")
            lines.append(f"  Hash (SHA256): {item.hash_sha256 or 'Not recorded'}")
            lines.append(f"  Verified    : {'YES' if item.hash_verified else 'NO'}")
            lines.append(f"  CoC Entries : {len(item.chain_of_custody)}")
            lines.append(f"{'─'*70}")

        return "\n".join(lines)

    def coc_report(self, case_number: str, evidence_id: str) -> str:
        """Return a formatted chain of custody report for a single evidence item."""
        item = self.get_evidence(case_number, evidence_id)
        lines = [
            f"{'='*70}",
            f"CHAIN OF CUSTODY — {item.item_number}",
            f"{'='*70}",
            f"Description : {item.description}",
            f"Evidence ID : {item.evidence_id}",
            f"Type        : {item.evidence_type}",
            f"{'─'*70}",
        ]

        for i, entry in enumerate(item.coc_entries, 1):
            lines.append(f"Entry #{i:02d}: {entry.action}")
            lines.append(f"  Date/Time    : {entry.date_time}")
            lines.append(f"  Performed By : {entry.performed_by}")
            if entry.received_from:
                lines.append(f"  Received From: {entry.received_from}")
            if entry.transferred_to:
                lines.append(f"  Transferred To: {entry.transferred_to}")
            if entry.location:
                lines.append(f"  Location     : {entry.location}")
            if entry.notes:
                lines.append(f"  Notes        : {entry.notes}")
            lines.append("")

        lines.append(f"{'='*70}")
        return "\n".join(lines)
