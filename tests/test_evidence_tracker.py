"""
Tests for fail-closed hash verification.

verify_hash must compute and compare the forensic image digest. It must not
mark an item verified when no image path, expected digest, or image file is
available, and it must record a mismatch rather than asserting integrity.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


@pytest.fixture
def temp_data_dir(monkeypatch, tmp_path):
    """Redirect case storage to a temporary directory for isolation."""
    import forensicreporter.utils as utils_mod

    temp_dir = tmp_path / "data"
    monkeypatch.setattr(utils_mod, "DATA_DIR", temp_dir)
    return temp_dir


def _add_evidence(temp_data_dir, tmp_path, *, image_exists=True, digest=None, with_path=True):
    """Create a case with one evidence item and an optional forensic image."""
    from forensicreporter.case_manager import CaseManager
    from forensicreporter.evidence_tracker import EvidenceTracker
    from forensicreporter.utils import compute_file_hash

    case_number = "TEST-VERIFY-001"
    CaseManager().create_case(case_number, "Hash verification test")

    image_path = str(tmp_path / "image.dd")
    if image_exists:
        with open(image_path, "wb") as handle:
            handle.write(b"forensic-image-bytes")
    expected = digest if digest is not None else (
        compute_file_hash(image_path, "sha256") if image_exists else "0" * 64
    )

    tracker = EvidenceTracker()
    item = tracker.add_evidence(
        case_number,
        "disk image",
        evidence_type="DISK_IMAGE",
        forensic_image_path=image_path if with_path else "",
        forensic_image_hash_sha256=expected,
    )
    return tracker, case_number, item


def test_verify_hash_match(temp_data_dir, tmp_path):
    tracker, case_number, item = _add_evidence(temp_data_dir, tmp_path)

    result = tracker.verify_hash(case_number, item.evidence_id, "examiner", "SHA-256")

    assert result.hash_verified is True
    assert "matches" in result.chain_of_custody[-1]["notes"].lower()


def test_verify_hash_mismatch(temp_data_dir, tmp_path):
    tracker, case_number, item = _add_evidence(temp_data_dir, tmp_path, digest="0" * 64)

    result = tracker.verify_hash(case_number, item.evidence_id, "examiner", "SHA-256")

    assert result.hash_verified is False
    assert result.chain_of_custody[-1]["action"] == "HASH_MISMATCH"
    assert "FAILED" in result.chain_of_custody[-1]["notes"]


def test_verify_hash_missing_image_fails_closed(temp_data_dir, tmp_path):
    tracker, case_number, item = _add_evidence(temp_data_dir, tmp_path, image_exists=False)

    result = tracker.verify_hash(case_number, item.evidence_id, "examiner", "SHA-256")

    assert result.hash_verified is False
    assert result.chain_of_custody[-1]["action"] == "HASH_NOT_VERIFIED"
    assert "not found" in result.chain_of_custody[-1]["notes"].lower()


def test_verify_hash_no_image_path_fails_closed(temp_data_dir, tmp_path):
    tracker, case_number, item = _add_evidence(temp_data_dir, tmp_path, with_path=False)

    result = tracker.verify_hash(case_number, item.evidence_id, "examiner", "SHA-256")

    assert result.hash_verified is False
    assert result.chain_of_custody[-1]["action"] == "HASH_NOT_VERIFIED"
    assert "no forensic image path" in result.chain_of_custody[-1]["notes"].lower()


def test_verify_hash_unsupported_algorithm_fails_closed(temp_data_dir, tmp_path):
    tracker, case_number, item = _add_evidence(temp_data_dir, tmp_path)

    result = tracker.verify_hash(case_number, item.evidence_id, "examiner", "SHA-512")

    assert result.hash_verified is False
    assert result.chain_of_custody[-1]["action"] == "HASH_NOT_VERIFIED"
    assert "unsupported algorithm" in result.chain_of_custody[-1]["notes"].lower()