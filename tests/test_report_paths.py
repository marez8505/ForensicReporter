"""
Tests for report path-traversal hardening.

A caller-supplied filename prefix must not escape the report output directory,
including via ``..`` segments, absolute paths, or alternate separators.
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


@pytest.fixture
def case_number(temp_data_dir):
    """Create a minimal persisted case for report generation."""
    from forensicreporter.case_manager import CaseManager

    CaseManager().create_case("TEST-PATH-001", "Path traversal test")
    return "TEST-PATH-001"


def test_filename_prefix_cannot_escape_output_dir(temp_data_dir, tmp_path, case_number):
    from forensicreporter.report_generator import ReportGenerator

    out = tmp_path / "reports"
    out.mkdir()
    generator = ReportGenerator()

    path = generator.generate(
        case_number,
        "forensic",
        "html",
        output_dir=str(out),
        filename_prefix="../../fr_escape_poc",
    )

    assert path.parent == out.resolve()
    assert path.exists()
    assert not (tmp_path.parent / "fr_escape_poc_*.html").exists()


def test_absolute_prefix_stays_inside_output_dir(temp_data_dir, tmp_path, case_number):
    from forensicreporter.report_generator import ReportGenerator

    out = tmp_path / "reports"
    out.mkdir()
    generator = ReportGenerator()

    path = generator.generate(
        case_number,
        "forensic",
        "html",
        output_dir=str(out),
        filename_prefix=str(tmp_path / "absolute"),
    )

    assert path.parent == out.resolve()
    assert path.exists()


def test_witness_prefix_cannot_escape_output_dir(temp_data_dir, tmp_path, case_number):
    from forensicreporter.witness_report import WitnessReportGenerator

    out = tmp_path / "reports"
    out.mkdir()
    generator = WitnessReportGenerator()

    path = generator.generate(
        case_number,
        "html",
        output_dir=str(out),
        filename_prefix="../../fr_escape_poc",
    )

    assert path.parent == out.resolve()
    assert path.exists()
    assert not (tmp_path.parent / "fr_escape_poc_*.html").exists()


def test_normal_prefix_is_preserved(temp_data_dir, tmp_path, case_number):
    from forensicreporter.report_generator import ReportGenerator

    out = tmp_path / "reports"
    out.mkdir()
    generator = ReportGenerator()

    path = generator.generate(
        case_number,
        "forensic",
        "html",
        output_dir=str(out),
        filename_prefix="case report",
    )

    assert path.parent == out.resolve()
    assert path.name.startswith("case_report_")
    assert path.suffix == ".html"