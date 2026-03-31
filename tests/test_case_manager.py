"""
Tests for ForensicReporter CaseManager
Author: Edward Marez
License: MIT
"""

import sys
import os
import tempfile
import shutil
import pytest

# Ensure the project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


@pytest.fixture
def temp_data_dir(monkeypatch, tmp_path):
    """Redirect DATA_DIR to a temporary directory for isolated tests."""
    import forensicreporter.utils as utils_mod
    temp_dir = tmp_path / "data"
    monkeypatch.setattr(utils_mod, "DATA_DIR", temp_dir)
    return temp_dir


def make_manager(temp_data_dir):
    """Create a fresh CaseManager pointed at the temp directory."""
    from forensicreporter.case_manager import CaseManager
    return CaseManager()


class TestCaseCreation:
    def test_create_basic_case(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        case = mgr.create_case(
            case_number="TEST-001",
            case_name="Test Investigation",
            examiner_name="Edward Marez",
            agency="FBI CART",
        )
        assert case.case_number == "TEST-001"
        assert case.case_name == "Test Investigation"
        assert case.examiner_name == "Edward Marez"
        assert case.agency == "FBI CART"
        assert case.status == "OPEN"

    def test_create_case_with_full_metadata(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        case = mgr.create_case(
            case_number="TEST-002",
            case_name="Full Metadata Case",
            examiner_name="Edward Marez",
            agency="FBI CART",
            legal_authority="Search Warrant",
            authority_number="2026-SW-999",
            authorizing_official="Judge Smith",
            classification="UNCLASSIFIED",
            case_type="Insider Threat",
            description="A test case description.",
            scope="Examination of test devices.",
        )
        assert case.legal_authority == "Search Warrant"
        assert case.authority_number == "2026-SW-999"
        assert case.authorizing_official == "Judge Smith"
        assert case.case_type == "Insider Threat"
        assert case.classification == "UNCLASSIFIED"
        assert case.description == "A test case description."

    def test_case_id_auto_generated(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        case = mgr.create_case("TEST-003", "Auto ID Test")
        assert case.case_id.startswith("CASE-")
        assert len(case.case_id) == 13  # CASE-XXXXXXXX

    def test_duplicate_case_raises_error(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("TEST-004", "Original Case")
        with pytest.raises(ValueError, match="already exists"):
            mgr.create_case("TEST-004", "Duplicate Case")


class TestCasePersistence:
    def test_save_and_load_case(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        original = mgr.create_case(
            "PERSIST-001",
            "Persistence Test",
            examiner_name="Edward Marez",
            agency="Test Agency",
        )
        loaded = mgr.load_case("PERSIST-001")
        assert loaded.case_number == original.case_number
        assert loaded.case_name == original.case_name
        assert loaded.examiner_name == original.examiner_name
        assert loaded.case_id == original.case_id

    def test_load_nonexistent_case_raises_error(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        with pytest.raises(FileNotFoundError):
            mgr.load_case("NONEXISTENT-999")

    def test_case_exists(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("EXISTS-001", "Exists Test")
        assert mgr.case_exists("EXISTS-001") is True
        assert mgr.case_exists("EXISTS-999") is False


class TestCaseUpdates:
    def test_update_case_status(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("UPDATE-001", "Update Test")
        updated = mgr.update_case_field("UPDATE-001", status="ACTIVE")
        assert updated.status == "ACTIVE"
        # Verify persisted
        loaded = mgr.load_case("UPDATE-001")
        assert loaded.status == "ACTIVE"

    def test_close_case(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("CLOSE-001", "Close Test")
        closed = mgr.close_case("CLOSE-001", conclusions="Case closed — no violations found.")
        assert closed.status == "CLOSED"
        assert closed.date_closed is not None
        assert "no violations" in closed.conclusions

    def test_add_forensic_tool(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("TOOL-001", "Tool Test")
        mgr.add_tool("TOOL-001", "EnCase", "23.4", "OpenText", "Disk analysis")
        case = mgr.load_case("TOOL-001")
        assert len(case.tools) == 1
        assert case.tools[0]["tool_name"] == "EnCase"
        assert case.tools[0]["version"] == "23.4"

    def test_add_multiple_tools(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("MULTITOOL-001", "Multi Tool Test")
        for tool in [("EnCase", "23.4"), ("FTK Imager", "4.7.3"), ("Autopsy", "4.21")]:
            mgr.add_tool("MULTITOOL-001", tool[0], tool[1])
        case = mgr.load_case("MULTITOOL-001")
        assert len(case.tools) == 3

    def test_update_objectives(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("OBJ-001", "Objectives Test")
        objectives = ["Find deleted files", "Recover emails", "Timeline reconstruction"]
        mgr.update_case_field("OBJ-001", objectives=objectives)
        case = mgr.load_case("OBJ-001")
        assert case.objectives == objectives


class TestCaseListing:
    def test_list_cases_empty(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        cases = mgr.list_cases()
        assert isinstance(cases, list)
        assert len(cases) == 0

    def test_list_cases_multiple(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        for i in range(3):
            mgr.create_case(f"LIST-{i:03d}", f"Case {i}")
        cases = mgr.list_cases()
        assert len(cases) == 3

    def test_list_cases_summary_fields(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("FIELD-001", "Fields Test")
        cases = mgr.list_cases()
        assert len(cases) == 1
        c = cases[0]
        assert "case_number" in c
        assert "case_name" in c
        assert "status" in c
        assert "findings_count" in c
        assert "evidence_count" in c


class TestCaseDeletion:
    def test_delete_case_requires_confirm(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("DEL-001", "Delete Test")
        with pytest.raises(ValueError, match="confirm=True"):
            mgr.delete_case("DEL-001")

    def test_delete_case_confirmed(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("DEL-002", "Delete Confirm Test")
        mgr.delete_case("DEL-002", confirm=True)
        assert mgr.case_exists("DEL-002") is False

    def test_delete_nonexistent_case_raises_error(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        with pytest.raises(FileNotFoundError):
            mgr.delete_case("NONEXISTENT-999", confirm=True)


class TestCaseSummary:
    def test_case_summary_format(self, temp_data_dir):
        mgr = make_manager(temp_data_dir)
        mgr.create_case("SUM-001", "Summary Test", examiner_name="Edward Marez")
        summary = mgr.case_summary("SUM-001")
        assert "SUM-001" in summary
        assert "Summary Test" in summary
        assert "Edward Marez" in summary
