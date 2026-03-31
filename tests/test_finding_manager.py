"""
Tests for ForensicReporter FindingManager
Author: Edward Marez
License: MIT
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


@pytest.fixture
def temp_data_dir(monkeypatch, tmp_path):
    import forensicreporter.utils as utils_mod
    temp_dir = tmp_path / "data"
    monkeypatch.setattr(utils_mod, "DATA_DIR", temp_dir)
    return temp_dir


def setup_case(temp_data_dir, case_number="FIND-001"):
    from forensicreporter.case_manager import CaseManager
    mgr = CaseManager()
    mgr.create_case(
        case_number=case_number,
        case_name="Finding Test Case",
        examiner_name="Edward Marez",
        agency="FBI CART",
    )
    return case_number


class TestFindingCreation:
    def test_add_basic_finding(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir)
        mgr = FindingManager()
        f = mgr.add_finding(cn, title="Test Finding", severity="high")
        assert f.title == "Test Finding"
        assert f.severity == "high"
        assert f.finding_id.startswith("FIND-")

    def test_add_finding_with_full_metadata(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "FULL-001")
        mgr = FindingManager()
        f = mgr.add_finding(
            case_number=cn,
            title="Full Finding",
            severity="critical",
            category="Data Exfiltration",
            description="47 GB of data copied to external drive.",
            technical_details="Robocopy artifacts found in temp folder.",
            significance="Shows intentional exfiltration.",
            legal_implications="Violates 18 USC 1832.",
            evidence_ids=["EV-001"],
            legal_references=["18 USC § 1832", "FRE 901"],
            recommendations="Preserve all evidence.",
        )
        assert f.severity == "critical"
        assert f.category == "Data Exfiltration"
        assert "EV-001" in f.evidence_ids
        assert "18 USC § 1832" in f.legal_references
        assert "FRE 901" in f.legal_references

    def test_add_multiple_findings(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "MULTI-001")
        mgr = FindingManager()
        for i, sev in enumerate(["critical", "high", "medium", "low", "informational"]):
            mgr.add_finding(cn, title=f"Finding {i}", severity=sev)
        findings = mgr.list_findings(cn)
        assert len(findings) == 5

    def test_invalid_severity_raises_error(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "INVSEV-001")
        mgr = FindingManager()
        with pytest.raises(ValueError):
            mgr.add_finding(cn, title="Bad Severity", severity="catastrophic")


class TestFindingRetrieval:
    def test_get_finding_by_id(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "GET-001")
        mgr = FindingManager()
        created = mgr.add_finding(cn, title="Get Test", severity="medium")
        retrieved = mgr.get_finding(cn, created.finding_id)
        assert retrieved.finding_id == created.finding_id
        assert retrieved.title == created.title

    def test_get_nonexistent_finding_raises_error(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "GETNO-001")
        mgr = FindingManager()
        with pytest.raises(KeyError):
            mgr.get_finding(cn, "FIND-NONEXISTENT")

    def test_list_findings_sorted_by_severity(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "SORT-001")
        mgr = FindingManager()
        # Add in mixed order
        mgr.add_finding(cn, "Low Finding", "low")
        mgr.add_finding(cn, "Critical Finding", "critical")
        mgr.add_finding(cn, "Medium Finding", "medium")
        mgr.add_finding(cn, "High Finding", "high")
        findings = mgr.list_findings(cn, sort_by_severity=True)
        severities = [f.severity for f in findings]
        assert severities[0] == "critical"
        assert severities[1] == "high"
        assert severities[2] == "medium"
        assert severities[3] == "low"

    def test_filter_by_severity(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "FILTER-001")
        mgr = FindingManager()
        mgr.add_finding(cn, "Critical 1", "critical")
        mgr.add_finding(cn, "Critical 2", "critical")
        mgr.add_finding(cn, "High 1", "high")
        critical = mgr.list_findings(cn, severity_filter="critical")
        assert len(critical) == 2
        high = mgr.list_findings(cn, severity_filter="high")
        assert len(high) == 1

    def test_filter_by_category(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "CATFILTER-001")
        mgr = FindingManager()
        mgr.add_finding(cn, "Exfil 1", category="Data Exfiltration")
        mgr.add_finding(cn, "Exfil 2", category="Data Exfiltration")
        mgr.add_finding(cn, "Access 1", category="Unauthorized Access")
        exfil = mgr.list_findings(cn, category_filter="Data Exfiltration")
        assert len(exfil) == 2


class TestFindingCounts:
    def test_severity_counts(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "COUNT-001")
        mgr = FindingManager()
        mgr.add_finding(cn, "C1", "critical")
        mgr.add_finding(cn, "C2", "critical")
        mgr.add_finding(cn, "H1", "high")
        mgr.add_finding(cn, "M1", "medium")
        counts = mgr.findings_count_by_severity(cn)
        assert counts["critical"] == 2
        assert counts["high"] == 1
        assert counts["medium"] == 1
        assert counts["low"] == 0

    def test_empty_case_counts(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "EMPTYCOUNT-001")
        mgr = FindingManager()
        counts = mgr.findings_count_by_severity(cn)
        assert all(v == 0 for v in counts.values())


class TestFindingUpdates:
    def test_update_finding_severity(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "UPDSEV-001")
        mgr = FindingManager()
        f = mgr.add_finding(cn, "Update Test", "medium")
        updated = mgr.update_finding(cn, f.finding_id, severity="high")
        assert updated.severity == "high"

    def test_link_evidence_to_finding(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "LINKEV-001")
        mgr = FindingManager()
        f = mgr.add_finding(cn, "Link Test", "medium")
        updated = mgr.link_evidence(cn, f.finding_id, "EV-001")
        assert "EV-001" in updated.evidence_ids

    def test_link_duplicate_evidence_not_duplicated(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "DUPLINK-001")
        mgr = FindingManager()
        f = mgr.add_finding(cn, "Dup Link Test", "medium")
        mgr.link_evidence(cn, f.finding_id, "EV-001")
        mgr.link_evidence(cn, f.finding_id, "EV-001")
        updated = mgr.get_finding(cn, f.finding_id)
        assert updated.evidence_ids.count("EV-001") == 1


class TestFindingDeletion:
    def test_delete_finding(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "DELF-001")
        mgr = FindingManager()
        f = mgr.add_finding(cn, "Delete Me", "low")
        mgr.delete_finding(cn, f.finding_id)
        findings = mgr.list_findings(cn)
        assert len(findings) == 0

    def test_delete_nonexistent_finding_raises_error(self, temp_data_dir):
        from forensicreporter.finding_manager import FindingManager
        cn = setup_case(temp_data_dir, "DELFNO-001")
        mgr = FindingManager()
        with pytest.raises(KeyError):
            mgr.delete_finding(cn, "FIND-NONEXISTENT")


class TestFindingSeverityProps:
    def test_severity_label(self, temp_data_dir):
        from forensicreporter.finding_manager import Finding
        f = Finding(severity="critical")
        assert f.severity_label == "CRITICAL"

    def test_severity_color(self, temp_data_dir):
        from forensicreporter.finding_manager import Finding
        f = Finding(severity="high")
        assert "#" in f.severity_color
