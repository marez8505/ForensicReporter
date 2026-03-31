"""
Tests for ForensicReporter LegalEngine
Author: Edward Marez
License: MIT
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


@pytest.fixture
def engine():
    """Create a loaded LegalEngine instance."""
    from forensicreporter.legal_engine import LegalEngine
    return LegalEngine()  # Uses default legal_references/ directory


class TestLegalEngineLoading:
    def test_engine_loads_without_error(self, engine):
        engine.load()
        assert engine._loaded is True

    def test_engine_auto_loads_on_first_query(self, engine):
        # Don't call load() explicitly
        result = engine.get_law("CFAA")
        assert result is not None
        assert engine._loaded is True

    def test_federal_laws_loaded(self, engine):
        engine.load()
        laws = engine._federal_laws.get("laws", [])
        assert len(laws) > 0

    def test_rules_of_evidence_loaded(self, engine):
        engine.load()
        rules = engine._rules_of_evidence.get("rules", [])
        assert len(rules) > 0

    def test_case_precedents_loaded(self, engine):
        engine.load()
        cases = engine._case_precedents.get("cases", [])
        assert len(cases) > 0

    def test_standards_loaded(self, engine):
        engine.load()
        standards = engine._standards.get("standards", [])
        assert len(standards) > 0


class TestFederalLawLookup:
    def test_lookup_cfaa_by_id(self, engine):
        law = engine.get_law("CFAA")
        assert law is not None
        assert "1030" in law.get("statute", "")
        assert "Computer Fraud" in law.get("title", "")

    def test_lookup_ecpa_by_id(self, engine):
        law = engine.get_law("ECPA")
        assert law is not None
        assert "ECPA" in law.get("id", "")

    def test_lookup_sca_by_id(self, engine):
        law = engine.get_law("SCA")
        assert law is not None

    def test_lookup_wire_fraud(self, engine):
        law = engine.get_law("WIRE_FRAUD")
        assert law is not None
        assert "1343" in law.get("statute", "")

    def test_lookup_by_statute_text(self, engine):
        law = engine.get_law("1030")
        assert law is not None

    def test_lookup_nonexistent_law(self, engine):
        result = engine.get_law("NONEXISTENT_LAW_XYZ")
        assert result is None

    def test_search_laws_by_keyword(self, engine):
        results = engine.search_laws("computer")
        assert len(results) > 0
        # CFAA should be in results
        ids = [r.get("id") for r in results]
        assert "CFAA" in ids

    def test_list_laws_returns_all(self, engine):
        laws = engine.list_laws()
        assert len(laws) >= 5  # We have at least 9 defined
        # Check summary format
        for law in laws:
            assert "id" in law
            assert "statute" in law
            assert "title" in law


class TestRulesOfEvidenceLookup:
    def test_lookup_fre_702_by_id(self, engine):
        rule = engine.get_rule("FRE_702")
        assert rule is not None
        assert "702" in rule.get("rule", "")
        assert "Expert" in rule.get("title", "")

    def test_lookup_fre_702_with_space(self, engine):
        rule = engine.get_rule("FRE 702")
        assert rule is not None

    def test_lookup_fre_901(self, engine):
        rule = engine.get_rule("FRE_901")
        assert rule is not None
        assert "Authenticat" in rule.get("title", "")

    def test_lookup_fre_1001_1008(self, engine):
        rule = engine.get_rule("FRE_1001_1008")
        assert rule is not None

    def test_lookup_by_number_only(self, engine):
        rule = engine.get_rule("702")
        assert rule is not None

    def test_lookup_nonexistent_rule(self, engine):
        result = engine.get_rule("FRE_999")
        assert result is None

    def test_list_rules_returns_all(self, engine):
        rules = engine.list_rules()
        assert len(rules) >= 5
        for rule in rules:
            assert "id" in rule
            assert "rule" in rule
            assert "title" in rule


class TestCasePrecedentLookup:
    def test_lookup_daubert(self, engine):
        case = engine.get_case("DAUBERT")
        assert case is not None
        assert "Daubert" in case.get("case_name", "")
        assert 1993 == case.get("year")

    def test_lookup_riley(self, engine):
        case = engine.get_case("RILEY")
        assert case is not None
        assert "California" in case.get("case_name", "")

    def test_lookup_carpenter(self, engine):
        case = engine.get_case("CARPENTER")
        assert case is not None
        assert "United States" in case.get("case_name", "")

    def test_lookup_by_partial_name(self, engine):
        case = engine.get_case("kumho")
        assert case is not None
        assert "Kumho" in case.get("case_name", "")

    def test_lookup_nonexistent_case(self, engine):
        result = engine.get_case("NONEXISTENT_CASE_XYZ")
        assert result is None

    def test_list_cases_returns_all(self, engine):
        cases = engine.list_cases()
        assert len(cases) >= 5
        for case in cases:
            assert "id" in case
            assert "case_name" in case
            assert "year" in case


class TestStandardsLookup:
    def test_lookup_nist_sp_800_86(self, engine):
        std = engine.get_standard("NIST_SP_800_86")
        assert std is not None
        assert "NIST" in std.get("issuing_body", "")

    def test_lookup_swgde(self, engine):
        std = engine.get_standard("SWGDE")
        assert std is not None

    def test_lookup_iso_27037(self, engine):
        std = engine.get_standard("ISO_27037")
        assert std is not None

    def test_lookup_nonexistent_standard(self, engine):
        result = engine.get_standard("NONEXISTENT_STD_XYZ")
        assert result is None


class TestCitationResolution:
    def test_resolve_cfaa_by_id(self, engine):
        result = engine.resolve_citation("CFAA")
        assert result is not None
        assert result.get("type") == "federal_law"

    def test_resolve_fre_702(self, engine):
        result = engine.resolve_citation("FRE 702")
        assert result is not None
        assert result.get("type") == "fre_rule"

    def test_resolve_daubert_case(self, engine):
        result = engine.resolve_citation("DAUBERT")
        assert result is not None
        assert result.get("type") == "case_precedent"

    def test_resolve_nist_standard(self, engine):
        result = engine.resolve_citation("NIST_SP_800_86")
        assert result is not None
        assert result.get("type") == "standard"

    def test_resolve_unresolved_returns_dict(self, engine):
        result = engine.resolve_citation("COMPLETELY_UNKNOWN_CITATION_XYZ")
        assert result is not None
        assert result.get("type") == "unresolved"

    def test_resolve_multiple_citations(self, engine):
        refs = ["CFAA", "FRE 702", "DAUBERT"]
        results = engine.resolve_citations(refs)
        assert len(results) == 3
        types = {r.get("type") for r in results}
        assert "federal_law" in types
        assert "fre_rule" in types
        assert "case_precedent" in types


class TestCitationSuggestion:
    def test_suggest_citations_for_unauthorized_access(self, engine):
        suggestions = engine.suggest_citations("unauthorized access to corporate systems")
        assert len(suggestions) > 0
        ids = [s.get("id") for s in suggestions]
        assert "CFAA" in ids

    def test_suggest_citations_for_cell_phone(self, engine):
        suggestions = engine.suggest_citations("cell phone location data GPS tracking")
        assert len(suggestions) > 0
        ids = [s.get("id") for s in suggestions]
        # Riley or Carpenter should appear
        assert any(id in ids for id in ["RILEY", "CARPENTER", "JONES"])

    def test_suggest_citations_for_expert_testimony(self, engine):
        suggestions = engine.suggest_citations("forensic methodology peer review expert opinion")
        ids = [s.get("id") for s in suggestions]
        assert "DAUBERT" in ids

    def test_suggest_respects_max_count(self, engine):
        suggestions = engine.suggest_citations(
            "unauthorized access hash authentication methodology expert", max_suggestions=3
        )
        assert len(suggestions) <= 3

    def test_suggest_returns_empty_for_unrelated_text(self, engine):
        # Should still work, just may return fewer
        suggestions = engine.suggest_citations("the weather today is sunny", max_suggestions=5)
        assert isinstance(suggestions, list)


class TestDaubertChecklist:
    def test_get_daubert_checklist(self, engine):
        result = engine.get_daubert_checklist()
        assert "checklist" in result
        assert len(result["checklist"]) >= 5  # Should have at least 5 criteria

    def test_checklist_has_required_fields(self, engine):
        result = engine.get_daubert_checklist()
        for item in result["checklist"]:
            assert "criterion" in item
            assert "question" in item
            assert "guidance" in item


class TestLegalAppendix:
    def test_generate_legal_appendix(self, engine):
        citations = ["CFAA", "FRE 702", "DAUBERT", "NIST_SP_800_86"]
        appendix = engine.generate_legal_appendix(citations)
        assert len(appendix) >= 1
        for item in appendix:
            assert "type" in item
            assert "display_citation" in item
            assert "title" in item

    def test_appendix_deduplicates(self, engine):
        citations = ["CFAA", "CFAA", "CFAA"]
        appendix = engine.generate_legal_appendix(citations)
        ids = [a.get("id") for a in appendix]
        assert ids.count("CFAA") == 1

    def test_appendix_empty_for_no_citations(self, engine):
        appendix = engine.generate_legal_appendix([])
        assert appendix == []
