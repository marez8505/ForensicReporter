"""
Tests for ForensicReporter TimelineBuilder
Author: Edward Marez
License: MIT
"""

import sys
import os
import pytest
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


@pytest.fixture
def temp_data_dir(monkeypatch, tmp_path):
    import forensicreporter.utils as utils_mod
    temp_dir = tmp_path / "data"
    monkeypatch.setattr(utils_mod, "DATA_DIR", temp_dir)
    return temp_dir


def setup_case(temp_data_dir, case_number="TL-001"):
    from forensicreporter.case_manager import CaseManager
    mgr = CaseManager()
    mgr.create_case(case_number=case_number, case_name="Timeline Test Case")
    return case_number


class TestTimelineEventCreation:
    def test_add_basic_event(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir)
        builder = TimelineBuilder()
        event = builder.add_event(
            cn,
            event_datetime="2026-01-15 14:30:00",
            event_title="Subject accessed classified documents",
        )
        assert event.event_title == "Subject accessed classified documents"
        assert event.event_datetime == "2026-01-15 14:30:00"
        assert event.event_id.startswith("EVT-")

    def test_add_event_with_full_metadata(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-FULL")
        builder = TimelineBuilder()
        event = builder.add_event(
            cn,
            event_datetime="2026-02-01 09:00:00",
            event_title="USB device inserted",
            event_type="ACCESS_EVENT",
            description="Unknown USB device inserted at 09:00.",
            actor="Suspect A",
            artifact="USB Drive",
            source="Windows Event Log ID 20001",
            evidence_ids=["EV-001"],
            confidence="HIGH",
            verified=True,
        )
        assert event.event_type == "ACCESS_EVENT"
        assert event.actor == "Suspect A"
        assert event.verified is True
        assert event.confidence == "HIGH"
        assert "EV-001" in event.evidence_ids

    def test_event_type_normalized_to_upper(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-NORM")
        builder = TimelineBuilder()
        event = builder.add_event(cn, "2026-01-01", "Test", event_type="suspect_action")
        assert event.event_type == "SUSPECT_ACTION"

    def test_unknown_event_type_defaults_to_general(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-UNK")
        builder = TimelineBuilder()
        event = builder.add_event(cn, "2026-01-01", "Test", event_type="UNKNOWN_FAKE_TYPE")
        assert event.event_type == "GENERAL"

    def test_add_multiple_events(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-MULTI")
        builder = TimelineBuilder()
        dates = ["2026-01-01", "2026-01-05", "2026-01-10", "2026-01-15"]
        for d in dates:
            builder.add_event(cn, d, f"Event on {d}")
        events = builder.get_timeline(cn)
        assert len(events) == 4


class TestTimelineRetrieval:
    def test_get_event_by_id(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-GET")
        builder = TimelineBuilder()
        created = builder.add_event(cn, "2026-01-01", "Get Test")
        retrieved = builder.get_event(cn, created.event_id)
        assert retrieved.event_id == created.event_id
        assert retrieved.event_title == created.event_title

    def test_get_nonexistent_event_raises_error(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-GETNO")
        builder = TimelineBuilder()
        with pytest.raises(KeyError):
            builder.get_event(cn, "EVT-NONEXISTENT")

    def test_timeline_sorted_ascending(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-ASC")
        builder = TimelineBuilder()
        # Add in non-chronological order
        builder.add_event(cn, "2026-03-01", "Third")
        builder.add_event(cn, "2026-01-01", "First")
        builder.add_event(cn, "2026-02-01", "Second")
        events = builder.get_timeline(cn, sort_ascending=True)
        assert events[0].event_title == "First"
        assert events[1].event_title == "Second"
        assert events[2].event_title == "Third"

    def test_timeline_sorted_descending(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-DESC")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-01-01", "First")
        builder.add_event(cn, "2026-03-01", "Third")
        events = builder.get_timeline(cn, sort_ascending=False)
        assert events[0].event_title == "Third"
        assert events[-1].event_title == "First"

    def test_filter_by_event_type(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-TYPEFILTER")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-01-01", "Access 1", event_type="ACCESS_EVENT")
        builder.add_event(cn, "2026-01-02", "Access 2", event_type="ACCESS_EVENT")
        builder.add_event(cn, "2026-01-03", "Network 1", event_type="NETWORK_ACTIVITY")
        access_events = builder.get_timeline(cn, event_type_filter="ACCESS_EVENT")
        assert len(access_events) == 2

    def test_filter_by_actor(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-ACTORFILTER")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-01-01", "Actor A Event", actor="Alice Smith")
        builder.add_event(cn, "2026-01-02", "Actor A Event 2", actor="Alice Smith")
        builder.add_event(cn, "2026-01-03", "Actor B Event", actor="Bob Jones")
        alice_events = builder.get_timeline(cn, actor_filter="alice")
        assert len(alice_events) == 2

    def test_filter_by_evidence(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-EVIDFILTER")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-01-01", "With EV-001", evidence_ids=["EV-001"])
        builder.add_event(cn, "2026-01-02", "With EV-002", evidence_ids=["EV-002"])
        ev1_events = builder.get_timeline(cn, evidence_filter="EV-001")
        assert len(ev1_events) == 1
        assert ev1_events[0].event_title == "With EV-001"


class TestDateRange:
    def test_date_range_empty_timeline(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-RANGE-EMPTY")
        builder = TimelineBuilder()
        start, end = builder.get_date_range(cn)
        assert start == "" and end == ""

    def test_date_range_single_event(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-RANGE-SINGLE")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-06-15 10:00:00", "Only Event")
        start, end = builder.get_date_range(cn)
        assert "2026-06-15" in start
        assert "2026-06-15" in end

    def test_date_range_multiple_events(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-RANGE-MULTI")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-03-20 08:00:00", "Middle")
        builder.add_event(cn, "2026-01-01 00:00:00", "First")
        builder.add_event(cn, "2026-06-30 23:59:00", "Last")
        start, end = builder.get_date_range(cn)
        assert "2026-01-01" in start
        assert "2026-06-30" in end


class TestTimelineUpdates:
    def test_update_event_title(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-UPDTITLE")
        builder = TimelineBuilder()
        event = builder.add_event(cn, "2026-01-01", "Original Title")
        updated = builder.update_event(cn, event.event_id, event_title="Updated Title")
        assert updated.event_title == "Updated Title"

    def test_link_evidence_to_event(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-LINKEV")
        builder = TimelineBuilder()
        event = builder.add_event(cn, "2026-01-01", "Link Test")
        updated = builder.link_evidence_to_event(cn, event.event_id, "EV-001")
        assert "EV-001" in updated.evidence_ids


class TestEventTypeCounts:
    def test_events_by_type_count(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineBuilder
        cn = setup_case(temp_data_dir, "TL-TYPECNT")
        builder = TimelineBuilder()
        builder.add_event(cn, "2026-01-01", "A1", event_type="SUSPECT_ACTION")
        builder.add_event(cn, "2026-01-02", "A2", event_type="SUSPECT_ACTION")
        builder.add_event(cn, "2026-01-03", "N1", event_type="NETWORK_ACTIVITY")
        counts = builder.events_by_type_count(cn)
        assert counts.get("SUSPECT_ACTION", 0) == 2
        assert counts.get("NETWORK_ACTIVITY", 0) == 1


class TestConfidenceSymbol:
    def test_confidence_symbols(self, temp_data_dir):
        from forensicreporter.timeline_builder import TimelineEvent
        for confidence, expected in [
            ("HIGH", "●●●"),
            ("MEDIUM", "●●○"),
            ("LOW", "●○○"),
            ("ESTIMATED", "○○○"),
        ]:
            e = TimelineEvent(confidence=confidence)
            assert e.confidence_symbol == expected
