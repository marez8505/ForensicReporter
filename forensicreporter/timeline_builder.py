"""
ForensicReporter — Timeline Builder
Author: Edward Marez
License: MIT

Investigation timeline with chronological event sequencing and evidence correlation.
Timeline events are embedded in the case JSON file.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from .utils import (
    generate_id,
    now_iso,
    parse_datetime,
    format_datetime,
)
from .case_manager import CaseManager


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class TimelineEvent:
    """A single chronological event in the investigation timeline."""

    # Identity
    event_id: str = field(default_factory=lambda: generate_id("EVT"))

    # Timing
    event_datetime: str = ""      # ISO-8601 or display format
    event_datetime_end: str = ""  # For events with duration

    # Classification
    event_type: str = "GENERAL"
    # Types: SUSPECT_ACTION, EVIDENCE_DISCOVERY, SYSTEM_EVENT,
    #        NETWORK_ACTIVITY, ACCESS_EVENT, FILE_OPERATION,
    #        COMMUNICATION, INVESTIGATION_STEP, LEGAL_EVENT, GENERAL

    # Description
    event_title: str = ""
    description: str = ""
    significance: str = ""

    # Source and verification
    source: str = ""              # How was this event established?
    verified: bool = False
    confidence: str = "MEDIUM"   # HIGH, MEDIUM, LOW, ESTIMATED

    # Cross-references
    evidence_ids: List[str] = field(default_factory=list)
    finding_ids: List[str] = field(default_factory=list)
    related_event_ids: List[str] = field(default_factory=list)

    # Who/What
    actor: str = ""               # Who performed the action
    artifact: str = ""            # File, system, or object involved
    location: str = ""            # IP, physical location, file path

    # Technical details
    technical_details: str = ""

    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "TimelineEvent":
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    @property
    def datetime_obj(self) -> Optional[datetime]:
        """Parse the event_datetime string to a datetime object."""
        if not self.event_datetime:
            return None
        return parse_datetime(self.event_datetime)

    @property
    def confidence_symbol(self) -> str:
        symbols = {"HIGH": "●●●", "MEDIUM": "●●○", "LOW": "●○○", "ESTIMATED": "○○○"}
        return symbols.get(self.confidence.upper(), "●●○")


EVENT_TYPE_LABELS = {
    "SUSPECT_ACTION": "Suspect Action",
    "EVIDENCE_DISCOVERY": "Evidence Discovery",
    "SYSTEM_EVENT": "System Event",
    "NETWORK_ACTIVITY": "Network Activity",
    "ACCESS_EVENT": "Access Event",
    "FILE_OPERATION": "File Operation",
    "COMMUNICATION": "Communication",
    "INVESTIGATION_STEP": "Investigation Step",
    "LEGAL_EVENT": "Legal/Procedural Event",
    "GENERAL": "General",
}


# ---------------------------------------------------------------------------
# Timeline Builder
# ---------------------------------------------------------------------------

class TimelineBuilder:
    """
    Build and manage investigation timelines with evidence correlation.
    Timeline events are embedded in the case JSON file.
    """

    def __init__(self):
        self._case_manager = CaseManager()

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------

    def add_event(
        self,
        case_number: str,
        event_datetime: str,
        event_title: str,
        event_type: str = "GENERAL",
        description: str = "",
        significance: str = "",
        source: str = "",
        verified: bool = False,
        confidence: str = "MEDIUM",
        evidence_ids: Optional[List[str]] = None,
        finding_ids: Optional[List[str]] = None,
        actor: str = "",
        artifact: str = "",
        location: str = "",
        technical_details: str = "",
        **kwargs,
    ) -> TimelineEvent:
        """
        Add an event to the investigation timeline.

        Parameters
        ----------
        case_number : str
            Case to add this event to
        event_datetime : str
            Date/time of the event (e.g., '2026-01-15 14:30', '2026-01-15T14:30:00Z')
        event_title : str
            Short, descriptive title for the event
        event_type : str
            Classification of the event (SUSPECT_ACTION, FILE_OPERATION, etc.)
        description : str
            Full narrative description of the event
        significance : str
            Forensic/legal significance of this event
        source : str
            Data source establishing this event (e.g., 'Browser history artifact',
            'Windows Event Log ID 4624', 'Network capture at 14:31:05')
        verified : bool
            Whether this event has been independently verified
        confidence : str
            Confidence level: HIGH, MEDIUM, LOW, ESTIMATED
        evidence_ids : list of str
            Evidence item IDs supporting this event
        finding_ids : list of str
            Finding IDs related to this event
        actor : str
            Person or system responsible for the action
        artifact : str
            File, system, or digital artifact involved
        location : str
            IP address, file path, or physical location

        Returns
        -------
        TimelineEvent
        """
        case = self._case_manager.load_case(case_number)

        # Validate and normalize datetime
        dt_obj = parse_datetime(event_datetime)
        if dt_obj:
            normalized_dt = dt_obj.strftime("%Y-%m-%d %H:%M:%S")
        else:
            normalized_dt = event_datetime  # store as-is if can't parse

        etype = event_type.upper()
        if etype not in EVENT_TYPE_LABELS:
            etype = "GENERAL"

        event = TimelineEvent(
            event_datetime=normalized_dt,
            event_title=event_title,
            event_type=etype,
            description=description,
            significance=significance,
            source=source,
            verified=verified,
            confidence=confidence.upper(),
            evidence_ids=evidence_ids or [],
            finding_ids=finding_ids or [],
            actor=actor,
            artifact=artifact,
            location=location,
            technical_details=technical_details,
        )

        # Extra known fields
        valid = set(TimelineEvent.__dataclass_fields__.keys())  # type: ignore[attr-defined]
        for k, v in kwargs.items():
            if k in valid:
                setattr(event, k, v)

        case.timeline_events.append(event.to_dict())
        self._case_manager.save_case(case)
        return event

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def get_event(self, case_number: str, event_id: str) -> TimelineEvent:
        """Retrieve a specific timeline event by ID."""
        case = self._case_manager.load_case(case_number)
        for e in case.timeline_events:
            if e.get("event_id") == event_id:
                return TimelineEvent.from_dict(e)
        raise KeyError(f"Event '{event_id}' not found in case '{case_number}'.")

    def get_timeline(
        self,
        case_number: str,
        event_type_filter: Optional[str] = None,
        evidence_filter: Optional[str] = None,
        actor_filter: Optional[str] = None,
        sort_ascending: bool = True,
    ) -> List[TimelineEvent]:
        """
        Retrieve the sorted investigation timeline.

        Parameters
        ----------
        event_type_filter : str, optional
            Filter to a specific event type
        evidence_filter : str, optional
            Filter to events linked to a specific evidence item
        actor_filter : str, optional
            Filter to events involving a specific actor
        sort_ascending : bool
            True = chronological order, False = reverse chronological

        Returns
        -------
        list of TimelineEvent sorted by datetime
        """
        case = self._case_manager.load_case(case_number)
        events = case.timeline_events

        if event_type_filter:
            et = event_type_filter.upper()
            events = [e for e in events if e.get("event_type") == et]

        if evidence_filter:
            events = [
                e for e in events
                if evidence_filter in (e.get("evidence_ids") or [])
            ]

        if actor_filter:
            af = actor_filter.lower()
            events = [
                e for e in events
                if af in (e.get("actor") or "").lower()
            ]

        def sort_key(e: Dict):
            dt = parse_datetime(e.get("event_datetime", ""))
            if dt:
                return dt
            # Put unparseable dates at the end
            return datetime.max if sort_ascending else datetime.min

        events = sorted(events, key=sort_key, reverse=not sort_ascending)
        return [TimelineEvent.from_dict(e) for e in events]

    def get_date_range(self, case_number: str) -> tuple:
        """Return the (earliest, latest) datetime strings in the timeline."""
        events = self.get_timeline(case_number)
        if not events:
            return ("", "")
        # Events are already sorted ascending
        parsed = [e.datetime_obj for e in events if e.datetime_obj]
        if not parsed:
            return ("", "")
        return (
            format_datetime(parsed[0], "%Y-%m-%d %H:%M:%S"),
            format_datetime(parsed[-1], "%Y-%m-%d %H:%M:%S"),
        )

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    def update_event(
        self, case_number: str, event_id: str, **kwargs
    ) -> TimelineEvent:
        """Update fields of an existing timeline event."""
        case = self._case_manager.load_case(case_number)
        valid = set(TimelineEvent.__dataclass_fields__.keys())  # type: ignore[attr-defined]
        updated = None
        for i, e in enumerate(case.timeline_events):
            if e.get("event_id") == event_id:
                for k, v in kwargs.items():
                    if k in valid:
                        e[k] = v
                e["updated_at"] = now_iso()
                updated = TimelineEvent.from_dict(e)
                case.timeline_events[i] = e
                break
        if updated is None:
            raise KeyError(f"Event '{event_id}' not found in case '{case_number}'.")
        self._case_manager.save_case(case)
        return updated

    def link_evidence_to_event(
        self, case_number: str, event_id: str, evidence_id: str
    ) -> TimelineEvent:
        """Link an evidence item to a timeline event."""
        case = self._case_manager.load_case(case_number)
        for i, e in enumerate(case.timeline_events):
            if e.get("event_id") == event_id:
                if evidence_id not in e.get("evidence_ids", []):
                    e.setdefault("evidence_ids", []).append(evidence_id)
                    e["updated_at"] = now_iso()
                    case.timeline_events[i] = e
                    self._case_manager.save_case(case)
                return TimelineEvent.from_dict(e)
        raise KeyError(f"Event '{event_id}' not found in case '{case_number}'.")

    # ------------------------------------------------------------------
    # Display helpers
    # ------------------------------------------------------------------

    def timeline_summary(self, case_number: str) -> str:
        """Return a formatted text timeline."""
        events = self.get_timeline(case_number)
        date_range = self.get_date_range(case_number)

        lines = [
            f"{'='*70}",
            f"INVESTIGATION TIMELINE — Case {case_number}",
            f"{'='*70}",
            f"Total Events : {len(events)}",
        ]
        if date_range[0]:
            lines.append(f"Date Range   : {date_range[0]} — {date_range[1]}")
        lines.append(f"{'─'*70}")

        for event in events:
            conf = event.confidence_symbol
            lines.append(
                f"{event.event_datetime:22s} [{event.event_type:20s}] {conf}"
            )
            lines.append(f"  → {event.event_title}")
            if event.actor:
                lines.append(f"  Actor: {event.actor}")
            if event.evidence_ids:
                lines.append(f"  Evidence: {', '.join(event.evidence_ids)}")
            if event.source:
                lines.append(f"  Source: {event.source}")
            lines.append("")

        lines.append(f"{'='*70}")
        return "\n".join(lines)

    def events_by_type_count(self, case_number: str) -> Dict[str, int]:
        """Return event counts grouped by type."""
        events = self.get_timeline(case_number)
        counts: Dict[str, int] = {}
        for e in events:
            t = e.event_type
            counts[t] = counts.get(t, 0) + 1
        return counts
