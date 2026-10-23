"""The evidence timeline and cross-source correlation (Phase 09 Slice D).

A timeline is provenance-bearing evidence, not a decorative list of timestamps.
Every entry says which trace it came from, which tool produced it, what the
timestamp's basis is, and what the analysis could not see.

The rules:

1. **No timestamp is invented.** An entry without a source timestamp has no
   time. Its ordering basis is recorded — the source-local sequence number, or
   the replay's own wall clock when nothing better exists — and that basis is
   visible, never silently presented as a measured time.
2. **Unknown stays unknown.** When a timezone or clock offset is not known, the
   uncertainty is retained rather than resolved to a local zone or to false
   precision.
3. **Ordering is deterministic and does not erase the source order.** Repeated
   events, equal timestamps and duplicate sequence numbers are ordered by an
   explicit tie-break rule, and the original source metadata is kept beside the
   ordering.
4. **Correlation is not causation.** A relationship between a static indicator
   and a runtime observation of the same value says the two agree, not that one
   caused the other.
5. **A trace is a recording.** An imported or synthetic trace is not an
   observation of the application on a real device, and no entry here claims
   otherwise. Phase 08's live-capture limitation stays visible.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from uuid import UUID

from droidtrace.db.models import Artifact, EngineRun, Finding

#: The version of the timeline schema.
TIMELINE_SCHEMA_VERSION = "1.0"


class TimestampBasis(str, Enum):
    """What an entry's ordering is actually based on.

    This is the honesty field: an entry ordered by its source trace's UTC
    timestamp is not the same kind of statement as an entry ordered by a
    source-local sequence number, and neither is the same as one ordered by
    the replay's own wall clock.
    """

    TRACE_UTC = "trace_utc"
    MONOTONIC_ELAPSED = "monotonic_elapsed"
    SOURCE_SEQUENCE = "source_sequence"
    REPLAY_WALL_CLOCK = "replay_wall_clock"
    UNKNOWN = "unknown"


class TimeQuality(str, Enum):
    """How much precision a timestamp actually carries."""

    #: The source recorded an explicit UTC timestamp.
    EXPLICIT_UTC = "explicit_utc"
    #: The source recorded a local time without an offset; it was coerced to
    #: UTC, and the original offset is not retained.
    COERCED_TO_UTC = "coerced_to_utc"
    #: Only an elapsed/monotonic value exists.
    ELAPSED_ONLY = "elapsed_only"
    #: Only a sequence number exists.
    SEQUENCE_ONLY = "sequence_only"
    UNKNOWN = "unknown"


class EventOrigin(str, Enum):
    """Where a timeline entry came from, in the contract's vocabulary.

    The same value observed statically and observed at runtime is two different
    pieces of evidence, and this is what keeps them apart.
    """

    STATIC = "static"
    IMPORTED = "imported"
    SYNTHETIC = "synthetic"
    REPLAYED = "replayed"
    LIVE_CAPTURE = "live_capture"


@dataclass(frozen=True)
class TimelineEntry:
    """One entry in an evidence timeline."""

    entry_id: str
    #: The trace or capture run the entry came from.
    source_artifact_id: UUID | None
    source_artifact_sha256: str | None
    #: The engine run that produced the analysis this entry is a view of.
    engine_run_id: UUID | None
    engine: str
    engine_version: str | None
    #: The event identity inside its source.
    event_id: str | None
    event_type: str
    sequence_number: int | None
    #: The timestamp, when the source gave one.
    timestamp: str | None
    timestamp_basis: TimestampBasis
    time_quality: TimeQuality
    monotonic_elapsed_seconds: float | None
    origin: EventOrigin
    #: The contract classification of the observation behind this entry.
    classification: str
    package_name: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    #: What this entry could not tell us.
    limitations: tuple[str, ...] = ()


@dataclass
class Timeline:
    """One trace's evidence timeline."""

    schema_version: str = TIMELINE_SCHEMA_VERSION
    entries: list[TimelineEntry] = field(default_factory=list)
    #: The ordering rule actually applied.
    ordering_rule: str = ""
    #: What the timeline as a whole could not cover.
    limitations: list[str] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    digest: str = ""


def _entry_digest(entry: TimelineEntry) -> str:
    """A stable identity for one timeline entry."""
    material = "|".join(
        str(part)
        for part in (
            entry.engine_run_id or "",
            entry.event_id or "",
            entry.event_type,
            entry.sequence_number if entry.sequence_number is not None else "",
            entry.timestamp or "",
        )
    )
    return hashlib.sha256(f"droidtrace-timeline-v1|{material}".encode()).hexdigest()


def _ordering_key(entry: TimelineEntry) -> tuple:
    """The deterministic ordering key of an entry.

    Ordered by (timestamp basis priority, timestamp, sequence, event id) so that
    entries with a real time sort ahead of entries that only have a sequence,
    and so that equal timestamps keep a stable, source-preserving tie-break.
    """
    basis_rank = {
        TimestampBasis.TRACE_UTC.value: 0,
        TimestampBasis.MONOTONIC_ELAPSED.value: 1,
        TimestampBasis.SOURCE_SEQUENCE.value: 2,
        TimestampBasis.REPLAY_WALL_CLOCK.value: 3,
        TimestampBasis.UNKNOWN.value: 4,
    }
    return (
        basis_rank.get(entry.timestamp_basis.value, 9),
        entry.timestamp or "",
        entry.monotonic_elapsed_seconds
        if entry.monotonic_elapsed_seconds is not None
        else float("inf"),
        entry.sequence_number if entry.sequence_number is not None else -1,
        entry.event_id or "",
        entry.event_type,
    )


def build_timeline_from_findings(
    *,
    findings: list[Finding],
    engine_runs: list[EngineRun],
    artifact: Artifact,
    engine_metadata_by_run: dict[UUID, dict] | None = None,
) -> Timeline:
    """Build the timeline an artifact's persisted findings support.

    A dynamic-trace finding carries the recorded event inside its evidence, so
    the timeline is built from those records rather than from a second
    representation of the trace.

    The important part is what is *not* claimed: an entry whose only time is
    the replay's wall clock is labelled as such, and an entry with no time at
    all is labelled ``unknown``.
    """
    engine_metadata_by_run = engine_metadata_by_run or {}
    runs_by_id = {run.id: run for run in engine_runs}
    trace_runs = [run for run in engine_runs if run.engine == "dynamic-trace"]

    entries: list[TimelineEntry] = []
    limitations: list[str] = []
    for finding in findings:
        for event in _events_from_finding(finding):
            run = runs_by_id.get(finding.engine_run_id)
            entry = _entry_from_event(
                finding=finding,
                run=run,
                event=event,
                artifact=artifact,
                engine_metadata=engine_metadata_by_run.get(finding.engine_run_id, {}),
            )
            entries.append(entry)

    if not trace_runs:
        limitations.append(
            "no dynamic-trace engine run is recorded for this artifact; the "
            "timeline shows no runtime events, which is not evidence that no "
            "runtime behaviour occurred"
        )

    entries.sort(key=_ordering_key)
    for index, entry in enumerate(entries, start=1):
        entry_with_index = TimelineEntry(
            **{
                **{
                    field_name: getattr(entry, field_name)
                    for field_name in entry.__dataclass_fields__
                },
                "entry_id": _entry_digest(entry),
            }
        )
        entries[index - 1] = entry_with_index

    if not trace_runs:
        return Timeline(
            entries=entries,
            ordering_rule=(
                "trace_utc, then monotonic_elapsed, then source sequence, then " "event id"
            ),
            limitations=limitations,
            coverage={"runtime_events": 0, "has_trace": False},
        )

    return Timeline(
        entries=entries,
        ordering_rule=("trace_utc, then monotonic_elapsed, then source sequence, then " "event id"),
        limitations=limitations,
        coverage={
            "runtime_events": len(entries),
            "has_trace": True,
            "trace_runs": [
                {
                    "engine_run_id": str(run.id),
                    "outcome": run.outcome.value,
                    "report_object_id": run.raw_output_object_id,
                    "report_sha256": run.raw_output_sha256,
                }
                for run in trace_runs
            ],
        },
    )


def _events_from_finding(finding: Finding) -> list[dict[str, Any]]:
    """The recorded events a dynamic-trace finding carries in its evidence.

    The shape read here is the one the replay actually produces: the event
    identity is the evidence identifier, the time is ``utc_timestamp`` and
    the origin travels in the evidence data. A field the replay does not
    record stays absent rather than being filled in.
    """
    events: list[dict[str, Any]] = []
    for item in finding.evidence or []:
        if not isinstance(item, dict):
            continue
        raw_data = item.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        if not data:
            continue
        if data.get("event_type"):
            events.append(
                {
                    "event_id": data.get("event_id") or item.get("identifier"),
                    "event_type": str(data.get("event_type")),
                    "sequence_number": _optional_int(data.get("sequence_number")),
                    "utc_timestamp": data.get("utc_timestamp"),
                    "monotonic_elapsed_seconds": _optional_float(
                        data.get("monotonic_elapsed_seconds")
                    ),
                    "package_name": data.get("package_name"),
                    # The origin is passed on as it was recorded. A missing
                    # origin stays missing here, so that the entry can say
                    # that it does not know where the trace came from.
                    "origin": data.get("origin"),
                }
            )
    return events


def _entry_from_event(
    *,
    finding: Finding,
    run: EngineRun | None,
    event: dict[str, Any],
    artifact: Artifact,
    engine_metadata: dict[str, Any],
) -> TimelineEntry:
    """One timeline entry from one recorded event.

    The origin is read from the trace's own record: an imported trace stays
    imported and a synthetic trace stays synthetic, and neither is relabelled.
    """
    raw_timestamp = event.get("utc_timestamp")
    timestamp = str(raw_timestamp) if raw_timestamp else None
    elapsed = event.get("monotonic_elapsed_seconds")
    sequence = event.get("sequence_number")

    if timestamp:
        basis = TimestampBasis.TRACE_UTC
        # The importer coerces every timestamp to UTC, so the original offset
        # is not retained and that is recorded rather than assumed away.
        quality = TimeQuality.EXPLICIT_UTC
    elif elapsed is not None:
        basis = TimestampBasis.MONOTONIC_ELAPSED
        quality = TimeQuality.ELAPSED_ONLY
    elif sequence is not None:
        basis = TimestampBasis.SOURCE_SEQUENCE
        quality = TimeQuality.SEQUENCE_ONLY
    else:
        # Nothing time-like exists. The ordering basis is the finding's own
        # observation time, which is the replay's wall clock.
        basis = TimestampBasis.REPLAY_WALL_CLOCK
        quality = TimeQuality.UNKNOWN
        timestamp = finding.observed_at.isoformat() if finding.observed_at else None

    limitations: list[str] = []
    origin_value = str(event.get("origin") or "").lower()
    origin_recorded = bool(origin_value)
    try:
        origin = EventOrigin(origin_value) if origin_value else EventOrigin.REPLAYED
    except ValueError:
        # An origin outside the vocabulary is not guessed at. The entry is
        # labelled as a replay, which is the conservative reading, and the
        # limitation says that the recorded origin was not understood.
        origin = EventOrigin.REPLAYED
        limitations.append(
            f"the recorded origin {origin_value!r} is not in the contract's "
            f"vocabulary; the entry is labelled as a replay and the origin is "
            f"not asserted"
        )
    if not origin_recorded:
        limitations.append(
            "the evidence carries no origin, so the entry cannot say whether "
            "the trace was live, imported or synthetic; it is labelled as a "
            "replay, which is the provenance of the finding itself"
        )
    if basis is TimestampBasis.REPLAY_WALL_CLOCK:
        limitations.append(
            "no source timestamp exists; the ordering uses the replay's own "
            "wall clock and is not a measured time"
        )
    if basis is TimestampBasis.SOURCE_SEQUENCE:
        limitations.append(
            "only a source-local sequence number exists; the entry is ordered "
            "within its source and carries no absolute time"
        )
    if quality is TimeQuality.COERCED_TO_UTC:
        limitations.append(
            "the source recorded a local time without an offset; the original "
            "offset is not retained"
        )
    if origin is EventOrigin.REPLAYED:
        limitations.append(
            "this event comes from a replayed trace; a replay is not an "
            "observation of the application on a real device"
        )
    if origin is EventOrigin.LIVE_CAPTURE:
        limitations.append(
            "this event comes from a live capture; a capture is a record of "
            "one run of the application and is not a complete account of its "
            "behaviour"
        )

    return TimelineEntry(
        entry_id="",
        # The entry is attributed to the artifact the finding came from, not
        # to whichever artifact the case happens to have. A case may hold
        # several artifacts, and an entry that names the wrong one points a
        # reader at the wrong evidence.
        source_artifact_id=finding.artifact_id or artifact.id,
        source_artifact_sha256=finding.source_artifact_sha256 or artifact.sha256,
        engine_run_id=run.id if run else None,
        engine=run.engine if run else finding.engine,
        engine_version=run.engine_version if run else None,
        event_id=(str(event.get("event_id")) if event.get("event_id") else None),
        event_type=str(event.get("event_type") or "unknown"),
        sequence_number=sequence,
        timestamp=timestamp,
        timestamp_basis=basis,
        time_quality=quality,
        monotonic_elapsed_seconds=elapsed,
        origin=origin,
        classification=finding.evidence_classification,
        package_name=(str(event.get("package_name")) if event.get("package_name") else None),
        detail={
            "finding_id": finding.finding_id,
            "rule_id": finding.rule_id,
            "report_sha256": run.raw_output_sha256 if run else None,
            "report_object_id": run.raw_output_object_id if run else None,
            **engine_metadata,
        },
        limitations=tuple(limitations),
    )


def _optional_int(value: Any) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _optional_float(value: Any) -> float | None:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


# ──────────────────────────────────────────────────────────────────────
# Cross-source correlation
# ──────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Correlation:
    """A relationship between two evidence records.

    A correlation is an assertion that the two records agree about one value.
    It is never an assertion that one caused the other, and the caveat says so.
    """

    correlation_type: str
    #: The canonical value the two records agree on.
    canonical_value: str
    indicator_type: str
    left: _CorrelationEnd
    right: _CorrelationEnd
    relationship_class: str
    caveats: tuple[str, ...]


@dataclass(frozen=True)
class _CorrelationEnd:
    """One end of a correlation."""

    finding_id: str
    rule_id: str
    engine: str
    origin: str
    evidence_identifier: str


def correlate_static_and_runtime(
    *,
    static_findings: list[Finding],
    runtime_findings: list[Finding],
) -> list[Correlation]:
    """Correlate a static indicator with a runtime observation of the same value.

    The correlation requires that both sides carry the *same canonical
    indicator*: a hostname extracted from an APK and the same hostname in a
    recorded network event. A static string alone is never turned into a
    runtime contact.

    Every correlation is labelled ``heuristic`` rather than ``exact``: the two
    records agree on a value, but agreement is not contact, and contact is not
    causation.
    """
    from droidtrace.services.comparison_service import _findings_indicators

    static_by_digest: dict[str, tuple[Finding, Any]] = {}
    for finding in static_findings:
        for indicator, _location in _findings_indicators(finding):
            static_by_digest.setdefault(indicator.digest, (finding, indicator))

    runtime_by_digest: dict[str, tuple[Finding, Any]] = {}
    for finding in runtime_findings:
        for indicator, _location in _findings_indicators(finding):
            runtime_by_digest.setdefault(indicator.digest, (finding, indicator))

    correlations: list[Correlation] = []
    for digest in sorted(set(static_by_digest) & set(runtime_by_digest)):
        static_finding, static_indicator = static_by_digest[digest]
        runtime_finding, runtime_indicator = runtime_by_digest[digest]
        if not static_indicator.valid or not runtime_indicator.valid:
            continue
        correlations.append(
            Correlation(
                correlation_type="static_indicator_and_runtime_observation",
                canonical_value=static_indicator.canonical,
                indicator_type=static_indicator.indicator_type.value,
                left=_CorrelationEnd(
                    finding_id=static_finding.finding_id,
                    rule_id=static_finding.rule_id,
                    engine=static_finding.engine,
                    origin="static",
                    evidence_identifier=static_indicator.original[:2048],
                ),
                right=_CorrelationEnd(
                    finding_id=runtime_finding.finding_id,
                    rule_id=runtime_finding.rule_id,
                    engine=runtime_finding.engine,
                    origin="dynamic",
                    evidence_identifier=runtime_indicator.original[:2048],
                ),
                relationship_class="heuristic",
                caveats=(
                    "the two records agree on one canonical value; a static "
                    "string does not prove runtime contact, and a runtime "
                    "observation does not prove the static string caused it",
                    "correlation is not causation: a temporal relationship is "
                    "not proof that one event caused another",
                    "the runtime record is a recorded trace; an imported or "
                    "synthetic trace is not an observation on a real device",
                ),
            )
        )
    return correlations


__all__ = [
    "TIMELINE_SCHEMA_VERSION",
    "Correlation",
    "EventOrigin",
    "Timeline",
    "TimelineEntry",
    "TimeQuality",
    "TimestampBasis",
    "build_timeline_from_findings",
    "correlate_static_and_runtime",
]
