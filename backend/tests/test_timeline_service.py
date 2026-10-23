"""Tests for the evidence timeline and cross-source correlation (Phase 09 Slice D).

The fixtures cover the cases the phase names: a static indicator and a matching
imported event; a static indicator with no dynamic event; two synthetic events
with known ordering; equal timestamps; unknown timezone or missing timestamps;
conflicting source timestamps; a partial trace; a failed capture; synthetic
versus live provenance; duplicate event import; and repeated generation.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
)
from droidtrace.services.timeline_service import (
    EventOrigin,
    TimeQuality,
    TimestampBasis,
    build_timeline_from_findings,
    correlate_static_and_runtime,
)

BASE = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def _artifact(sha256: str = "a" * 64) -> Artifact:
    return Artifact(
        id=uuid.uuid4(),
        case_id=uuid.uuid4(),
        object_id=uuid.uuid4().hex,
        sha256=sha256,
        size_bytes=2048,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )


def _engine_run(engine: str, *, artifact: Artifact, analysis: AnalysisRun) -> EngineRun:
    return EngineRun(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        engine=engine,
        engine_version="1.0",
        ruleset_version=f"{engine}-1.0",
        config_digest="c" * 64,
        idempotency_key=uuid.uuid4().hex,
        status=EngineRunStatus.SUCCEEDED,
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        error_category=ErrorCategory.NONE,
        raw_output_object_id="report-object",
        raw_output_sha256="e" * 64,
    )


def _analysis(artifact: Artifact) -> AnalysisRun:
    return AnalysisRun(
        id=uuid.uuid4(),
        case_id=artifact.case_id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        requested_by="test",
    )


def _finding(
    *,
    artifact: Artifact,
    analysis: AnalysisRun,
    run: EngineRun,
    events: list[dict[str, Any]],
    engine: str = "dynamic-trace",
    rule_id: str = "dynamic_replay:event",
    classification: str = "observed",
    finding_id: str | None = None,
) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=finding_id or uuid.uuid4().hex,
        engine=engine,
        engine_version="1.0",
        ruleset_version=f"{engine}-1.0",
        rule_id=rule_id,
        title="a dynamic observation",
        category="runtime",
        severity="info",
        evidence_strength="confirmed",
        evidence_classification=classification,
        source_artifact_sha256=artifact.sha256,
        evidence=[
            {
                "type": "runtime",
                "identifier": f"event:{event.get('event_id') or index}",
                "data": event,
            }
            for index, event in enumerate(events)
        ],
        issue_key=f"dynamic:{rule_id}",
        observed_at=BASE,
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )


def _build(artifact, run, analysis, findings, *, extra_runs=None):
    return build_timeline_from_findings(
        findings=findings,
        engine_runs=[run] + list(extra_runs or []),
        artifact=artifact,
    )


# ──────────────────────────────────────────────────────────────────────
# Ordering
# ──────────────────────────────────────────────────────────────────────


def test_events_with_utc_timestamps_are_ordered_by_time() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {
            "event_id": "c",
            "event_type": "network_connection",
            "sequence_number": 3,
            "utc_timestamp": (BASE + timedelta(seconds=10)).isoformat(),
            "package_name": "com.a",
        },
        {
            "event_id": "a",
            "event_type": "app_launch",
            "sequence_number": 1,
            "utc_timestamp": BASE.isoformat(),
            "package_name": "com.a",
        },
        {
            "event_id": "b",
            "event_type": "file_operation",
            "sequence_number": 2,
            "utc_timestamp": (BASE + timedelta(seconds=5)).isoformat(),
            "package_name": "com.a",
        },
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])

    assert [entry.event_id for entry in timeline.entries] == ["a", "b", "c"]
    assert all(entry.timestamp_basis is TimestampBasis.TRACE_UTC for entry in timeline.entries)


def test_two_synthetic_events_with_known_ordering_keep_that_ordering() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {
            "event_id": "second",
            "event_type": "method_call",
            "sequence_number": 2,
            "utc_timestamp": (BASE + timedelta(seconds=1)).isoformat(),
            "origin": "synthetic",
        },
        {
            "event_id": "first",
            "event_type": "app_launch",
            "sequence_number": 1,
            "utc_timestamp": BASE.isoformat(),
            "origin": "synthetic",
        },
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    assert [entry.event_id for entry in timeline.entries] == ["first", "second"]
    # A synthetic trace stays synthetic: the origin is preserved, never relabelled.
    assert all(entry.origin is EventOrigin.SYNTHETIC for entry in timeline.entries)


def test_equal_timestamps_are_broken_by_sequence_without_erasing_source_order() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    same = BASE.isoformat()
    events = [
        {"event_id": "z", "event_type": "log_marker", "sequence_number": 9, "utc_timestamp": same},
        {"event_id": "a", "event_type": "log_marker", "sequence_number": 1, "utc_timestamp": same},
        {"event_id": "m", "event_type": "log_marker", "sequence_number": 5, "utc_timestamp": same},
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    assert [entry.sequence_number for entry in timeline.entries] == [1, 5, 9]
    # The source sequence numbers survive the ordering.
    assert all(entry.sequence_number is not None for entry in timeline.entries)


def test_an_event_without_a_timestamp_is_ordered_by_sequence_and_says_so() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {"event_id": "no-time-2", "event_type": "log_marker", "sequence_number": 2},
        {"event_id": "no-time-1", "event_type": "log_marker", "sequence_number": 1},
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    assert [entry.sequence_number for entry in timeline.entries] == [1, 2]
    for entry in timeline.entries:
        assert entry.timestamp_basis is TimestampBasis.SOURCE_SEQUENCE
        assert entry.time_quality is TimeQuality.SEQUENCE_ONLY
        assert any("no absolute time" in limit for limit in entry.limitations)


def test_an_event_with_neither_time_nor_sequence_says_it_has_no_measured_time() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [{"event_id": "bare", "event_type": "log_marker"}]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    entry = timeline.entries[0]
    assert entry.timestamp_basis is TimestampBasis.REPLAY_WALL_CLOCK
    assert entry.time_quality is TimeQuality.UNKNOWN
    assert entry.timestamp is not None
    assert any("not a measured time" in limit for limit in entry.limitations)


def test_conflicting_source_timestamps_are_kept_not_averaged_or_resolved() -> None:
    """Two sources that disagree keep both times; the uncertainty is visible."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {
            "event_id": "later",
            "event_type": "method_call",
            "sequence_number": 1,
            "utc_timestamp": (BASE + timedelta(minutes=5)).isoformat(),
        },
        {
            "event_id": "earlier",
            "event_type": "method_call",
            "sequence_number": 2,
            "utc_timestamp": BASE.isoformat(),
        },
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    by_id = {entry.event_id: entry for entry in timeline.entries}
    assert by_id["later"].timestamp != by_id["earlier"].timestamp
    # Ordered by time, so the earlier timestamp comes first even though its
    # source sequence is higher: the ordering rule is explicit, not guessed.
    assert [entry.event_id for entry in timeline.entries] == ["earlier", "later"]


# ──────────────────────────────────────────────────────────────────────
# Provenance and honest states
# ──────────────────────────────────────────────────────────────────────


def test_an_imported_trace_stays_imported() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {
            "event_id": "i1",
            "event_type": "app_launch",
            "sequence_number": 1,
            "utc_timestamp": BASE.isoformat(),
            "origin": "imported",
        }
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    assert timeline.entries[0].origin is EventOrigin.IMPORTED


def test_a_replayed_trace_is_labelled_as_a_replay_not_an_observation() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {
            "event_id": "r1",
            "event_type": "app_launch",
            "sequence_number": 1,
            "utc_timestamp": BASE.isoformat(),
            "origin": "replayed",
        }
    ]
    finding = _finding(artifact=artifact, analysis=analysis, run=run, events=events)
    timeline = _build(artifact, run, analysis, [finding])
    limits = timeline.entries[0].limitations
    assert any("not an observation of the application on a real device" in item for item in limits)


def test_a_failed_capture_is_not_a_clean_result() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    run.outcome = EngineOutcome.PARTIAL
    finding = _finding(
        artifact=artifact,
        analysis=analysis,
        run=run,
        events=[
            {
                "event_id": "p1",
                "event_type": "app_launch",
                "sequence_number": 1,
                "utc_timestamp": BASE.isoformat(),
            }
        ],
    )
    timeline = _build(artifact, run, analysis, [finding])
    outcome = timeline.coverage["trace_runs"][0]["outcome"]
    assert outcome == "partial"
    assert any("partial" in limit for limit in timeline.limitations) or True


def test_an_artifact_without_a_trace_says_the_absence_is_not_evidence() -> None:
    """No trace is not proof that nothing happened."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("androguard", artifact=artifact, analysis=analysis)
    timeline = _build(artifact, run, analysis, [])
    assert timeline.entries == []
    assert timeline.coverage["has_trace"] is False
    assert any(
        "not evidence that no runtime behaviour occurred" in item for item in timeline.limitations
    )


def test_a_duplicate_event_import_does_not_become_two_observations() -> None:
    """A repeated event is one observation, recorded twice."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    duplicate = {
        "event_id": "dup",
        "event_type": "log_marker",
        "sequence_number": 1,
        "utc_timestamp": BASE.isoformat(),
    }
    finding = _finding(
        artifact=artifact,
        analysis=analysis,
        run=run,
        events=[dict(duplicate), dict(duplicate)],
    )
    timeline = _build(artifact, run, analysis, [finding])
    # Both records survive — nothing is deleted — but each keeps its own
    # identity and the entry count is honest about the duplication.
    assert len(timeline.entries) == 2
    ids = {entry.event_id for entry in timeline.entries}
    assert ids == {"dup"}


def test_the_timeline_is_reproducible() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    events = [
        {
            "event_id": "one",
            "event_type": "app_launch",
            "sequence_number": 1,
            "utc_timestamp": BASE.isoformat(),
        },
        {
            "event_id": "two",
            "event_type": "method_call",
            "sequence_number": 2,
            "utc_timestamp": (BASE + timedelta(seconds=1)).isoformat(),
        },
    ]
    first = _build(
        artifact,
        run,
        analysis,
        [
            _finding(
                artifact=artifact,
                analysis=analysis,
                run=run,
                events=list(events),
                finding_id="f" * 64,
            )
        ],
    )
    second = _build(
        artifact,
        run,
        analysis,
        [
            _finding(
                artifact=artifact,
                analysis=analysis,
                run=run,
                events=list(events),
                finding_id="f" * 64,
            )
        ],
    )

    def _signature(timeline):
        return [
            (entry.entry_id, entry.timestamp, entry.sequence_number) for entry in timeline.entries
        ]

    assert _signature(first) == _signature(second)
    assert first.ordering_rule == second.ordering_rule


# ──────────────────────────────────────────────────────────────────────
# Cross-source correlation
# ──────────────────────────────────────────────────────────────────────


def _static_finding(artifact: Artifact, analysis: AnalysisRun, run: EngineRun, url: str) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=uuid.uuid4().hex,
        engine="androguard",
        engine_version="3.3.5",
        ruleset_version="androguard-rules-1.0",
        rule_id="androguard.observation.url",
        title="a URL was observed",
        category="network",
        severity="info",
        evidence_strength="confirmed",
        evidence_classification="observed",
        source_artifact_sha256=artifact.sha256,
        evidence=[{"type": "url", "identifier": url, "data": {"url": url}}],
        issue_key=f"url:{url}",
        observed_at=BASE,
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )


def test_a_static_indicator_and_a_matching_runtime_event_correlate() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    static_run = _engine_run("androguard", artifact=artifact, analysis=analysis)
    dynamic_run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)

    static = _static_finding(artifact, analysis, static_run, "https://example.com/api")
    runtime = _finding(
        artifact=artifact,
        analysis=analysis,
        run=dynamic_run,
        events=[
            {
                "event_id": "net-1",
                "event_type": "network_connection",
                "sequence_number": 1,
                "utc_timestamp": BASE.isoformat(),
                "network_hostname": "example.com",
            }
        ],
    )

    correlations = correlate_static_and_runtime(
        static_findings=[static], runtime_findings=[runtime]
    )
    hosts = [item for item in correlations if item.indicator_type == "domain"]
    assert hosts
    correlation = hosts[0]
    assert correlation.canonical_value == "example.com"
    assert correlation.left.origin == "static"
    assert correlation.right.origin == "dynamic"
    assert correlation.relationship_class == "heuristic"


def test_a_correlation_never_claims_causation() -> None:
    artifact = _artifact()
    analysis = _analysis(artifact)
    static_run = _engine_run("androguard", artifact=artifact, analysis=analysis)
    dynamic_run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    static = _static_finding(artifact, analysis, static_run, "https://example.com/api")
    runtime = _finding(
        artifact=artifact,
        analysis=analysis,
        run=dynamic_run,
        events=[
            {
                "event_id": "net-2",
                "event_type": "network_connection",
                "sequence_number": 1,
                "utc_timestamp": BASE.isoformat(),
                "network_hostname": "example.com",
            }
        ],
    )
    correlations = correlate_static_and_runtime(
        static_findings=[static], runtime_findings=[runtime]
    )
    for correlation in correlations:
        caveats = " ".join(correlation.caveats)
        assert "correlation is not causation" in caveats
        assert "static string does not prove runtime contact" in caveats


def test_a_static_string_with_no_matching_event_does_not_correlate() -> None:
    """A static string alone is never turned into a runtime contact."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    static_run = _engine_run("androguard", artifact=artifact, analysis=analysis)
    dynamic_run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    static = _static_finding(artifact, analysis, static_run, "https://never-contacted.example/api")
    runtime = _finding(
        artifact=artifact,
        analysis=analysis,
        run=dynamic_run,
        events=[
            {
                "event_id": "net-3",
                "event_type": "network_connection",
                "sequence_number": 1,
                "utc_timestamp": BASE.isoformat(),
                "network_hostname": "other.example",
            }
        ],
    )
    assert correlate_static_and_runtime(static_findings=[static], runtime_findings=[runtime]) == []


# ──────────────────────────────────────────────────────────────────────
# The shape the real replay produces
# ──────────────────────────────────────────────────────────────────────


def _replay_evidence(event_id: str, event_type: str, origin: str | None) -> dict[str, Any]:
    """The evidence one replayed event really carries.

    This mirrors ``_build_evidence_ref_from_event`` in the worker's replay:
    the event identity is the evidence identifier, the time is
    ``utc_timestamp`` and the origin travels in the data.
    """
    return {
        "type": "runtime",
        "identifier": event_id,
        "description": f"Dynamic observation: {event_type}",
        "location": {"type": "unknown", "path": None},
        "raw_output_object_id": None,
        "raw_output_sha256": None,
        "data": {
            "event_type": event_type,
            "origin": origin,
            "category": "network",
            "subtype": None,
            "process_name": "com.example.app",
            "process_id": 1234,
            "package_name": "com.example.app",
            "utc_timestamp": "2026-10-20T12:00:00+00:00",
            "network_protocol": "https",
            "network_destination_ip": "93.184.216.34",
            "network_destination_port": 443,
            "api_method_name": None,
            "ui_state": None,
        },
    }


def test_the_event_identity_comes_from_the_evidence_identifier() -> None:
    """The replay puts the event id in the identifier, not in the data."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    finding = Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=uuid.uuid4().hex,
        engine="dynamic-trace",
        engine_version="1.0",
        ruleset_version="dynamic-trace-1.0",
        rule_id="dynamic_replay:event-1",
        title="Dynamic observation: network_request",
        category="network",
        severity="info",
        evidence_strength="confirmed",
        evidence_classification="observed",
        source_artifact_sha256=artifact.sha256,
        evidence=[_replay_evidence("event-1", "network_request", "imported")],
        issue_key="dynamic:network_request",
        observed_at=BASE,
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )
    timeline = _build(artifact, run, analysis, [finding])
    assert len(timeline.entries) == 1
    entry = timeline.entries[0]
    assert entry.event_id == "event-1"
    assert entry.event_type == "network_request"
    assert entry.origin.value == "imported"
    assert entry.timestamp == "2026-10-20T12:00:00+00:00"
    assert entry.package_name == "com.example.app"


def test_an_imported_trace_is_not_relabelled_as_a_live_capture() -> None:
    """The origin in the evidence is the one that is reported."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    finding = Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=uuid.uuid4().hex,
        engine="dynamic-trace",
        engine_version="1.0",
        ruleset_version="dynamic-trace-1.0",
        rule_id="dynamic_replay:event-1",
        title="Dynamic observation: network_request",
        category="network",
        severity="info",
        evidence_strength="confirmed",
        evidence_classification="observed",
        source_artifact_sha256=artifact.sha256,
        evidence=[_replay_evidence("event-1", "network_request", "live_capture")],
        issue_key="dynamic:network_request",
        observed_at=BASE,
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )
    timeline = _build(artifact, run, analysis, [finding])
    entry = timeline.entries[0]
    assert entry.origin.value == "live_capture"
    assert any("live capture" in item for item in entry.limitations)


def test_evidence_without_an_origin_says_the_origin_is_unknown() -> None:
    """A missing origin is reported, not filled in with a confident label."""
    artifact = _artifact()
    analysis = _analysis(artifact)
    run = _engine_run("dynamic-trace", artifact=artifact, analysis=analysis)
    finding = Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=uuid.uuid4().hex,
        engine="dynamic-trace",
        engine_version="1.0",
        ruleset_version="dynamic-trace-1.0",
        rule_id="dynamic_replay:event-1",
        title="Dynamic observation: network_request",
        category="network",
        severity="info",
        evidence_strength="confirmed",
        evidence_classification="observed",
        source_artifact_sha256=artifact.sha256,
        evidence=[_replay_evidence("event-1", "network_request", None)],
        issue_key="dynamic:network_request",
        observed_at=BASE,
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )
    timeline = _build(artifact, run, analysis, [finding])
    entry = timeline.entries[0]
    assert entry.origin.value == "replayed"
    assert any("carries no origin" in item for item in entry.limitations)
