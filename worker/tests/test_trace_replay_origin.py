"""The trace origin travels with the evidence the replay produces.

The origin of a trace is the difference between a live capture and an
imported or synthetic one. A reader that only has a finding must still be
able to tell them apart, so the replay records the origin in the evidence of
every event it produces.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from droidtrace.dynamic_trace_schema import (
    NormalizedEventObserved,
    TraceEnvelope,
    TraceManifest,
    TraceOrigin,
)
from droidtrace.trace_replay import ReplayConfiguration, replay_trace_envelope


def _envelope(origin: TraceOrigin) -> TraceEnvelope:
    manifest = TraceManifest(
        trace_id="trace-1",
        schema_name="droidtrace.dynamic-trace",
        schema_version="1.0",
        origin=origin,
        raw_artifact_sha256="a" * 64,
    )
    event = NormalizedEventObserved(
        event_id="event-1",
        sequence_number=1,
        event_type="network_request",
        category="network",
        utc_timestamp=datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC),
        process_id=1234,
        process_name="com.example.app",
        package_name="com.example.app",
        network_protocol="https",
        network_destination_ip="93.184.216.34",
        network_destination_port=443,
    )
    return TraceEnvelope(manifest=manifest, events=(event,))


def _replay(origin: TraceOrigin) -> dict:
    return replay_trace_envelope(
        _envelope(origin),
        ReplayConfiguration(
            schema_version="1.0",
            normalizer_version="1.0",
            rule_order=(),
        ),
    )


@pytest.mark.parametrize(
    "origin",
    [TraceOrigin.IMPORTED, TraceOrigin.SYNTHETIC, TraceOrigin.LIVE_CAPTURE],
)
def test_the_origin_of_the_trace_is_recorded_with_the_event(origin: TraceOrigin) -> None:
    result = _replay(origin)
    assert result["outcome"] == "succeeded_with_findings", result.get("diagnostics")
    observed = [
        finding for finding in result["findings"] if finding["rule_id"] == "dynamic_replay:event-1"
    ]
    assert observed, "the replay must record the observed event"
    data = observed[0]["evidence"][0]["data"]
    assert data["origin"] == origin.value


def test_an_imported_trace_is_not_recorded_as_a_live_capture() -> None:
    """The recorded origin is the manifest's own word."""
    result = _replay(TraceOrigin.IMPORTED)
    origins = {
        finding["evidence"][0]["data"].get("origin")
        for finding in result["findings"]
        if finding.get("evidence")
    }
    assert TraceOrigin.LIVE_CAPTURE.value not in origins


def test_the_event_identity_is_the_evidence_identifier() -> None:
    """The event id travels in the identifier, so a reader can find it."""
    result = _replay(TraceOrigin.IMPORTED)
    observed = [
        finding for finding in result["findings"] if finding["rule_id"] == "dynamic_replay:event-1"
    ]
    assert observed[0]["evidence"][0]["identifier"] == "event-1"
