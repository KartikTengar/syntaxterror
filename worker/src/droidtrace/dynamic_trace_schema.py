"""Versioned dynamic trace contract for DroidTrace Phase 08.

Defines the trace manifest and normalized event schema used across the
dynamic-evidence pipeline: import, replay, and capture.

The trace manifest describes *where* the trace came from and *how* it was
captured. The normalized event schema describes *what* was observed in a
versioned, deterministic way.

See Phase 08 acceptance criteria for full requirements.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TraceOrigin(str, Enum):
    """Where the trace originated."""

    IMPORTED = "imported"
    SYNTHETIC = "synthetic"
    REPLAYED = "replayed"
    LIVE_CAPTURE = "live_capture"


class TraceDeviceType(str, Enum):
    """Type of device the trace was captured on."""

    EMULATOR = "emulator"
    CONTROLLED_PHYSICAL = "controlled_physical"
    IMPORTED_FIXTURE = "imported_fixture"


class CaptureTerminationReason(str, Enum):
    """Why the capture ended."""

    COMPLETED = "completed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    DEVICE_UNAVAILABLE = "device_unavailable"
    INSTRUNAVAILABLE = "instrumentation_unavailable"
    PERMISSION_DENIED = "permission_denied"
    UNSUPPORTED_DEVICE = "unsupported_device"
    RESET_NOT_VERIFIED = "reset_not_verified"
    COLLECTOR_FAILED = "collector_failed"
    NO_EVENTS_OBSERVED = "no_events_observed"


class NetworkPolicy(str, Enum):
    """Network policy during capture."""

    OFFLINE = "offline"
    ISOLATED = "isolated"
    LOCALHOST_ONLY = "localhost_only"
    RESTRICTED = "restricted"
    FULL = "full"


class EvidenceType(str, Enum):
    """The kind of evidence that supports a dynamic observation."""

    OBSERVED = "observed"
    IMPORTED = "imported"
    INFERRED = "inferred"
    AI_INTERPRETATION = "ai_interpretation"


class CaptureOutcome(str, Enum):
    """Capture outcome classification."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Trace Manifest
# ---------------------------------------------------------------------------


class TraceManifest(BaseModel):
    """Versioned trace manifest describing origin, capture, and provenance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    # Stable trace identifier
    trace_id: str = Field(min_length=1, max_length=128)

    # Schema name and version
    schema_name: str = Field(min_length=1, max_length=64)
    schema_version: str = Field(min_length=1, max_length=16)

    # Trace origin
    origin: TraceOrigin

    # Source tool and version
    source_tool: str | None = Field(default=None, max_length=128)
    source_tool_version: str | None = Field(default=None, max_length=64)

    # Original raw trace artifact ID and SHA-256 digest
    raw_artifact_id: str | None = Field(default=None, max_length=128)
    raw_artifact_sha256: str | None = Field(
        default=None,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    # Derived normalized-trace artifact reference and digest
    normalized_artifact_id: str | None = Field(default=None, max_length=128)
    normalized_artifact_sha256: str | None = Field(
        default=None,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    # Capture start and end times, when known
    capture_started_at: datetime | None = Field(default=None)
    capture_ended_at: datetime | None = Field(default=None)

    # Capture device type
    device_type: TraceDeviceType | None = Field(default=None)

    # Android version/API level, device model, build fingerprint
    android_api_level: int | None = Field(default=None, ge=1, le=35)
    device_model: str | None = Field(default=None, max_length=128)
    build_fingerprint: str | None = Field(default=None, max_length=256)

    # Capture helper version and configuration/profile identifier
    capture_helper_version: str | None = Field(default=None, max_length=32)
    capture_profile_id: str | None = Field(default=None, max_length=64)

    # Digest of the effective capture configuration
    capture_config_digest: str | None = Field(
        default=None,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )

    # ADB version, Frida client/server version, and instrumentation capabilities
    adb_version: str | None = Field(default=None, max_length=32)
    frida_client_version: str | None = Field(default=None, max_length=32)
    frida_server_version: str | None = Field(default=None, max_length=32)
    instrumentation_capabilities: tuple[str, ...] = Field(default_factory=tuple)

    # Whether the device reset was verified
    reset_verified: bool | None = Field(default=None)

    # Network policy during capture
    network_policy: NetworkPolicy | None = Field(default=None)

    # Permission and instrumentation limitations
    permission_limitations: tuple[str, ...] = Field(default_factory=tuple)

    # Observation-window duration (seconds, when known)
    observation_window_seconds: int | None = Field(default=None, ge=0)

    # Trace completeness and termination reason
    completeness: str | None = Field(
        default=None,
        max_length=32,
    )
    termination_reason: CaptureTerminationReason | None = Field(default=None)

    # Warnings, errors, unsupported collectors, and unavailable data sources
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    errors: tuple[str, ...] = Field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Normalized Event Schema
# ---------------------------------------------------------------------------


class NormalizedEventBase(BaseModel):
    """Base fields shared by all normalized events."""

    event_id: str = Field(min_length=1, max_length=128)
    sequence_number: int = Field(ge=1)
    event_type: str = Field(min_length=1, max_length=64)
    category: str = Field(min_length=1, max_length=64)
    subtype: str | None = Field(default=None, max_length=64)


class CollectorEventFields(BaseModel):
    """The fields a collector recorded about an event.

    They are shared by the events DroidTrace observed itself and the events
    it imported from another tool: an imported event carries the same
    timestamp, process and network context that the source recorded, and
    dropping it would lose the only thing that says *when* the event
    happened. The difference between the two kinds of event is the
    ``evidence_classification``, not the shape of the record.
    """

    # UTC timestamp when supplied or reliably captured
    utc_timestamp: datetime | None = None

    # Monotonic timestamp or elapsed time (seconds)
    monotonic_elapsed_seconds: float | None = Field(default=None, ge=0)

    # Process identifier and process name
    process_id: int | None = Field(default=None, ge=0)
    process_name: str | None = Field(default=None, max_length=128)

    # Android package name
    package_name: str | None = Field(default=None, max_length=128)

    # Source tool, collector, and version
    source_tool: str | None = Field(default=None, max_length=128)
    source_collector: str | None = Field(default=None, max_length=128)
    source_collector_version: str | None = Field(default=None, max_length=64)

    # Collection method
    collection_method: str | None = Field(default=None, max_length=64)

    # File path or file-operation metadata
    file_path: str | None = Field(default=None, max_length=1024)
    file_operation: str | None = Field(default=None, max_length=128)

    # Network protocol, direction, hostname, destination IP, and port
    network_protocol: str | None = Field(default=None, max_length=32)
    network_direction: str | None = Field(default=None, max_length=16)
    network_hostname: str | None = Field(default=None, max_length=256)
    network_destination_ip: str | None = Field(default=None, max_length=64)
    network_destination_port: int | None = Field(
        default=None,
        ge=0,
        le=65535,
    )

    # API or method name when provided by a supported instrumentation source
    api_method_name: str | None = Field(default=None, max_length=256)

    # UI state, screenshot, or log attachment reference
    ui_state: str | None = Field(default=None, max_length=128)
    screenshot_reference: str | None = Field(default=None, max_length=128)
    log_reference: str | None = Field(default=None, max_length=128)

    # Instrumentation state at the time of observation
    instrumentation_state: dict[str, Any] | None = Field(default=None)

    # Raw event reference and source location
    raw_event_identifier: str | None = Field(default=None, max_length=2048)
    source_location: dict[str, Any] | None = Field(default=None)

    # Parser/normalizer version
    parser_version: str | None = Field(default=None, max_length=32)

    # Whether the event is directly observed, imported from another tool, or inferred
    evidence_type: EvidenceType = EvidenceType.OBSERVED

    # Relevant warnings and confidence semantics
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class NormalizedEventObserved(CollectorEventFields, NormalizedEventBase):
    """An event directly observed by an instrumentation source."""

    # An observed event always carries the time it was observed at: the
    # collector that saw it knew when.
    utc_timestamp: datetime


class NormalizedEventImported(CollectorEventFields, NormalizedEventBase):
    """An event imported from an existing report; it does not mean DroidTrace independently observed the event."""

    # Source: the tool or report this was imported from
    source: str = Field(min_length=1, max_length=256)

    # Parser/normalizer version of the source
    source_parser_version: str | None = Field(default=None, max_length=32)

    # Evidence type is always IMPORTED
    evidence_type: EvidenceType = EvidenceType.IMPORTED

    # Confidence is inherited from the source; default to unknown if not reported
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class NormalizedEventInferred(CollectorEventFields, NormalizedEventBase):
    """An event inferred by DroidTrace from observations."""

    # The inference rule or transformation that produced this event
    inference_rule: str = Field(min_length=1, max_length=256)

    # Source events that supported this inference (event IDs)
    supporting_event_ids: tuple[str, ...] = Field(default_factory=tuple)

    # Evidence type is always INFERRED
    evidence_type: EvidenceType = EvidenceType.INFERRED

    # Confidence in the inference
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class NormalizedEventAiInterpretation(CollectorEventFields, NormalizedEventBase):
    """An AI-assisted interpretation of observed events."""

    # The AI model and version used
    ai_model: str = Field(min_length=1, max_length=128)
    ai_version: str | None = Field(default=None, max_length=64)

    # Prompt or configuration used (minimally, just the key elements)
    ai_prompt_configuration: str | None = Field(default=None, max_length=512)

    # Evidence type is always AI_INTERPRETATION
    evidence_type: EvidenceType = EvidenceType.AI_INTERPRETATION

    # Confidence in the AI interpretation (0.0 to 1.0)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


# Union of all normalized event types
NormalizedEvent = (
    NormalizedEventObserved
    | NormalizedEventImported
    | NormalizedEventInferred
    | NormalizedEventAiInterpretation
)


# ---------------------------------------------------------------------------
# Trace-level helper functions
# ---------------------------------------------------------------------------


def validate_trace_id(trace_id: str) -> str:
    """Validate and normalize a trace identifier.

    Must be ASCII alphanumeric, dash, or underscore. No spaces.
    """
    if not re.match(r"^[A-Za-z0-9_-]+$", trace_id):
        raise ValueError(f"trace_id must be ASCII alphanumeric, dash, or underscore: {trace_id!r}")
    return trace_id


def validate_schema_version(version: str) -> str:
    """Validate a schema version string.

    Format: major.minor[-prerelease] where prerelease is alphanumeric with dashes.
    Length is capped at 16 characters to match TraceManifest.schema_version,
    so callers can pass the result straight into the manifest.
    """
    if not isinstance(version, str) or not version:
        raise ValueError(f"Invalid schema version: {version!r}")
    if len(version) > 16:
        raise ValueError(f"Invalid schema version: {version!r}")
    if not re.match(r"^\d+\.\d+(?:-[A-Za-z0-9.-]+)?$", version):
        raise ValueError(f"Invalid schema version: {version!r}")
    return version


def validate_timestamp(value: Any) -> datetime:
    """Ensure a value is a valid UTC datetime.

    Accepts datetime objects or ISO-8601 strings.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    if isinstance(value, str):
        # Basic ISO-8601 parsing
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(UTC)
    raise ValueError(f"Cannot parse timestamp: {value!r}")


def validate_sha256(digest: str | None) -> str | None:
    """Validate a SHA-256 hex digest."""
    if digest is None:
        return None
    if not re.match(r"^[0-9a-f]{64}$", digest):
        raise ValueError(f"Invalid SHA-256 digest: {digest!r}")
    return digest


# ---------------------------------------------------------------------------
# Envelope: a trace container that holds a manifest + events
# ---------------------------------------------------------------------------


class TraceEnvelope(BaseModel):
    """A complete trace: a manifest plus its normalized events.

    This is the primary unit of dynamic evidence in DroidTrace Phase 08.
    It preserves the original raw trace, provides a versioned manifest, and
    contains all normalized events with full provenance.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    manifest: TraceManifest
    events: tuple[NormalizedEvent, ...] = ()
    imported_record_count: int = Field(default=0, ge=0)
    rejected_record_count: int = Field(default=0, ge=0)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def total_event_count(self) -> int:
        """Return the total number of events (observed + imported + inferred + AI)."""
        return len(self.events)

    def observed_event_count(self) -> int:
        """Return count of directly observed events only."""
        return sum(1 for e in self.events if isinstance(e, NormalizedEventObserved))

    def imported_event_count(self) -> int:
        """Return count of imported events only."""
        return sum(1 for e in self.events if isinstance(e, NormalizedEventImported))

    def inferred_event_count(self) -> int:
        """Return count of inferred events only."""
        return sum(1 for e in self.events if isinstance(e, NormalizedEventInferred))

    def ai_interpretation_count(self) -> int:
        """Return count of AI interpretation events only."""
        return sum(1 for e in self.events if isinstance(e, NormalizedEventAiInterpretation))

    def has_ai_interpretation(self) -> bool:
        """Return True if any event is an AI interpretation."""
        return any(isinstance(e, NormalizedEventAiInterpretation) for e in self.events)

    def has_inferred(self) -> bool:
        """Return True if any event is inferred."""
        return any(isinstance(e, NormalizedEventInferred) for e in self.events)

    def has_imported(self) -> bool:
        """Return True if any event is imported."""
        return any(isinstance(e, NormalizedEventImported) for e in self.events)

    def find_event_by_id(self, event_id: str) -> NormalizedEvent | None:
        """Find an event by its stable event_id, or return None."""
        for e in self.events:
            if e.event_id == event_id:
                return e
        return None

    def find_observed_events_by_type(self, event_type: str) -> list[NormalizedEventObserved]:
        """Return all observed events matching the given event_type."""
        return [
            e
            for e in self.events
            if isinstance(e, NormalizedEventObserved) and e.event_type == event_type
        ]

    def severity_counts(self) -> dict[str, int]:
        """Count events by evidence_type."""
        counts: dict[str, int] = {}
        for e in self.events:
            counts[e.event_type] = counts.get(e.event_type, 0) + 1
        return counts
