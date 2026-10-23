"""Capture state, coverage, and completeness semantics for DroidTrace Phase 08.

Defines the vocabulary for capture outcomes, coverage levels, and instrumentation
capability. These semantics are used across the dynamic-evidence pipeline to
ensure honest state representation (AGENTS.md 1.4) and clear separation between
complete and incomplete captures.

Key design principles (per AGENTS.md 1.4):
- No "clean" results: Engine failure = FAILED status, not "clean".
- Distinct states: UNKNOWN, PARTIAL, SKIPPED, FAILED, NOT_APPLICABLE are first-class.
- Opacity & coverage: Triage score accompanied by opacity (gaps) and coverage (analyzed surface).
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CaptureOutcome(str, Enum):
    """Capture outcome classification, distinguishing honest states."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    DEVICE_UNAVAILABLE = "device_unavailable"
    INSTRUNAVAILABLE = "instrumentation_unavailable"
    PERMISSION_DENIED = "permission_denied"
    UNSUPPORTED_DEVICE = "unsupported_device"
    RESET_NOT_VERIFIED = "reset_not_verified"
    COLLECTOR_FAILED = "collector_failed"
    NO_EVENTS_OBSERVED = "no_events_observed"


class CoverageLevel(str, Enum):
    """How much of the target surface was analyzed."""

    FULL = "full"
    PARTIAL = "partial"
    MINIMAL = "minimal"
    UNKNOWN = "unknown"


class InstrumentationCapability(str, Enum):
    """What the instrumentation capability observed or did not observe."""

    PROCESS_TERMINATION = "process_termination"
    NETWORK_CONNECTION = "network_connection"
    FILE_OPERATION = "file_operation"
    UI_TRANSITION = "ui_transition"
    METHOD_CALL = "method_call"
    API_INVOCATION = "api_invocation"
    CRASH = "crash"
    STATE_TRANSITION = "state_transition"
    NONE = "none"
    UNKNOWN = "unknown"


class CollectorHealth(str, Enum):
    """Health status of the capture collector."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILED = "failed"
    TIMEOUT = "timeout"


class CaptureStage(str, Enum):
    """Stage of the capture process."""

    PREPARATION = "preparation"
    RECORDING = "recording"
    TERMINATION = "termination"
    POST_PROCESSING = "post_processing"


# ---------------------------------------------------------------------------
# Capture metadata model
# ---------------------------------------------------------------------------


class CaptureMetadata(BaseModel):
    """Metadata describing a capture session, its outcome, and coverage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    # Capture outcome
    outcome: CaptureOutcome

    # Observation window duration (seconds, when known)
    observation_window_seconds: int | None = Field(default=None, ge=0)

    # Coverage information
    coverage_level: CoverageLevel = CoverageLevel.UNKNOWN

    # Instrumentation capability vector
    observed_capabilities: tuple[InstrumentationCapability, ...] = Field(default_factory=tuple)
    unobserved_capabilities: tuple[InstrumentationCapability, ...] = Field(default_factory=tuple)

    # Collector health during capture
    collector_health: CollectorHealth = CollectorHealth.HEALTHY

    # Capture termination reason
    termination_reason: str | None = Field(default=None, max_length=64)

    # Known blind spots — explicitly documented limitations
    blind_spots: tuple[str, ...] = Field(default_factory=tuple)

    # Whether the device reset was actually verified
    reset_verified: bool | None = Field(default=None)

    # Permission limitations that were encountered
    permission_limitations: tuple[str, ...] = Field(default_factory=tuple)

    # Network policy during capture
    network_policy: str | None = Field(default=None, max_length=32)

    # Per-surface coverage map (optional, per-category)
    surface_coverage: dict[str, float] = Field(default_factory=dict)

    # Per-event coverage — which event types were actually observed
    event_type_coverage: dict[str, int] = Field(default_factory=dict)

    # Total events observed vs. expected
    events_observed: int = Field(default=0, ge=0)
    events_expected: int | None = Field(default=None, ge=0)

    # Analysis result — what the overall analysis concluded
    analysis_result: str | None = Field(
        default=None,
        max_length=32,
    )

    # Whether an incomplete capture must never be presented as successful
    incomplete_as_success_forbidden: bool = Field(
        default=True,
    )

    # Derived: whether the capture is considered complete
    @property
    def is_complete(self) -> bool:
        """Whether the capture reached a complete outcome."""
        return self.outcome in (
            CaptureOutcome.COMPLETED,
            CaptureOutcome.NO_EVENTS_OBSERVED,
        )

    # Derived: whether the capture should ever be presented as "no findings"
    @property
    def presents_no_findings_risk(self) -> bool:
        """Whether presenting this capture as 'no findings' would be misleading."""
        # A completed capture with no events is not necessarily proof of benign behavior.
        # A failed or partial capture definitely should not be presented as clean.
        return (
            self.outcome == CaptureOutcome.COMPLETED
            and self.events_observed == 0
            and not self.incomplete_as_success_forbidden
        )

    # Derived: whether the capture outcome is honest (not misleading)
    @property
    def is_honest(self) -> bool:
        """Whether the capture outcome honestly represents what was observed."""
        # A failed/partial/incomplete capture is always honest.
        # A completed capture with no events risks being misleading.
        # A timed out/cancelled capture is honest about its limitations.
        if self.outcome in (
            CaptureOutcome.FAILED,
            CaptureOutcome.PARTIAL,
            CaptureOutcome.TIMED_OUT,
            CaptureOutcome.CANCELLED,
            CaptureOutcome.DEVICE_UNAVAILABLE,
            CaptureOutcome.INSTRUNAVAILABLE,
            CaptureOutcome.PERMISSION_DENIED,
            CaptureOutcome.UNSUPPORTED_DEVICE,
            CaptureOutcome.RESET_NOT_VERIFIED,
            CaptureOutcome.COLLECTOR_FAILED,
        ):
            return True
        if self.outcome == CaptureOutcome.COMPLETED:
            # Completed but with no events risks being misleading
            return self.events_observed > 0 or not self.presents_no_findings_risk
        if self.outcome == CaptureOutcome.NO_EVENTS_OBSERVED:
            # No events observed could mean truly empty stream or collector failure
            return self.collector_health != CollectorHealth.FAILED
        return False


# ---------------------------------------------------------------------------
# Compatible outcome transitions
# ---------------------------------------------------------------------------

# Maps from one outcome to another based on changing conditions.
# Used when, e.g., a timeout occurs mid-capture.
OUTCOME_TRANSITIONS: dict[CaptureOutcome, set[CaptureOutcome]] = {
    CaptureOutcome.COMPLETED: {
        CaptureOutcome.PARTIAL,
        CaptureOutcome.NO_EVENTS_OBSERVED,
    },
    CaptureOutcome.PARTIAL: {CaptureOutcome.FAILED, CaptureOutcome.COMPLETED},
    CaptureOutcome.FAILED: set(),
    CaptureOutcome.TIMED_OUT: {CaptureOutcome.PARTIAL, CaptureOutcome.FAILED},
    CaptureOutcome.CANCELLED: {CaptureOutcome.FAILED},
    CaptureOutcome.DEVICE_UNAVAILABLE: set(),
    CaptureOutcome.INSTRUNAVAILABLE: set(),
    CaptureOutcome.PERMISSION_DENIED: set(),
    CaptureOutcome.UNSUPPORTED_DEVICE: set(),
    CaptureOutcome.RESET_NOT_VERIFIED: {CaptureOutcome.FAILED},
    CaptureOutcome.COLLECTOR_FAILED: set(),
    CaptureOutcome.NO_EVENTS_OBSERVED: {CaptureOutcome.COMPLETED},
}


# ---------------------------------------------------------------------------
# Completion semantics
# ---------------------------------------------------------------------------


def assess_completeness(
    outcome: CaptureOutcome,
    events_observed: int,
    events_expected: int | None,
    collector_health: CollectorHealth = CollectorHealth.HEALTHY,
    termination_reason: str | None = None,
    blind_spots: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Assess whether a capture is complete and how to represent it.

    Returns a dict with:
    - recommended_outcome: The most honest outcome classification
    - coverage_level: The appropriate CoverageLevel
    - misleading_as_no_findings: Whether presenting as "no findings" would be misleading
    - recommendations: List of guidance strings for the analyst
    """
    recommendations: list[str] = []

    # Determine recommended outcome
    if outcome == CaptureOutcome.COMPLETED:
        if events_observed == 0 and events_expected is not None:
            # Completed but observed zero events when some were expected
            recommended = CaptureOutcome.PARTIAL
            recommendations.append(
                "Capture completed with zero events despite expected events; " "report as PARTIAL"
            )
        elif events_observed > 0:
            recommended = CaptureOutcome.COMPLETED
        else:
            # Zero events and no expectation — could be NO_EVENTS_OBSERVED
            recommended = CaptureOutcome.NO_EVENTS_OBSERVED
            recommendations.append(
                "Capture completed with no events observed; consider NO_EVENTS_OBSERVED "
                "if collector was healthy"
            )
    elif outcome == CaptureOutcome.TIMED_OUT:
        recommended = CaptureOutcome.TIMED_OUT
        recommendations.append("Capture timed out; report as TIMED_OUT with partial findings")
    elif outcome == CaptureOutcome.CANCELLED:
        recommended = CaptureOutcome.CANCELLED
        recommendations.append("Capture cancelled by operator; report as CANCELLED")
    elif outcome == CaptureOutcome.DEVICE_UNAVAILABLE:
        recommended = CaptureOutcome.DEVICE_UNAVAILABLE
        recommendations.append("Device unavailable; report as DEVICE_UNAVAILABLE")
    elif outcome == CaptureOutcome.INSTRUNAVAILABLE:
        recommended = CaptureOutcome.INSTRUNAVAILABLE
        recommendations.append("Instrumentation unavailable; report as INSTRUNAVAILABLE")
    elif outcome == CaptureOutcome.PERMISSION_DENIED:
        recommended = CaptureOutcome.PERMISSION_DENIED
        recommendations.append("Permission denied; report as PERMISSION_DENIED")
    elif outcome == CaptureOutcome.FAILED:
        recommended = CaptureOutcome.FAILED
        recommendations.append("Capture failed; report as FAILED with diagnostics")
    elif outcome == CaptureOutcome.COLLECTOR_FAILED:
        recommended = CaptureOutcome.COLLECTOR_FAILED
        recommendations.append("Collector failed; report as COLLECTOR_FAILED")
    elif outcome == CaptureOutcome.NO_EVENTS_OBSERVED:
        recommended = CaptureOutcome.NO_EVENTS_OBSERVED
        recommendations.append(
            "No events observed during supported window; report as NO_EVENTS_OBSERVED"
        )
    else:
        recommended = outcome

    # Determine coverage level
    if events_expected is not None and events_observed >= events_expected:
        coverage_level = CoverageLevel.FULL
    elif events_observed > 0:
        coverage_level = CoverageLevel.PARTIAL
    elif events_observed == 0 and collector_health == CollectorHealth.HEALTHY:
        coverage_level = CoverageLevel.MINIMAL
    else:
        coverage_level = CoverageLevel.UNKNOWN

    # Determine if presenting as "no findings" would be misleading
    misleading_as_no_findings = (
        recommended == CaptureOutcome.COMPLETED
        and events_observed == 0
        and collector_health == CollectorHealth.HEALTHY
    )

    return {
        "recommended_outcome": recommended,
        "coverage_level": coverage_level,
        "misleading_as_no_findings": misleading_as_no_findings,
        "recommendations": recommendations,
    }


# ---------------------------------------------------------------------------
# Standard capture profiles
# ---------------------------------------------------------------------------

BENIGN_PROFILE = {
    "name": "benign_test_app",
    "description": "Known-benign test application with limited observable events",
    "expected_outcome": CaptureOutcome.COMPLETED,
    "expected_events_observed": 3,  # launch, log marker, termination
    "expected_capabilities": (
        InstrumentationCapability.PROCESS_TERMINATION,
        InstrumentationCapability.NETWORK_CONNECTION,
        InstrumentationCapability.FILE_OPERATION,
    ),
    "android_api_level": 33,
    "device_type": "emulator",
}

EMPTY_WINDOW_PROFILE = {
    "name": "empty_observation_window",
    "description": "Application launched and terminated within observation window",
    "expected_outcome": CaptureOutcome.NO_EVENTS_OBSERVED,
    "expected_events_observed": 0,
    "expected_capabilities": (),
    "android_api_level": 33,
    "device_type": "emulator",
}


# ---------------------------------------------------------------------------
# Reconciliation with worker outcome taxonomy
# ---------------------------------------------------------------------------

# Maps CaptureOutcome to the worker outcome vocabulary used in orchestrator/main.py
CAPTURE_TO_WORKER_OUTCOME: dict[CaptureOutcome, str] = {
    CaptureOutcome.COMPLETED: "succeeded_with_findings",
    CaptureOutcome.PARTIAL: "partial",
    CaptureOutcome.FAILED: "tool_failure",
    CaptureOutcome.TIMED_OUT: "timeout",
    CaptureOutcome.CANCELLED: "cancelled",
    CaptureOutcome.DEVICE_UNAVAILABLE: "tool_unavailable",
    CaptureOutcome.INSTRUNAVAILABLE: "tool_unavailable",
    CaptureOutcome.PERMISSION_DENIED: "tool_unavailable",
    CaptureOutcome.UNSUPPORTED_DEVICE: "tool_unavailable",
    CaptureOutcome.RESET_NOT_VERIFIED: "infrastructure_failure",
    CaptureOutcome.COLLECTOR_FAILED: "tool_failure",
    CaptureOutcome.NO_EVENTS_OBSERVED: "succeeded_no_findings",
}

WORKER_OUTCOME_TO_CAPTURE: dict[str, CaptureOutcome] = {
    "succeeded_with_findings": CaptureOutcome.COMPLETED,
    "succeeded_no_findings": CaptureOutcome.NO_EVENTS_OBSERVED,
    "partial": CaptureOutcome.PARTIAL,
    "timeout": CaptureOutcome.TIMED_OUT,
    "cancelled": CaptureOutcome.CANCELLED,
    "tool_unavailable": CaptureOutcome.DEVICE_UNAVAILABLE,
    "tool_failure": CaptureOutcome.FAILED,
    "infrastructure_failure": CaptureOutcome.RESET_NOT_VERIFIED,
}
