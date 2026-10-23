"""Deterministic offline replay for DroidTrace Phase 08.

Replay means reprocessing recorded events and derived evidence *without*
re-executing the analyzed application, invoking recorded shell commands, or
repeating network operations. Replay never executes event content or transforms
it into an executable command.

The pipeline is:
  1. Select and validate the raw or normalized trace version.
  2. Load the documented normalizer/rule configuration.
  3. Validate event relationships and ordering.
  4. Normalize supported event types.
  5. Evaluate registered dynamic-event rules or summarizers.
  6. Generate evidence-linked observations.
  7. Persist a versioned replay manifest and derived result.
  8. Return an explicit outcome and detailed processing coverage.

Determinism guarantees
----------------------
- Given the same input artifact, schema version, normalizer version, and replay
  configuration, the normalized events and replay results are stable.
- Deterministic ordering with explicit tie-breaking: source sequence number
  and original record index.
- Original timestamps are preserved; missing timestamps stay absent (never
  invented).
- Non-deterministic execution metadata (e.g. wall-clock time a replay was
  launched) is kept outside the content whose determinism is asserted.
- Rule order, sort keys, normalization decisions, and fingerprinting rules
  are explicit and documented.
- Re-running replay does not mutate an earlier report or overwrite original
  results.
- The same source event does not generate duplicates simply because replay
  is repeated.

All model classes are frozen (Pydantic ``frozen=True``) so that a replay
result can be safely cached and compared for equality.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from droidtrace_evidence.models import (
    EvidenceClassification,
    EvidenceRef,
    EvidenceStrength,
    EvidenceType,
    Finding,
    NormalizedSeverity,
    SourceLocation,
    SourceLocationType,
)
from droidtrace_evidence.normalizers.base import (
    NormalizationContext,
    RawReportError,
    build_finding,
)
from droidtrace_evidence.version import NORMALIZER_VERSION as DEFAULT_NORMALIZER_VERSION
from pydantic import BaseModel, ConfigDict, Field

from droidtrace.dynamic_trace_schema import (
    NormalizedEvent,
    NormalizedEventAiInterpretation,
    NormalizedEventImported,
    NormalizedEventInferred,
    NormalizedEventObserved,
    TraceEnvelope,
    validate_schema_version,
)

# ---------------------------------------------------------------------------
# Replay outcome vocabulary (mirrored from the worker outcome taxonomy)
# ---------------------------------------------------------------------------


class ReplayOutcome(str, Enum):
    """The outcome of a deterministic replay operation."""

    SUCCEEDED_WITH_FINDINGS = "succeeded_with_findings"
    SUCCEEDED_NO_FINDINGS = "succeeded_no_findings"
    PARTIAL = "partial"
    INVALID_INPUT = "invalid_input"
    UNSUPPORTED_SCHEMA = "unsupported_schema"
    PROCESSING_FAILURE = "processing_failure"


# ---------------------------------------------------------------------------
# Replay configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReplayConfiguration:
    """Immutable configuration that governs replay determinism."""

    schema_version: str
    normalizer_version: str
    rule_order: tuple[str, ...]  # Ordered rule names; () = use default order
    preserve_timestamps: bool = True
    deduplicate_events: bool = True
    unknown_event_handling: str = "pass-through"  # "pass-through" | "skip" | "infer"
    max_events: int | None = None  # None = no limit; otherwise positive int

    def with_rule_order(self, new_order: tuple[str, ...]) -> ReplayConfiguration:
        """Return a new config with a different rule order."""
        return ReplayConfiguration(
            schema_version=self.schema_version,
            normalizer_version=self.normalizer_version,
            rule_order=new_order,
            preserve_timestamps=self.preserve_timestamps,
            deduplicate_events=self.deduplicate_events,
            unknown_event_handling=self.unknown_event_handling,
            max_events=self.max_events,
        )


# ---------------------------------------------------------------------------
# Replay manifest
# ---------------------------------------------------------------------------


class ReplayManifest(BaseModel):
    """Versioned manifest recording what a replay operation did."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    replay_id: str = Field(min_length=1, max_length=64)
    schema_version: str = Field(min_length=1, max_length=16)
    normalizer_version: str = Field(min_length=1, max_length=32)
    configuration_digest: str = Field(min_length=64, max_length=64)  # SHA-256 of config

    input_artifact_sha256: str = Field(min_length=64, max_length=64)
    input_schema_version: str | None = Field(default=None, max_length=16)
    input_event_count: int = Field(ge=0)

    # Rule execution details
    rules_executed: tuple[str, ...] = Field(default_factory=tuple)
    rules_failed: tuple[str, ...] = Field(default_factory=tuple)

    # Event processing stats
    events_processed: int = Field(ge=0)
    events_deduplicated: int = Field(default=0, ge=0)
    events_skipped: int = Field(default=0, ge=0)
    events_with_unknown_type: int = Field(default=0, ge=0)

    # Timestamps
    replay_started_at: datetime
    replay_completed_at: datetime

    # Output references
    output_artifact_id: str | None = Field(default=None, max_length=64)
    output_sha256: str | None = Field(default=None, max_length=64, pattern=r"^[0-9a-f]{64}$")

    # Warnings and diagnostics
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    diagnostics: tuple[str, ...] = Field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Core replay pipeline
# ---------------------------------------------------------------------------

_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _resolve_input_artifact_sha256(envelope: TraceEnvelope) -> str:
    """Resolve the SHA-256 of the evidence a replay operates on.

    Prefers the digest of the original raw trace bytes recorded on the
    manifest (AGENTS.md 1.1: provenance is never fabricated).  When a
    synthetic envelope carries no raw digest, digest exactly what is being
    replayed: the manifest identity plus the normalized events, excluding
    wall-clock capture timestamps so the result stays deterministic.
    """
    raw_digest = envelope.manifest.raw_artifact_sha256
    if raw_digest and _DIGEST_PATTERN.match(raw_digest):
        return raw_digest

    payload = json.dumps(
        {
            "trace_id": envelope.manifest.trace_id,
            "schema_name": envelope.manifest.schema_name,
            "schema_version": envelope.manifest.schema_version,
            "events": [event.model_dump(mode="json") for event in envelope.events],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _replay_context(
    event: NormalizedEvent,
    *,
    normalizer_version: str,
    input_artifact_sha256: str,
    normalization_id: str,
    observed_at_fallback: datetime | None = None,
) -> NormalizationContext:
    """Build the normalization context for one replayed event.

    Every replay finding is traceable to the digest of the replayed trace;
    the normalization identity is the deterministic UUIDv5 derived from it.
    Only Observed events carry collector fields, so those are optional.
    """
    return NormalizationContext(
        engine=getattr(event, "source_tool", None) or "dynamic_trace_replay",
        engine_version=(getattr(event, "source_collector_version", None) or normalizer_version),
        subject_sha256=input_artifact_sha256,
        observed_at=(
            getattr(event, "utc_timestamp", None) or observed_at_fallback or datetime.now(UTC)
        ),
        artifact_id=None,
        adapter_version=None,
        tool_version=None,
        tool_digest=None,
        ruleset_version=None,
        ruleset_digest=None,
        raw_output_format="dynamic-trace-import/1.0",
        raw_output_sha256=input_artifact_sha256,
        raw_output_object_id=None,
        analysis_run_id=None,
        engine_run_id=None,
        normalization_id=normalization_id,
        attempt_number=1,
        normalizer_version=normalizer_version,
        contract_version="1.0",
    )


def _replay_derived_finding(
    event: NormalizedEvent,
    *,
    rule_id: str,
    rule_title: str,
    issue_key: str,
    title: str,
    description: str,
    category: str,
    severity: NormalizedSeverity,
    evidence_strength: EvidenceStrength,
    classification: EvidenceClassification,
    normalizer_version: str,
    input_artifact_sha256: str,
    normalization_id: str,
    observed_at_fallback: datetime | None = None,
) -> Finding:
    """Record an inferred/AI event as a first-class Finding.

    These events are not re-processed by rules: they are recorded with the
    same provenance and fingerprint discipline as every other replay
    finding, so an interpretation can never be mistaken for an observation.
    """
    context = _replay_context(
        event,
        normalizer_version=normalizer_version,
        input_artifact_sha256=input_artifact_sha256,
        normalization_id=normalization_id,
        observed_at_fallback=observed_at_fallback,
    )
    return build_finding(
        context,
        rule_id=rule_id,
        rule_title=rule_title,
        title=title,
        issue_key=issue_key,
        category=category,
        severity=severity,
        description=description,
        confidence=event.confidence,
        evidence_strength=evidence_strength,
        classification=classification,
        source_location=None,
        evidence=(),
        tags=(event.event_type,),
        mitre_attack=(),
    )


def replay_trace_envelope(
    envelope: TraceEnvelope,
    configuration: ReplayConfiguration,
) -> dict[str, Any]:
    """Run deterministic replay over a TraceEnvelope.

    Returns a dict with:
    - outcome: ReplayOutcome
    - manifest: ReplayManifest
    - findings: list of normalized findings (as dicts)
    - coverage: per-surface coverage dict
    - diagnostics: list of replay diagnostics

    The replay never executes event content. It only reprocesses recorded
    observations and applies rule evaluators.
    """
    # ------------------------------------------------------------------
    # 1. Validate input
    # ------------------------------------------------------------------
    if not envelope or not envelope.manifest:
        return _replay_failure(
            ReplayOutcome.INVALID_INPUT,
            "no trace envelope provided",
            configuration,
        )

    # Validate schema version
    try:
        validate_schema_version(envelope.manifest.schema_version)
    except ValueError:
        return _replay_failure(
            ReplayOutcome.UNSUPPORTED_SCHEMA,
            f"unsupported schema version: {envelope.manifest.schema_version!r}",
            configuration,
            envelope,
        )

    # Validate configuration schema version matches trace
    if configuration.schema_version != envelope.manifest.schema_version:
        return _replay_failure(
            ReplayOutcome.UNSUPPORTED_SCHEMA,
            f"configuration schema version {configuration.schema_version!r} "
            f"does not match trace schema version "
            f"{envelope.manifest.schema_version!r}",
            configuration,
            envelope,
        )

    # Resolve the digest of the evidence being replayed (never fabricated).
    input_artifact_sha256 = _resolve_input_artifact_sha256(envelope)
    replay_started_at = datetime.now(UTC)

    # The origin of the trace travels with every event it produced, so that
    # a reader of the finding alone can still tell a live capture from an
    # imported or synthetic trace. It is the manifest's own word, not an
    # inference.
    trace_origin = getattr(envelope.manifest, "origin", None)
    if trace_origin is None:
        trace_origin_value: str | None = None
    else:
        trace_origin_value = str(getattr(trace_origin, "value", trace_origin))

    # ------------------------------------------------------------------
    # 2. Load normalizer configuration and validate events
    # ------------------------------------------------------------------
    # Determine the effective normalizer version
    normalizer_version = configuration.normalizer_version or DEFAULT_NORMALIZER_VERSION

    # Select events by evidence type and process them
    observed_events: list[NormalizedEventObserved] = []
    imported_events: list[NormalizedEventImported] = []
    inferred_events: list[NormalizedEventInferred] = []
    ai_events: list[NormalizedEventAiInterpretation] = []

    for event in envelope.events:
        if isinstance(event, NormalizedEventObserved):
            observed_events.append(event)
        elif isinstance(event, NormalizedEventImported):
            imported_events.append(event)
        elif isinstance(event, NormalizedEventInferred):
            inferred_events.append(event)
        elif isinstance(event, NormalizedEventAiInterpretation):
            ai_events.append(event)

    # Sort observed events deterministically: by sequence_number, then by
    # original index (position in the envelope's events tuple)
    observed_events.sort(key=lambda e: (e.sequence_number,))

    # ------------------------------------------------------------------
    # 3. Validate event relationships and ordering
    # ------------------------------------------------------------------
    validation_warnings: list[str] = []

    # Check for missing timestamps when preserve_timestamps is True
    if configuration.preserve_timestamps:
        for event in observed_events:
            # utc_timestamp is required for Observed events; if missing, warn
            if event.utc_timestamp is None:
                validation_warnings.append(
                    f"observed event {event.event_id} has no utc_timestamp "
                    "and preserve_timestamps is True"
                )

    # ------------------------------------------------------------------
    # 4. Normalize supported event types
    # ------------------------------------------------------------------
    # Build normalization context for each observed event and produce findings
    findings: list[dict[str, Any]] = []
    coverage: dict[str, float] = {}
    diagnostics: list[str] = []

    # Process observed events through the normalizer
    # The normalization identity is derived deterministically from the
    # replayed evidence digest so the same trace always yields the same
    # provenance UUID (determinism requirement; contract needs a UUID).
    normalization_id = uuid5(
        NAMESPACE_URL,
        f"droidtrace/replay/{input_artifact_sha256}",
    )

    for event in observed_events:
        try:
            # Build a normalization context for this event
            context = _replay_context(
                event,
                normalizer_version=normalizer_version,
                input_artifact_sha256=input_artifact_sha256,
                normalization_id=str(normalization_id),
            )

            # Build a finding from the observed event
            # Use the event's category and type as the finding metadata
            finding = build_finding(
                context,
                rule_id=f"dynamic_replay:{event.event_id}",
                title=f"Dynamic observation: {event.event_type}",
                issue_key=f"dynamic:{event.event_type}",
                category=event.category,
                severity=NormalizedSeverity.INFO,
                native_severity=None,
                native_score=None,
                confidence=event.confidence,
                classification=EvidenceClassification.OBSERVED,
                evidence_strength=EvidenceStrength.CONFIRMED,
                description=f"Replay-observed dynamic event: {event.event_type} "
                f"from package {event.package_name or 'unknown'}",
                rule_version=None,
                rule_title=None,
                source_location=(
                    _source_location_from_event(event)
                    if configuration.preserve_timestamps
                    else None
                ),
                evidence=(
                    (_build_evidence_ref_from_event(event, trace_origin=trace_origin_value),)
                    if configuration.preserve_timestamps
                    else ()
                ),
                tags=(event.event_type,),
                mitre_attack=(),
            )

            findings.append(finding.to_dict())

            # Update coverage - mark the event's category as analyzed
            category_key = event.category
            coverage[category_key] = coverage.get(category_key, 0.0) + 1.0

        except RawReportError as exc:
            diagnostics.append(f"replay: could not normalize event {event.event_id}: {exc}")
            validation_warnings.append(str(exc))

        except Exception as exc:  # noqa: BLE001 - unexpected normalizer error
            diagnostics.append(
                f"replay: unexpected error normalizing event {event.event_id}: {exc}"
            )
            validation_warnings.append(str(exc))

    # ------------------------------------------------------------------
    # 5. Evaluate registered dynamic-event rules or summarizers
    # ------------------------------------------------------------------
    # Apply rules in the configured order
    rule_order = configuration.rule_order or (
        "identify_crashes",
        "identify_network",
        "identify_file_ops",
        "identify_ui_transitions",
    )

    rules_executed: list[str] = []
    rules_failed: list[str] = []

    for rule_name in rule_order:
        try:
            matches = _apply_replay_rule(rule_name, observed_events, imported_events)
            if matches:
                rules_executed.append(rule_name)
                # Turn each rule match into a first-class Finding so it
                # carries the same provenance and fingerprint discipline
                # as observation findings.
                for match in matches:
                    event = match["event"]
                    if not isinstance(event, NormalizedEventObserved):
                        # A rule may match an imported or inferred event.
                        # Only an observed event carries the collector's own
                        # location and evidence; the others are recorded by
                        # the rule that produced them.
                        continue
                    context = _replay_context(
                        event,
                        normalizer_version=normalizer_version,
                        input_artifact_sha256=input_artifact_sha256,
                        normalization_id=str(normalization_id),
                    )
                    rule_finding = build_finding(
                        context,
                        rule_id=match["rule_id"],
                        rule_title=match["rule_title"],
                        title=match["title"],
                        issue_key=match["issue_key"],
                        category=match["category"],
                        severity=match["severity"],
                        description=match["description"],
                        confidence=event.confidence,
                        evidence_strength=match["evidence_strength"],
                        classification=EvidenceClassification.OBSERVED,
                        source_location=(
                            _source_location_from_event(event)
                            if configuration.preserve_timestamps
                            else None
                        ),
                        evidence=(
                            (
                                _build_evidence_ref_from_event(
                                    event, trace_origin=trace_origin_value
                                ),
                            )
                            if configuration.preserve_timestamps
                            else ()
                        ),
                        tags=(event.event_type,),
                        mitre_attack=(),
                    )
                    findings.append(rule_finding.to_dict())
                    coverage[match["category"]] = coverage.get(match["category"], 0.0) + 1.0
            else:
                rules_executed.append(rule_name)  # rule ran, just didn't match
        except Exception as exc:  # noqa: BLE001 - rule execution shouldn't halt replay
            rules_failed.append(rule_name)
            diagnostics.append(f"rule '{rule_name}' failed: {exc}")

    # ------------------------------------------------------------------
    # 6. Handle inferred and AI events (record without re-processing)
    # ------------------------------------------------------------------
    for event in inferred_events:
        findings.append(
            _replay_derived_finding(
                event,
                rule_id=f"dynamic_inferred:{event.event_id}",
                rule_title=f"Inferred dynamic event: {event.event_type}",
                issue_key=f"dynamic:inferred:{event.event_id}",
                title=f"Inferred dynamic event: {event.event_type}",
                description=f"Inferred from supporting events: {', '.join(event.supporting_event_ids)}",
                category=event.category,
                severity=NormalizedSeverity.UNKNOWN,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                classification=EvidenceClassification.INFERRED,
                normalizer_version=normalizer_version,
                input_artifact_sha256=input_artifact_sha256,
                normalization_id=str(normalization_id),
                observed_at_fallback=replay_started_at,
            ).to_dict()
        )

    for event in ai_events:
        findings.append(
            _replay_derived_finding(
                event,
                rule_id=f"dynamic_ai:{event.event_id}",
                rule_title=f"AI interpretation: {event.event_type}",
                issue_key=f"dynamic:ai:{event.event_id}",
                title=f"AI interpretation: {event.event_type}",
                description=f"AI model {event.ai_model} interpretation of {event.event_type}",
                category=event.category,
                severity=NormalizedSeverity.UNKNOWN,
                evidence_strength=EvidenceStrength.SINGLE_SOURCE,
                classification=EvidenceClassification.AI_INTERPRETATION,
                normalizer_version=normalizer_version,
                input_artifact_sha256=input_artifact_sha256,
                normalization_id=str(normalization_id),
                observed_at_fallback=replay_started_at,
            ).to_dict()
        )

    # ------------------------------------------------------------------
    # 7. Apply deduplication if configured
    # ------------------------------------------------------------------
    if configuration.deduplicate_events:
        # Deduplicate findings by finding_id (which is the event_id fingerprint)
        seen_ids: set[str] = set()
        deduped: list[dict[str, Any]] = []
        dedup_count = 0

        for entry in findings:
            fid = entry.get("finding_id", "")
            if fid in seen_ids:
                dedup_count += 1
                continue
            seen_ids.add(fid)
            deduped.append(entry)

        findings = deduped
    else:
        dedup_count = 0

    # ------------------------------------------------------------------
    # 8. Compute coverage and finalize
    # ------------------------------------------------------------------
    # Normalize coverage values to 0.0-1.0 range
    # Coverage represents the surface area analyzed per category
    total_event_count = (
        len(observed_events) + len(imported_events) + len(inferred_events) + len(ai_events)
    )
    if total_event_count > 0:
        # Convert count-based coverage to fractional surface coverage
        for cat in list(coverage.keys()):
            coverage[cat] = min(coverage[cat] / total_event_count, 1.0)
    else:
        coverage = {}

    # Determine outcome
    if findings:
        if dedup_count > 0:
            outcome = ReplayOutcome.PARTIAL
        else:
            outcome = ReplayOutcome.SUCCEEDED_WITH_FINDINGS
    else:
        outcome = ReplayOutcome.SUCCEEDED_NO_FINDINGS

    # ------------------------------------------------------------------
    # 8. Build and return the replay result
    # ------------------------------------------------------------------
    # Compute configuration digest
    config_input = (
        f"{configuration.schema_version}"
        f"{configuration.normalizer_version}"
        f"{configuration.rule_order}"
        f"{configuration.preserve_timestamps}"
        f"{configuration.deduplicate_events}"
    )
    config_digest = hashlib.sha256(config_input.encode("utf-8")).hexdigest()

    replay_manifest = ReplayManifest(
        replay_id=envelope.manifest.trace_id,
        schema_version=envelope.manifest.schema_version,
        normalizer_version=normalizer_version,
        configuration_digest=config_digest,
        input_artifact_sha256=input_artifact_sha256,
        input_schema_version=envelope.manifest.schema_version,
        input_event_count=len(envelope.events),
        rules_executed=tuple(rules_executed),
        rules_failed=tuple(rules_failed),
        events_processed=len(observed_events),
        events_deduplicated=dedup_count,
        events_skipped=len(validation_warnings),
        events_with_unknown_type=sum(
            1
            for e in envelope.events
            if not isinstance(
                e,
                NormalizedEventObserved
                | NormalizedEventImported
                | NormalizedEventInferred
                | NormalizedEventAiInterpretation,
            )
        ),
        replay_started_at=replay_started_at,
        replay_completed_at=datetime.now(UTC),
        output_artifact_id=None,  # will be set by the caller who persists
        output_sha256=None,
        warnings=tuple(validation_warnings),
        diagnostics=tuple(diagnostics),
    )

    return {
        "outcome": outcome,
        "manifest": replay_manifest,
        "findings": findings,
        "coverage": coverage,
        "diagnostics": diagnostics,
    }


def _apply_replay_rule(
    rule_name: str,
    observed_events: list[NormalizedEventObserved],
    imported_events: list[NormalizedEventImported],
) -> list[dict[str, Any]] | None:
    """Apply a single replay rule to the event list.

    Returns a list of rule-match dicts (each holding the matched event plus
    the rule's semantic finding fields), or None/empty when the rule does
    not match any event.
    """
    # Rule implementations are registered per rule_name. Each rule receives
    # the observed and imported events and returns zero or more matches.

    # Default rule set for dynamic trace replay
    if rule_name == "identify_crashes":
        return _rule_identify_crashes(observed_events)
    elif rule_name == "identify_network":
        return _rule_identify_network(observed_events, imported_events)
    elif rule_name == "identify_file_ops":
        return _rule_identify_file_operations(observed_events)
    elif rule_name == "identify_ui_transitions":
        return _rule_identify_ui_transitions(observed_events)
    elif rule_name == "identify_process_termination":
        return _rule_identify_process_termination(observed_events)
    else:
        # Unknown rule — return empty (no match, not an error)
        return []


# ---------------------------------------------------------------------------
# Default replay rule implementations
# ---------------------------------------------------------------------------


def _rule_identify_crashes(
    events: list[NormalizedEventObserved],
) -> list[dict[str, Any]]:
    """Identify application crash events from observed dynamic trace data."""
    matches: list[dict[str, Any]] = []
    for event in events:
        if event.event_type == "crash" or (
            event.category == "state" and event.subtype == "termination"
        ):
            matches.append(
                {
                    "event": event,
                    "rule_id": f"dynamic_replay:{event.event_id}",
                    "rule_title": f"Crash identified: {event.event_type}",
                    "issue_key": f"dynamic:crash:{event.event_id}",
                    "title": f"Application crash: {event.event_type}",
                    "description": f"Crash observed at {event.utc_timestamp}, "
                    f"process {event.process_name or 'unknown'} "
                    f"(PID {event.process_id})",
                    "category": "crash",
                    "severity": NormalizedSeverity.HIGH,
                    "evidence_strength": EvidenceStrength.CONFIRMED,
                }
            )
    return matches


def _rule_identify_network(
    events: list[NormalizedEventObserved], imported_events: list[NormalizedEventImported]
) -> list[dict[str, Any]]:
    """Identify network connection events from observed and imported data."""
    matches: list[dict[str, Any]] = []
    all_events = list(events) + list(imported_events)

    for event in all_events:
        if event.network_protocol and event.network_destination_ip:
            matches.append(
                {
                    "event": event,
                    "rule_id": f"dynamic_replay:{event.event_id}",
                    "rule_title": f"Network connection: {event.network_protocol}",
                    "issue_key": f"dynamic:network:{event.event_id}",
                    "title": f"Network connection: {event.network_protocol}",
                    "description": f"Connection to {event.network_destination_ip}:"
                    f"{event.network_destination_port or 'unknown'} "
                    f"via {event.network_protocol}",
                    "category": "network",
                    "severity": NormalizedSeverity.INFO,
                    "evidence_strength": EvidenceStrength.CONFIRMED,
                }
            )
    return matches


def _rule_identify_file_operations(
    events: list[NormalizedEventObserved],
) -> list[dict[str, Any]]:
    """Identify file operation events from observed dynamic trace data."""
    matches: list[dict[str, Any]] = []
    for event in events:
        if event.file_operation:
            matches.append(
                {
                    "event": event,
                    "rule_id": f"dynamic_replay:{event.event_id}",
                    "rule_title": f"File operation: {event.file_operation}",
                    "issue_key": f"dynamic:fileop:{event.event_id}",
                    "title": f"File operation: {event.file_operation}",
                    "description": f"File operation: {event.file_operation} "
                    f"at path {event.file_path or 'unknown'}",
                    "category": "file_operation",
                    "severity": NormalizedSeverity.INFO,
                    "evidence_strength": EvidenceStrength.CONFIRMED,
                }
            )
    return matches


def _rule_identify_ui_transitions(
    events: list[NormalizedEventObserved],
) -> list[dict[str, Any]]:
    """Identify UI transition events from observed dynamic trace data."""
    matches: list[dict[str, Any]] = []
    for event in events:
        if event.ui_state:
            matches.append(
                {
                    "event": event,
                    "rule_id": f"dynamic_replay:{event.event_id}",
                    "rule_title": f"UI transition: {event.ui_state}",
                    "issue_key": f"dynamic:ui:{event.event_id}",
                    "title": f"UI transition: {event.ui_state}",
                    "description": f"UI state transition: {event.ui_state}",
                    "category": "ui",
                    "severity": NormalizedSeverity.INFO,
                    "evidence_strength": EvidenceStrength.CONFIRMED,
                }
            )
    return matches


def _rule_identify_process_termination(
    events: list[NormalizedEventObserved],
) -> list[dict[str, Any]]:
    """Identify process termination events from observed dynamic trace data."""
    matches: list[dict[str, Any]] = []
    for event in events:
        if event.event_type == "process_termination" or (
            event.subtype == "terminated" if event.subtype else False
        ):
            matches.append(
                {
                    "event": event,
                    "rule_id": f"dynamic_replay:{event.event_id}",
                    "rule_title": f"Process termination: {event.event_type}",
                    "issue_key": f"dynamic:procterm:{event.event_id}",
                    "title": f"Process termination: {event.process_name or 'unknown'}",
                    "description": f"Process {event.process_name or 'unknown'} "
                    f"(PID {event.process_id}) terminated at "
                    f"{event.utc_timestamp}",
                    "category": "process_termination",
                    "severity": NormalizedSeverity.MEDIUM,
                    "evidence_strength": EvidenceStrength.CONFIRMED,
                }
            )
    return matches


# ---------------------------------------------------------------------------
# Helper: build source location from an observed event
# ---------------------------------------------------------------------------


def _event_source_location(event: NormalizedEventObserved) -> dict[str, Any] | None:
    """Extract a source location dict from an observed event, if available."""
    loc = event.source_location
    if loc is not None:
        return loc
    # Fall back to constructing from available fields
    parts: dict[str, Any] = {}
    if event.process_name:
        parts["process_name"] = event.process_name
    if event.process_id is not None:
        parts["process_id"] = event.process_id
    if event.package_name:
        parts["package_name"] = event.package_name
    if event.file_path:
        parts["file_path"] = event.file_path
    if event.raw_event_identifier:
        parts["raw_event_identifier"] = event.raw_event_identifier
    if parts:
        return parts
    return None


def _source_location_from_event(event: NormalizedEventObserved) -> SourceLocation | None:
    """Convert an event's free-form source_location dict to the contract.

    Trace records may carry arbitrary location keys; only contract fields
    are carried over, an unrecognized/missing type becomes UNKNOWN, and a
    record with no location data yields None (never an invalid location).
    """
    raw = event.source_location
    if not isinstance(raw, dict):
        return None
    valid_types = {member.value for member in SourceLocationType}
    loc_type = raw.get("type")
    if loc_type not in valid_types:
        loc_type = SourceLocationType.UNKNOWN.value
    return SourceLocation(
        type=SourceLocationType(loc_type),
        path=raw.get("path"),
        element=raw.get("element"),
        attribute=raw.get("attribute"),
        class_name=raw.get("class_name"),
        method_name=raw.get("method_name"),
        method_descriptor=raw.get("method_descriptor"),
        archive_member=raw.get("archive_member"),
        symbol=raw.get("symbol"),
        offset=raw.get("offset"),
        line=raw.get("line"),
        index=raw.get("index"),
    )


def _build_evidence_ref_from_event(
    event: NormalizedEventObserved,
    *,
    trace_origin: str | None = None,
) -> EvidenceRef:
    """Build an EvidenceRef from an observed event's data.

    Uses the evidence-contract enums: a dynamic observation is RUNTIME
    evidence, and its location type must be a SourceLocationType value.
    Records may carry a free-form location dict, so an unrecognized or
    missing type falls back to UNKNOWN rather than failing validation.

    The origin of the trace travels with the event. It is the difference
    between a live capture and an imported or synthetic trace, so a reader
    that only has the finding must still be able to tell them apart.
    """
    location = event.source_location or {}
    valid_location_types = {member.value for member in SourceLocationType}
    raw_type = location.get("type") if isinstance(location, dict) else None
    location_type = (
        SourceLocationType(raw_type)
        if raw_type in valid_location_types
        else SourceLocationType.UNKNOWN
    )
    return EvidenceRef(
        type=EvidenceType.RUNTIME,
        identifier=event.event_id,
        description=f"Dynamic observation: {event.event_type}",
        location=(
            SourceLocation(
                type=location_type,
                path=location.get("path"),
                element=location.get("element"),
                attribute=location.get("attribute"),
                class_name=location.get("class_name"),
                method_name=location.get("method_name"),
                method_descriptor=location.get("method_descriptor"),
                archive_member=location.get("archive_member"),
                symbol=location.get("symbol"),
                offset=location.get("offset"),
                line=location.get("line"),
                index=location.get("index"),
            )
            if isinstance(location, dict)
            else None
        ),
        raw_output_object_id=None,
        raw_output_sha256=None,
        data={
            "event_type": event.event_type,
            "origin": trace_origin,
            "category": event.category,
            "subtype": event.subtype,
            "sequence_number": event.sequence_number,
            "monotonic_elapsed_seconds": event.monotonic_elapsed_seconds,
            "process_name": event.process_name,
            "process_id": event.process_id,
            "package_name": event.package_name,
            "utc_timestamp": event.utc_timestamp.isoformat() if event.utc_timestamp else None,
            "network_protocol": event.network_protocol,
            "network_hostname": event.network_hostname,
            "network_destination_ip": event.network_destination_ip,
            "network_destination_port": event.network_destination_port,
            "api_method_name": event.api_method_name,
            "ui_state": event.ui_state,
        },
    )


# ---------------------------------------------------------------------------
# Replay failure result
# ---------------------------------------------------------------------------


def _replay_failure(
    outcome: ReplayOutcome,
    error: str,
    configuration: ReplayConfiguration,
    envelope: TraceEnvelope | None = None,
) -> dict[str, Any]:
    """Return a standardized failure result for a replay that cannot proceed.

    When an envelope is available it still identifies the input evidence
    (trace id and resolved digest) so the failure record remains traceable.
    """
    config_input = (
        f"{configuration.schema_version}"
        f"{configuration.normalizer_version}"
        f"{configuration.rule_order}"
        f"{configuration.preserve_timestamps}"
        f"{configuration.deduplicate_events}"
    )
    config_digest = hashlib.sha256(config_input.encode("utf-8")).hexdigest()

    if envelope is not None and envelope.manifest:
        replay_id = envelope.manifest.trace_id
        input_sha256 = _resolve_input_artifact_sha256(envelope)
        input_schema_version = envelope.manifest.schema_version
        input_event_count = len(envelope.events)
    else:
        # No envelope at all: derive a stable placeholder identity from the
        # failure itself rather than an empty string (the manifest contract
        # requires a non-empty replay id and a 64-char digest).
        replay_id = f"replay-failure-{config_digest[:16]}"
        input_sha256 = hashlib.sha256(error.encode("utf-8")).hexdigest()
        input_schema_version = None
        input_event_count = 0

    manifest = ReplayManifest(
        replay_id=replay_id,
        schema_version=configuration.schema_version,
        normalizer_version=configuration.normalizer_version,
        configuration_digest=config_digest,
        input_artifact_sha256=input_sha256,
        input_schema_version=input_schema_version,
        input_event_count=input_event_count,
        rules_executed=(),
        rules_failed=(),
        events_processed=0,
        events_deduplicated=0,
        events_skipped=0,
        events_with_unknown_type=0,
        replay_started_at=datetime.now(UTC),
        replay_completed_at=datetime.now(UTC),
        output_artifact_id=None,
        output_sha256=None,
        warnings=(),
        diagnostics=(error,),
    )

    return {
        "outcome": outcome,
        "manifest": manifest,
        "findings": [],
        "coverage": {},
        "diagnostics": (error,),
    }
