"""The normalizer: a raw engine report becomes normalized findings.

The normalizer is deliberately a *pure* function of the raw report and a
context object. It never touches the artifact, never calls the engine and
never uses the clock or the environment. That is what makes re-normalization
possible: the same raw report and the same normalizer version always produce
the same findings, whether they are produced now or in a year.

Every normalizer refuses input it does not understand:

* a report that is not valid JSON is an ``invalid_output`` error,
* a report whose format is not the one the normalizer expects is an
  ``invalid_output`` error,
* a report whose schema version is newer than the normalizer supports is an
  ``invalid_output`` error.

A normalizer never turns "I could not read this" into "there is nothing
here".
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from droidtrace_evidence.fingerprint import (
    FingerprintInput,
    compute_fingerprint,
    normalize_issue_key,
)
from droidtrace_evidence.models import (
    ArtifactReference,
    EvidenceClassification,
    EvidenceRef,
    EvidenceStrength,
    Finding,
    NormalizedSeverity,
    ProvenanceRef,
    SourceLocation,
    SourceLocationType,
)
from droidtrace_evidence.version import EVIDENCE_CONTRACT_VERSION, NORMALIZER_VERSION


class RawReportError(ValueError):
    """The raw report could not be understood.

    The error is deliberately distinct from an engine failure: the engine ran
    and produced something, but the something is not a report this
    normalizer can read.
    """


@dataclass(frozen=True)
class NormalizationContext:
    """Everything a normalizer needs besides the raw report."""

    engine: str
    engine_version: str
    subject_sha256: str
    observed_at: datetime
    artifact_id: str | None = None
    artifact_object_id: str | None = None
    artifact_size_bytes: int | None = None
    artifact_filename: str | None = None
    adapter_version: str | None = None
    tool_version: str | None = None
    tool_digest: str | None = None
    ruleset_version: str | None = None
    ruleset_digest: str | None = None
    raw_output_format: str = ""
    raw_output_sha256: str | None = None
    raw_output_object_id: str | None = None
    analysis_run_id: str | None = None
    engine_run_id: str | None = None
    normalization_id: str | None = None
    attempt_number: int | None = None
    normalizer_version: str = NORMALIZER_VERSION
    contract_version: str = EVIDENCE_CONTRACT_VERSION


@dataclass
class NormalizedResult:
    """What a normalizer produced."""

    findings: list[Finding] = field(default_factory=list)
    coverage: dict[str, float] = field(default_factory=dict)
    diagnostics: list[str] = field(default_factory=list)
    skipped_reasons: list[str] = field(default_factory=list)
    #: Facts about the run that are not findings, e.g. the engine's own
    #: threat level.
    engine_metadata: dict[str, Any] = field(default_factory=dict)

    def extend(self, other: NormalizedResult) -> None:
        """Merge another result into this one."""
        self.findings.extend(other.findings)
        self.coverage.update(other.coverage)
        self.diagnostics.extend(other.diagnostics)
        self.skipped_reasons.extend(other.skipped_reasons)
        self.engine_metadata.update(other.engine_metadata)


def parse_json_report(raw: bytes) -> dict[str, Any]:
    """Decode a raw report that must be a JSON object."""
    try:
        document = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise RawReportError(f"the raw report is not valid UTF-8: {exc}") from None
    except json.JSONDecodeError as exc:
        raise RawReportError(f"the raw report is not valid JSON: {exc}") from None
    except RecursionError as exc:
        raise RawReportError(f"the raw report exceeds the JSON nesting limit: {exc}") from None
    if not isinstance(document, dict):
        raise RawReportError("the raw report is not a JSON object")
    return document


def build_finding(
    context: NormalizationContext,
    *,
    rule_id: str,
    title: str,
    issue_key: str,
    category: str,
    severity: NormalizedSeverity = NormalizedSeverity.INFO,
    native_severity: str | None = None,
    native_score: float | None = None,
    confidence: float | None = None,
    evidence_strength: EvidenceStrength = EvidenceStrength.UNKNOWN,
    classification: EvidenceClassification = EvidenceClassification.OBSERVED,
    description: str | None = None,
    remediation: str | None = None,
    rule_version: str | None = None,
    rule_title: str | None = None,
    source_location: SourceLocation | None = None,
    evidence: tuple[EvidenceRef, ...] = (),
    tags: tuple[str, ...] = (),
    mitre_attack: tuple[str, ...] = (),
) -> Finding:
    """Build one finding, with its stable fingerprint."""
    fingerprint = compute_fingerprint(
        FingerprintInput(
            rule_id=rule_id,
            subject_sha256=context.subject_sha256,
            issue_key=issue_key,
            location_key=source_location.key() if source_location is not None else None,
        )
    )
    artifact = ArtifactReference(
        artifact_id=context.artifact_id,  # type: ignore[arg-type]
        object_id=context.artifact_object_id,
        sha256=context.subject_sha256,
        size_bytes=context.artifact_size_bytes,
        filename=context.artifact_filename,
    )
    provenance = ProvenanceRef(
        analysis_run_id=context.analysis_run_id,  # type: ignore[arg-type]
        engine_run_id=context.engine_run_id,  # type: ignore[arg-type]
        normalization_id=context.normalization_id,  # type: ignore[arg-type]
        engine=context.engine,
        engine_version=context.engine_version,
        adapter_version=context.adapter_version,
        normalizer_version=context.normalizer_version,
        tool_version=context.tool_version,
        tool_digest=context.tool_digest,
        ruleset_version=context.ruleset_version,
        ruleset_digest=context.ruleset_digest,
        raw_output_object_id=context.raw_output_object_id,
        raw_output_sha256=context.raw_output_sha256,
        raw_output_format=context.raw_output_format,
        attempt_number=context.attempt_number,
    )
    return Finding(
        schema_version=context.contract_version,
        normalizer_version=context.normalizer_version,
        finding_id=fingerprint,
        rule_id=rule_id,
        rule_version=rule_version,
        rule_title=rule_title,
        title=title,
        description=description,
        remediation=remediation,
        category=category,
        severity=severity,
        native_severity=native_severity,
        native_score=native_score,
        confidence=confidence,
        evidence_strength=evidence_strength,
        evidence_classification=classification,
        engine=context.engine,
        engine_version=context.engine_version,
        ruleset_version=context.ruleset_version,
        source_artifact=artifact,
        source_location=source_location,
        evidence=evidence,
        issue_key=normalize_issue_key(issue_key),
        observed_at=context.observed_at,
        provenance=provenance,
        tags=tags,
        mitre_attack=mitre_attack,
    )


def now() -> datetime:
    """The current time, in UTC."""
    return datetime.now(UTC)


def manifest_location(
    element: str,
    attribute: str | None = None,
    path: str = "AndroidManifest.xml",
) -> SourceLocation:
    """A location inside the manifest."""
    return SourceLocation(
        type=SourceLocationType.MANIFEST_ELEMENT,
        path=path,
        element=element,
        attribute=attribute,
    )


def dex_class_location(class_name: str, member: str | None = None) -> SourceLocation:
    """A location inside a DEX file."""
    return SourceLocation(
        type=SourceLocationType.DEX_CLASS,
        path="classes.dex",
        class_name=class_name,
        method_name=member,
    )


__all__ = [
    "NormalizedResult",
    "NormalizationContext",
    "RawReportError",
    "build_finding",
    "dex_class_location",
    "manifest_location",
    "now",
    "parse_json_report",
]
