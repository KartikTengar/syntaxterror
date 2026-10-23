"""The normalized evidence contract (version 1.0).

These models are the canonical representation of a security observation in
DroidTrace. They are used by the worker (which produces them), by the API
(which validates and stores them) and by the report generators (which read
them), so that no consumer depends on the JSON of a particular engine.

Three rules govern the whole model:

1. **Nothing is invented.** A field that the engine did not provide stays
   ``None``. There is no default that pretends an engine said something it
   did not. The only exception is the explicitly documented
   ``SourceLocation.unavailable_reason``, which records *why* a location is
   missing instead of leaving the reader guessing.
2. **The engine's own opinion is kept apart from DroidTrace's.** The
   normalized ``severity`` is DroidTrace's; the engine's own label and score
   live in ``native_severity`` and ``native_score``. They are never mixed.
3. **The origin is never lost.** Every finding points at the artifact it was
   observed in, at the engine run that produced it and at the raw report the
   observation was derived from.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from droidtrace_evidence.fingerprint import normalize_issue_key
from droidtrace_evidence.version import EVIDENCE_CONTRACT_VERSION, NORMALIZER_VERSION


class NormalizedSeverity(str, Enum):
    """DroidTrace's normalized severity.

    ``UNKNOWN`` is a first-class value: it means the engine did not say, and
    DroidTrace refuses to guess. It is *not* the same as ``INFO``.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class EvidenceClassification(str, Enum):
    """How the observation was arrived at.

    This is the vocabulary ADR-005 defines, extended with the AI case the
    project rules require (ADR-010): an AI interpretation never modifies a
    canonical finding, it is a separate, clearly labelled observation.
    """

    OBSERVED = "observed"
    INFERRED = "inferred"
    HEURISTIC = "heuristic"
    AI_INTERPRETATION = "ai_interpretation"


class EvidenceStrength(str, Enum):
    """How much the evidence supports the observation.

    ``UNKNOWN`` means the engine gave no confidence information. The scale is
    ordinal and deliberately coarse: it says how well supported the
    observation is, not how likely the behaviour is malicious.
    """

    CONFIRMED = "confirmed"
    CORROBORATED = "corroborated"
    SINGLE_SOURCE = "single_source"
    WEAK = "weak"
    UNKNOWN = "unknown"


class TriageStatus(str, Enum):
    """The analyst's decision about a finding.

    This is deliberately a *separate* concept from the finding itself: a
    triage decision never rewrites the observation, it is recorded beside it.
    """

    UNREVIEWED = "unreviewed"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class SourceLocationType(str, Enum):
    """Where in the artifact an observation was made."""

    MANIFEST_ELEMENT = "manifest_element"
    RESOURCE_PATH = "resource_path"
    DEX_CLASS = "dex_class"
    DEX_METHOD = "dex_method"
    DEX_OFFSET = "dex_offset"
    NATIVE_SYMBOL = "native_symbol"
    ARCHIVE_MEMBER = "archive_member"
    CERTIFICATE = "certificate"
    STRING = "string"
    PACKAGE_METADATA = "package_metadata"
    UNKNOWN = "unknown"


class EvidenceType(str, Enum):
    """The kind of evidence that supports a finding."""

    MANIFEST = "manifest"
    RESOURCE = "resource"
    DEX = "dex"
    NATIVE = "native"
    STRING = "string"
    URL = "url"
    DOMAIN = "domain"
    CERTIFICATE = "certificate"
    PACKAGE_METADATA = "package_metadata"
    RULE_MATCH = "rule_match"
    RUNTIME = "runtime"
    OTHER = "other"


class GroupKind(str, Enum):
    """Why several observations were put into one group.

    A group is a *convenience* for the analyst and for scoring. It never
    merges the observations: every member keeps its own evidence, its own
    engine and its own raw report.
    """

    SAME_RULE_DUPLICATE = "same_rule_duplicate"
    CROSS_ENGINE_AGREEMENT = "cross_engine_agreement"
    SIMILAR = "similar"
    CORRELATED = "correlated"


class _ContractModel(BaseModel):
    """The base of every contract model."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    def to_dict(self) -> dict[str, Any]:
        """A JSON-serialisable representation."""
        return self.model_dump(mode="json")


class ArtifactReference(BaseModel):
    """A pointer at an artifact, always with its digest.

    The SHA-256 is mandatory: an artifact without a digest cannot be part of
    an evidence chain (AGENTS.md 1.1).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact_id: UUID | None = None
    object_id: str | None = None
    sha256: str = Field(min_length=64, max_length=64)
    size_bytes: int | None = Field(default=None, ge=0)
    filename: str | None = Field(default=None, max_length=512)

    @field_validator("sha256")
    @classmethod
    def _hex_digest(cls, value: str) -> str:
        if not all(character in "0123456789abcdef" for character in value):
            raise ValueError("a SHA-256 digest must be lower-case hexadecimal")
        return value


class SourceLocation(_ContractModel):
    """Where an observation was made.

    Not every engine reports a location. A missing location is expressed by
    leaving this out entirely or by setting ``unavailable_reason``; it never
    invalidates an otherwise legitimate finding.
    """

    type: SourceLocationType
    path: str | None = Field(default=None, max_length=1024)
    element: str | None = Field(default=None, max_length=512)
    attribute: str | None = Field(default=None, max_length=512)
    class_name: str | None = Field(default=None, max_length=1024)
    method_name: str | None = Field(default=None, max_length=1024)
    method_descriptor: str | None = Field(default=None, max_length=1024)
    archive_member: str | None = Field(default=None, max_length=1024)
    symbol: str | None = Field(default=None, max_length=1024)
    offset: int | None = Field(default=None, ge=0)
    line: int | None = Field(default=None, ge=0)
    index: int | None = Field(default=None, ge=0)
    unavailable_reason: str | None = Field(default=None, max_length=1024)

    @property
    def is_available(self) -> bool:
        """Whether a concrete location was reported."""
        return self.unavailable_reason is None

    def key(self) -> str:
        """A stable, comparable identity of this location.

        Two observations with the same key point at the same place. The key
        is *not* normalised beyond what the domain allows: a different class
        or a different offset is a different location and stays different.
        """
        parts = [
            self.type.value,
            self.path or "",
            self.element or "",
            self.attribute or "",
            self.class_name or "",
            self.method_name or "",
            self.method_descriptor or "",
            self.archive_member or "",
            self.symbol or "",
            "" if self.offset is None else str(self.offset),
            "" if self.line is None else str(self.line),
            "" if self.index is None else str(self.index),
        ]
        return "|".join(parts)


class EvidenceRef(_ContractModel):
    """One piece of evidence that supports a finding.

    The evidence points at the place in the artifact and at the raw report.
    It deliberately does **not** carry large excerpts: those belong in the
    content-addressed artifact store, not in a database row.
    """

    type: EvidenceType
    identifier: str = Field(min_length=1, max_length=2048)
    description: str | None = Field(default=None, max_length=2048)
    location: SourceLocation | None = None
    raw_output_object_id: str | None = Field(default=None, max_length=64)
    raw_output_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("data")
    @classmethod
    def _bounded_data(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Keep the inline evidence small.

        A database row must not become a second copy of the raw report. The
        inline data is a short, structured summary; the full report stays in
        the artifact store.
        """
        if len(value) > 64:
            raise ValueError("inline evidence data is limited to 64 entries")
        for item in value.values():
            if isinstance(item, str) and len(item) > 2048:
                raise ValueError("inline evidence strings are limited to 2048 characters")
        return value


class ProvenanceRef(_ContractModel):
    """Where a normalized finding came from."""

    analysis_run_id: UUID | None = None
    engine_run_id: UUID | None = None
    normalization_id: UUID | None = None
    engine: str = Field(min_length=1, max_length=50)
    engine_version: str = Field(min_length=1, max_length=64)
    adapter_version: str | None = Field(default=None, max_length=32)
    normalizer_version: str = Field(default=NORMALIZER_VERSION, max_length=32)
    tool_version: str | None = Field(default=None, max_length=64)
    tool_digest: str | None = Field(default=None, max_length=128)
    ruleset_version: str | None = Field(default=None, max_length=128)
    ruleset_digest: str | None = Field(default=None, min_length=64, max_length=64)
    raw_output_object_id: str | None = Field(default=None, max_length=64)
    raw_output_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    raw_output_format: str = Field(min_length=1, max_length=128)
    attempt_number: int | None = Field(default=None, ge=1)


class Finding(_ContractModel):
    """One normalized security observation.

    A finding is a *view* of an engine observation. The observation itself
    stays in the raw report; the finding never replaces it.
    """

    schema_version: str = Field(default=EVIDENCE_CONTRACT_VERSION, max_length=16)
    normalizer_version: str = Field(default=NORMALIZER_VERSION, max_length=32)

    #: The stable identity of the observation (ADR-005's ``finding_id``).
    finding_id: str = Field(min_length=64, max_length=64)

    rule_id: str = Field(min_length=1, max_length=512)
    rule_version: str | None = Field(default=None, max_length=128)
    rule_title: str | None = Field(default=None, max_length=512)

    title: str = Field(min_length=1, max_length=1024)
    description: str | None = Field(default=None, max_length=8192)
    remediation: str | None = Field(default=None, max_length=8192)

    category: str = Field(min_length=1, max_length=64)
    severity: NormalizedSeverity = NormalizedSeverity.UNKNOWN
    native_severity: str | None = Field(default=None, max_length=128)
    native_score: float | None = None

    #: The engine's own confidence, on a 0..1 scale, when it reported one.
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_strength: EvidenceStrength = EvidenceStrength.UNKNOWN
    evidence_classification: EvidenceClassification = EvidenceClassification.OBSERVED

    engine: str = Field(min_length=1, max_length=50)
    engine_version: str = Field(min_length=1, max_length=64)
    ruleset_version: str | None = Field(default=None, max_length=128)

    source_artifact: ArtifactReference
    source_location: SourceLocation | None = None
    evidence: tuple[EvidenceRef, ...] = ()

    #: The engine-independent identity of the issue, used for grouping.
    issue_key: str = Field(min_length=1, max_length=2048)

    @field_validator("issue_key")
    @classmethod
    def _normalized_issue_key(cls, value: str) -> str:
        """The issue key is always normalized.

        Two engines that observe the same thing must produce the same key,
        whatever case they wrote it in.
        """
        return normalize_issue_key(value)

    observed_at: datetime
    provenance: ProvenanceRef

    tags: tuple[str, ...] = ()
    mitre_attack: tuple[str, ...] = ()

    #: The analyst's decision. Never part of the observation itself.
    triage_status: TriageStatus = TriageStatus.UNREVIEWED


class FindingGroupMember(_ContractModel):
    """One observation inside a group."""

    finding_id: str = Field(min_length=64, max_length=64)
    engine: str = Field(min_length=1, max_length=50)
    fingerprint: str = Field(min_length=64, max_length=64)
    #: How this member relates to the group.
    relation: str = Field(min_length=1, max_length=64)
    #: Whether the member's evidence is conclusive on its own.
    independently_conclusive: bool = False


class FindingGroup(_ContractModel):
    """A set of observations that describe the same issue.

    The group is a convenience. It never replaces its members: cross-engine
    agreement is corroboration, **not** proof that the finding is true, and
    the group says so explicitly.
    """

    schema_version: str = Field(default=EVIDENCE_CONTRACT_VERSION, max_length=16)
    group_id: str = Field(min_length=64, max_length=64)
    kind: GroupKind
    issue_key: str = Field(min_length=1, max_length=2048)
    primary_finding_id: str = Field(min_length=64, max_length=64)
    members: tuple[FindingGroupMember, ...] = ()
    distinct_engines: tuple[str, ...] = ()
    #: Always false: agreement between engines is not a confirmation.
    constitutes_confirmation: bool = False
    created_at: datetime


class EngineRunRecord(_ContractModel):
    """The record of one engine execution.

    It complements the task row of Phase 03 with the details the evidence
    contract needs: the exact tool, the exact input, the exact raw report and
    the canonical outcome.
    """

    schema_version: str = Field(default=EVIDENCE_CONTRACT_VERSION, max_length=16)
    normalizer_version: str = Field(default=NORMALIZER_VERSION, max_length=32)

    engine: str = Field(min_length=1, max_length=50)
    engine_version: str = Field(min_length=1, max_length=64)
    adapter_version: str | None = Field(default=None, max_length=32)
    tool_version: str | None = Field(default=None, max_length=64)
    tool_digest: str | None = Field(default=None, max_length=128)
    ruleset_version: str | None = Field(default=None, max_length=128)
    ruleset_digest: str | None = Field(default=None, min_length=64, max_length=64)

    input_artifact: ArtifactReference
    input_type: str = Field(min_length=1, max_length=64)

    started_at: datetime
    completed_at: datetime | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    execution_config: dict[str, Any] = Field(default_factory=dict)

    #: The canonical outcome, using the Phase 03 taxonomy.
    outcome: str = Field(min_length=1, max_length=50)

    raw_output_object_id: str | None = Field(default=None, max_length=64)
    raw_output_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    raw_output_size_bytes: int | None = Field(default=None, ge=0)
    raw_output_format: str = Field(min_length=1, max_length=128)
    raw_output_schema_version: str | None = Field(default=None, max_length=64)

    diagnostics: tuple[str, ...] = ()
    coverage: dict[str, float] = Field(default_factory=dict)
    skipped_reasons: tuple[str, ...] = ()

    analysis_run_id: UUID | None = None
    engine_run_id: UUID | None = None


__all__ = [
    "ArtifactReference",
    "EngineRunRecord",
    "EvidenceClassification",
    "EvidenceRef",
    "EvidenceStrength",
    "EvidenceType",
    "Finding",
    "FindingGroup",
    "FindingGroupMember",
    "GroupKind",
    "NormalizedSeverity",
    "ProvenanceRef",
    "SourceLocation",
    "SourceLocationType",
    "TriageStatus",
]
