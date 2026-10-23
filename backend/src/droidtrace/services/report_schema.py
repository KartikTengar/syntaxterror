"""The versioned DroidTrace report contract.

The report is the *narrative* output of one analysis run: it explains what
was observed, which engines ran, what evidence supports the conclusions,
what remains uncertain, and what was not analyzed.

The schema is explicitly versioned (``schema_version``) and the serializer
is deterministic: given the same saved evidence snapshot and the same
configuration, two reports must serialize to identical bytes. Per-export
metadata (export id, export timestamp) and per-generation metadata (report
id, creation time, analyst name) are deliberately kept out of the canonical
payload and its digest, so that (a) a regenerated report over unchanged
evidence has the same content identity, and (b) the verifier can check the
exact saved bytes rather than assuming two independently generated archives
are identical.

Nothing here is fabricated: a value that was not computed is reported as
absent, never as zero or "clean". The triage priority, the opacity and the
coverage are three separate values (ADR-013), and an AI-generated statement
is never treated as verified evidence (ADR-010).
"""

from __future__ import annotations

from typing import Any, cast
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

#: The version of the report contract. Breaking changes to the shape bump
#: the major component; additive optional fields bump the minor component.
REPORT_SCHEMA_VERSION = "1.0"

#: The digest algorithm used for the canonical report digest.
REPORT_DIGEST_ALGORITHM = "sha256"


class ReportEngineRun(BaseModel):
    """One engine execution, as it appears in a report.

    Every field names something that really ran and really produced output,
    or honestly records that it did not.
    """

    model_config = ConfigDict(frozen=True)

    engine: str
    engine_version: str
    ruleset_version: str | None = None
    config_digest: str
    adapter_version: str | None = None
    normalizer_version: str | None = None
    tool_version: str | None = None
    tool_digest: str | None = None
    #: What the engine actually did: completed with findings, completed with
    #: no findings, partial, unsupported input, timed out, failed, skipped,
    #: unavailable or never started.
    outcome: str
    status: str
    started_at: str | None = None
    completed_at: str | None = None
    duration_ms: int | None = None
    #: Why the engine did not complete, when it did not. Empty when it did.
    reason: str | None = None
    errors: list[str] = Field(default_factory=list)
    skipped_reasons: list[str] = Field(default_factory=list)
    #: Pointer to the preserved raw report, never the raw report itself.
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = None
    raw_output_format: str | None = None
    raw_output_size_bytes: int | None = None
    findings_count: int = 0
    coverage: dict[str, float] = Field(default_factory=dict)


class ReportFindingEvidence(BaseModel):
    """One piece of evidence that supports a finding."""

    model_config = ConfigDict(frozen=True)

    type: str
    identifier: str
    location: str | None = None
    description: str | None = None
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = None
    #: Small, safe excerpts only. Large payloads stay in the artifact store.
    data: dict[str, Any] = Field(default_factory=dict)


class ReportFinding(BaseModel):
    """One normalized security observation, as reported."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    #: How well the evidence supports the observation, not how likely the
    #: behavior is malicious.
    evidence_strength: str
    #: observed, inferred, heuristic or ai_interpretation. Never presented
    #: as an observation when it is an interpretation.
    evidence_classification: str
    confidence: float | None = None
    engine: str
    engine_version: str
    rule_version: str | None = None
    rule_title: str | None = None
    description: str | None = None
    remediation: str | None = None
    source_artifact_sha256: str
    #: Where in the artifact the observation was made. Absent (not zero)
    #: when the engine did not report one.
    source_location: dict[str, Any] | None = None
    evidence: list[ReportFindingEvidence] = Field(default_factory=list)
    observed_at: str
    provenance: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    triage_status: str = "unreviewed"
    #: Links to the preserved raw outputs and normalized records.
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = None


class ReportCoverageModule(BaseModel):
    """One intended module and what it actually did."""

    model_config = ConfigDict(frozen=True)

    module: str
    state: str
    outcome: str
    explanation: str
    engine_version: str | None = None
    ruleset_version: str | None = None
    config_digest: str | None = None
    coverage: dict[str, float] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    skipped_reasons: list[str] = Field(default_factory=list)
    findings_count: int = 0
    duration_ms: int | None = None
    engine_run_id: str | None = None


class ReportCoverage(BaseModel):
    """The coverage matrix: which modules were intended and what each did."""

    model_config = ConfigDict(frozen=True)

    schema_version: str
    intended_module_count: int
    succeeded_count: int
    partial_count: int
    failed_count: int
    skipped_count: int
    not_applicable_count: int
    not_started_count: int
    completed_module_percent: float
    modules: list[ReportCoverageModule]
    gaps: list[dict[str, Any]] = Field(default_factory=list)
    covered_regions: dict[str, float] = Field(default_factory=dict)
    not_integrated_engines: list[str] = Field(default_factory=list)
    state: str
    interpretation: str
    limitations: str
    warnings: list[str] = Field(default_factory=list)


class ReportOpacitySignal(BaseModel):
    """One reason behaviour could not be observed."""

    model_config = ConfigDict(frozen=True)

    dimension: str
    family: str
    description: str
    weight: float
    source_finding_ids: list[str] = Field(default_factory=list)


class ReportOpacity(BaseModel):
    """Analysis opacity: the two components kept apart."""

    model_config = ConfigDict(frozen=True)

    schema_version: str
    score: float
    concealment_score: float
    limit_score: float
    dimension_scores: dict[str, float] = Field(default_factory=dict)
    state: str
    signals: list[ReportOpacitySignal] = Field(default_factory=list)
    contributing_finding_ids: list[str] = Field(default_factory=list)
    contributing_engine_run_ids: list[str] = Field(default_factory=list)
    interpretation: str
    limitations: str
    warnings: list[str] = Field(default_factory=list)


class ReportTriageContribution(BaseModel):
    """One grouped finding's contribution to the priority."""

    model_config = ConfigDict(frozen=True)

    contribution_id: str
    group_id: str | None = None
    issue_key: str
    rule_id: str
    category: str
    engines: list[str] = Field(default_factory=list)
    supporting_finding_ids: list[str] = Field(default_factory=list)
    severity: str
    evidence_strength: str
    classification: str
    confidence: float | None = None
    raw_amount: float
    amount: float
    state: str
    exclusion_reason: str | None = None
    explanation: str
    evidence_references: list[str] = Field(default_factory=list)


class ReportTriageScore(BaseModel):
    """The triage priority: a ranking, never a probability."""

    model_config = ConfigDict(frozen=True)

    schema_version: str
    policy_name: str
    policy_version: str
    policy_digest: str
    service_version: str
    evidence_schema_version: str
    normalizer_version: str
    input_digest: str
    score: float
    band: str
    band_meaning: str
    interpretation: str
    limitations: str
    contribution_count: int
    included_count: int
    capped_count: int
    suppressed_count: int
    not_scored_count: int
    truncated_group_count: int
    applied_fallbacks: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    contributions: list[ReportTriageContribution] = Field(default_factory=list)


class ReportGraphNode(BaseModel):
    """One graph node, pointing at the record that owns its data."""

    model_config = ConfigDict(frozen=True)

    node_key: str
    node_type: str
    label: str
    artifact_id: str | None = None
    analysis_run_id: str | None = None
    engine_run_id: str | None = None
    finding_id: str | None = None
    indicator_type: str | None = None
    indicator_digest: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    evidence: list[dict[str, Any]] = Field(default_factory=list)


class ReportGraphEdge(BaseModel):
    """One typed relationship between two nodes."""

    model_config = ConfigDict(frozen=True)

    edge_key: str
    edge_type: str
    relationship_class: str
    match_method: str
    normalizer_version: str
    source_node_key: str
    target_node_key: str
    supporting_finding_ids: list[str] = Field(default_factory=list)
    supporting_artifact_sha256: list[str] = Field(default_factory=list)
    policy_id: str | None = None
    policy_rationale: str | None = None
    caveats: list[str] = Field(default_factory=list)


class ReportGraph(BaseModel):
    """Graph relationships when a graph snapshot exists for the case."""

    model_config = ConfigDict(frozen=True)

    schema_version: str
    normalizer_version: str
    node_count: int
    edge_count: int
    nodes: list[ReportGraphNode] = Field(default_factory=list)
    edges: list[ReportGraphEdge] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    #: Honest about what a graph edge does *not* establish.
    caveat: str = (
        "A graph edge states a relationship between two records. It never "
        "establishes causation, attribution or that a behavior is malicious."
    )


class ReportComparison(BaseModel):
    """One side-by-side comparison of two artifacts."""

    model_config = ConfigDict(frozen=True)

    comparison_schema_version: str
    configuration_digest: str
    outcome: str
    left_artifact_sha256: str
    right_artifact_sha256: str
    left_analysis_run_id: str | None = None
    right_analysis_run_id: str | None = None
    missing_sources: list[str] = Field(default_factory=list)
    comparison_result: dict[str, Any] = Field(default_factory=dict)
    caveat: str = (
        "A comparison states how two artifacts differ under one "
        "configuration. It is not a statement about which artifact is safe."
    )


class ReportTimelineEntry(BaseModel):
    """One timeline entry: measured vs inferred ordering distinguished."""

    model_config = ConfigDict(frozen=True)

    entry_id: str
    event_id: str | None = None
    event_type: str
    sequence_number: int | None = None
    timestamp: str | None = None
    timestamp_basis: str
    #: measured, inferred or correlated.
    time_quality: str
    monotonic_elapsed_seconds: float | None = None
    origin: str
    classification: str
    package_name: str | None = None
    source_artifact_id: str | None = None
    source_artifact_sha256: str | None = None
    limitations: list[str] = Field(default_factory=list)


class ReportTimeline(BaseModel):
    """Timeline context distinguishing measured from inferred ordering."""

    model_config = ConfigDict(frozen=True)

    schema_version: str
    ordering_rule: str
    entries: list[ReportTimelineEntry] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)


class ReportArtifact(BaseModel):
    """The analyzed artifact, identified by digest, never by raw content."""

    model_config = ConfigDict(frozen=True)

    artifact_id: str
    object_id: str | None = None
    original_filename: str
    sha256: str
    size_bytes: int
    mime_type: str | None = None
    source: str
    status: str
    acquired_at: str
    acquired_by: str
    parent_object_id: str | None = None
    transform: str | None = None


class ReportCase(BaseModel):
    """The case the report belongs to, scoped to the authorized principal."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    name: str
    created_at: str
    created_by: str
    retention_policy: str | None = None
    legal_hold: bool = False


class Report(BaseModel):
    """One versioned, digest-addressed report.

    The ``digest`` is computed over the canonical serialization of the
    payload *excluding* the export metadata (export_id, export_at), so that
    a regenerated report over the same data has the same digest.
    """

    model_config = ConfigDict(frozen=True)

    # ── Identity ──────────────────────────────────────────────────────
    schema_version: str = REPORT_SCHEMA_VERSION
    report_id: str = Field(default_factory=lambda: uuid4().hex)
    case: ReportCase
    analysis_run_id: str
    artifact: ReportArtifact
    # ── Analysis configuration ────────────────────────────────────────
    configuration_digest: str
    engine_versions: dict[str, str] = Field(default_factory=dict)
    ruleset_versions: dict[str, str] = Field(default_factory=dict)
    config_digests: dict[str, str] = Field(default_factory=dict)
    # ── Engine executions ─────────────────────────────────────────────
    engine_runs: list[ReportEngineRun] = Field(default_factory=list)
    # ── Findings ──────────────────────────────────────────────────────
    findings: list[ReportFinding] = Field(default_factory=list)
    # ── The three separate outputs ────────────────────────────────────
    triage_score: ReportTriageScore | None = None
    opacity: ReportOpacity | None = None
    coverage: ReportCoverage | None = None
    # ── Derived relationships ─────────────────────────────────────────
    graph: ReportGraph | None = None
    comparison: ReportComparison | None = None
    timeline: ReportTimeline | None = None
    # ── Creation metadata ─────────────────────────────────────────────
    created_at: str
    created_by: str
    # ── Integrity ─────────────────────────────────────────────────────
    #: SHA-256 over the canonical *content* serialization: everything in
    #: the report except generation and export metadata. A changed finding,
    #: score, coverage gap or engine outcome changes it.
    digest: str = ""
    #: What the digest covers and what it does not (it is byte-level
    #: integrity, not a proof of acquisition authenticity).
    digest_semantics: str = (
        "sha256 over the canonical serialization of the report content. "
        "Generation metadata (report_id, created_at, created_by) and export "
        "metadata (export_id, export_at) are excluded, so regenerating a "
        "report over unchanged evidence yields the same digest. It detects "
        "changed or truncated report content. It does not prove that an "
        "observation is true, that an artifact was acquired intact, or that "
        "a chain of custody exists."
    )
    # ── Export metadata (not part of the canonical digest) ────────────
    export_id: str | None = None
    export_at: str | None = None


#: Fields that describe *when and by whom* a report was produced or
#: exported, rather than what it says. They are outside the content digest.
NON_CONTENT_FIELDS = frozenset(
    {
        "digest",
        "report_id",
        "created_at",
        "created_by",
        "export_id",
        "export_at",
    }
)


def canonical_payload(report: Report) -> dict[str, Any]:
    """The canonical content serialization of a report.

    Generation and export metadata are excluded so that regeneration over
    the same saved evidence produces the same payload and the same digest.
    The saved report keeps the full payload (see :func:`report_payload`) so
    that its bytes are reproducible and verifiable.
    """
    model = report.model_dump(mode="json", exclude=set(NON_CONTENT_FIELDS))
    return cast(dict[str, Any], _order(model))


def report_payload(report: Report) -> dict[str, Any]:
    """The full, ordered payload of a saved report, generation metadata included.

    This is what the database stores and what an evidence package embeds.
    It is deterministic for a given report object; the content digest is
    computed over :func:`canonical_payload`.
    """
    return cast(dict[str, Any], _order(report.model_dump(mode="json")))


def _order(node: Any) -> Any:
    """Recursively order collections for deterministic serialization."""
    if isinstance(node, dict):
        return {key: _order(value) for key, value in sorted(node.items())}
    if isinstance(node, list):
        return [_order(item) for item in node]
    return node


def report_digest(report: Report) -> str:
    """The canonical content digest of a report.

    Computed over the ordered content serialization (:func:`canonical_payload`),
    so the digest is not self-referential, a report whose digest field has
    been filled in hashes to the same value as one whose digest field is
    still empty, and a regenerated report over the same saved evidence
    yields the same digest regardless of when or by whom it was produced.
    """
    import hashlib

    payload = canonical_payload(report)
    material = _canonical_text(payload)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _canonical_text(payload: Any) -> str:
    import json

    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def new_report_id() -> str:
    """A fresh report identifier."""
    return uuid4().hex


__all__ = [
    "REPORT_SCHEMA_VERSION",
    "REPORT_DIGEST_ALGORITHM",
    "Report",
    "ReportCase",
    "ReportArtifact",
    "ReportEngineRun",
    "ReportFinding",
    "ReportFindingEvidence",
    "ReportCoverage",
    "ReportCoverageModule",
    "ReportOpacity",
    "ReportOpacitySignal",
    "ReportTriageScore",
    "ReportTriageContribution",
    "ReportGraph",
    "ReportGraphNode",
    "ReportGraphEdge",
    "ReportComparison",
    "ReportTimeline",
    "ReportTimelineEntry",
    "NON_CONTENT_FIELDS",
    "canonical_payload",
    "report_payload",
    "report_digest",
    "new_report_id",
]
