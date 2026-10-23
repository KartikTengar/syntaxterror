"""The versioned DroidTrace evidence contract.

This package is the single source of truth for the normalized evidence
contract. It is **generated** into the backend and the worker (see
``scripts/generate_evidence_contract.py``); the copies must never be edited
by hand, and a test in each component asserts that they are in sync with this
source.

The contract is versioned independently of the code:

``EVIDENCE_CONTRACT_VERSION``
    The version of the *shape* of a normalized finding. A MAJOR change is a
    breaking change and requires a migration; a MINOR change only adds
    optional fields.

``NORMALIZER_VERSION``
    The version of the *mapping* from a raw engine report to normalized
    findings. A new normalizer version produces a new normalized
    representation; it never overwrites the previous one.

The two versions are deliberately separate: a contract can grow a field
without changing any mapping, and a mapping can be corrected without
changing the shape of a finding.
"""

from __future__ import annotations

from droidtrace_evidence.capabilities import (
    PLANNED_ENGINES,
    AdapterCapabilities,
    InvocationSpec,
    OutputLimits,
    ResourceLimitsSpec,
    RulesetSpec,
)
from droidtrace_evidence.coverage import (
    COVERAGE_SCHEMA_VERSION,
    CoverageGap,
    CoverageModule,
    CoverageResult,
    CoverageState,
    ModuleRecord,
    ModuleState,
    compute_coverage,
)
from droidtrace_evidence.fingerprint import (
    FingerprintInput,
    compute_fingerprint,
    group_key,
    normalize_rule_id,
)
from droidtrace_evidence.grouping import group_findings
from droidtrace_evidence.indicators import (
    INDICATOR_NORMALIZER_VERSION,
    Indicator,
    IndicatorType,
    NormalizationMethod,
    indicator_digest,
    normalize_certificate_fingerprint,
    normalize_file_path,
    normalize_hash,
    normalize_host,
    normalize_ip,
    normalize_library_coordinate,
    normalize_package_id,
    normalize_rule_identity,
    normalize_subdomain,
    normalize_url,
    normalize_vulnerability_reference,
)
from droidtrace_evidence.models import (
    ArtifactReference,
    EngineRunRecord,
    EvidenceClassification,
    EvidenceRef,
    EvidenceStrength,
    EvidenceType,
    Finding,
    FindingGroup,
    FindingGroupMember,
    GroupKind,
    NormalizedSeverity,
    ProvenanceRef,
    SourceLocation,
    SourceLocationType,
    TriageStatus,
)
from droidtrace_evidence.opacity import (
    CONCEALMENT_RULES,
    DIMENSION_FAMILY,
    DIMENSION_WEIGHT,
    OPACITY_MAXIMUM,
    OPACITY_SCHEMA_VERSION,
    OpacityDimension,
    OpacityFamily,
    OpacityResult,
    OpacitySignal,
    compute_opacity,
    concealment_dimension,
)
from droidtrace_evidence.scoring import (
    CALCULATION_PRECISION,
    ContributionState,
    ExclusionReason,
    ScoreableFinding,
    ScoreableGroup,
    ScoreContribution,
    ScoreResult,
    compute_triage_score,
)
from droidtrace_evidence.scoring_policy import (
    SCORING_POLICY_SCHEMA_VERSION,
    SCORING_SERVICE_VERSION,
    TRIAGE_SCORE_MAXIMUM,
    TRIAGE_SCORE_MINIMUM,
    CapsPolicy,
    ConfidencePolicy,
    CorroborationPolicy,
    EvidenceRequirements,
    EvidenceStrengthFactors,
    PolicyError,
    PriorityBand,
    ScoringPolicy,
    SeverityWeights,
    SuppressionRule,
    canonical_policy_document,
    load_scoring_policy,
    load_scoring_policy_json,
    scoring_configuration_digest,
)
from droidtrace_evidence.version import (
    EVIDENCE_CONTRACT_VERSION,
    NORMALIZER_VERSION,
    RAW_REPORT_FORMATS,
    SUPPORTED_NORMALIZER_VERSIONS,
)

__all__ = [
    "AdapterCapabilities",
    "ArtifactReference",
    "CALCULATION_PRECISION",
    "CONCEALMENT_RULES",
    "COVERAGE_SCHEMA_VERSION",
    "CapsPolicy",
    "ConfidencePolicy",
    "ContributionState",
    "CorroborationPolicy",
    "CoverageGap",
    "CoverageModule",
    "CoverageResult",
    "CoverageState",
    "DIMENSION_FAMILY",
    "DIMENSION_WEIGHT",
    "EvidenceRequirements",
    "EvidenceStrengthFactors",
    "EVIDENCE_CONTRACT_VERSION",
    "EngineRunRecord",
    "EvidenceClassification",
    "EvidenceRef",
    "EvidenceStrength",
    "EvidenceType",
    "ExclusionReason",
    "Finding",
    "FindingGroup",
    "FindingGroupMember",
    "FingerprintInput",
    "INDICATOR_NORMALIZER_VERSION",
    "GroupKind",
    "Indicator",
    "IndicatorType",
    "ModuleRecord",
    "ModuleState",
    "OPACITY_MAXIMUM",
    "PLANNED_ENGINES",
    "OPACITY_SCHEMA_VERSION",
    "OpacityDimension",
    "OpacityFamily",
    "OpacityResult",
    "OpacitySignal",
    "PolicyError",
    "InvocationSpec",
    "NORMALIZER_VERSION",
    "NormalizationMethod",
    "NormalizedSeverity",
    "OutputLimits",
    "PriorityBand",
    "ProvenanceRef",
    "RAW_REPORT_FORMATS",
    "ResourceLimitsSpec",
    "RulesetSpec",
    "SCORING_POLICY_SCHEMA_VERSION",
    "SCORING_SERVICE_VERSION",
    "ScoreContribution",
    "ScoreResult",
    "ScoreableFinding",
    "ScoreableGroup",
    "ScoringPolicy",
    "SeverityWeights",
    "SuppressionRule",
    "SUPPORTED_NORMALIZER_VERSIONS",
    "SourceLocation",
    "SourceLocationType",
    "TRIAGE_SCORE_MAXIMUM",
    "TRIAGE_SCORE_MINIMUM",
    "TriageStatus",
    "canonical_policy_document",
    "compute_coverage",
    "compute_fingerprint",
    "compute_opacity",
    "compute_triage_score",
    "concealment_dimension",
    "group_findings",
    "load_scoring_policy",
    "load_scoring_policy_json",
    "indicator_digest",
    "normalize_certificate_fingerprint",
    "normalize_file_path",
    "normalize_hash",
    "normalize_host",
    "normalize_ip",
    "normalize_library_coordinate",
    "normalize_package_id",
    "normalize_rule_identity",
    "normalize_subdomain",
    "normalize_url",
    "normalize_vulnerability_reference",
    "group_key",
    "normalize_rule_id",
    "scoring_configuration_digest",
]
