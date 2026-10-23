"""The APK comparison service (Phase 09 Slice E).

Two artifacts or analysis runs are compared from records that are already
persisted. The comparison never re-runs an engine, never re-reads an artifact's
bytes and never re-derives a finding: it reads what the analysis actually
stored and reports what it found, including what it could not find.

Three rules govern the delta model:

1. **A missing source is not a negative result.** An engine that never ran
   produces ``not_analyzed``; a source record that does not exist produces
   ``unknown``. Neither is ever rendered as "absent" or "clean".
2. **The configuration and the source state are part of the identity.** A
   comparison is stored per (left artifact, right artifact, schema version,
   configuration digest, source-state digest), so re-running under a changed
   normalizer or after a fresh analysis writes a new row and never edits a
   previous conclusion.
3. **The comparison is reproducible.** The same records and the same
   configuration produce the same semantic content; only explicitly documented
   creation metadata is allowed to vary.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from uuid import UUID

from droidtrace_evidence.graph_policy import annotate_indicator
from droidtrace_evidence.indicators import (
    INDICATOR_NORMALIZER_VERSION,
    Indicator,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.db.models import (
    AnalysisRun,
    ApkComparison,
    Artifact,
    EngineRun,
    Finding,
    OpacityResult,
    TriageScore,
)
from droidtrace.services.graph_service import (
    EvidenceLocation,
    extract_indicators,
    library_indicators_from_finding,
    vulnerability_indicators_from_finding,
)

#: The version of the comparison schema.
COMPARISON_SCHEMA_VERSION = "1.0"

#: The normalizer version the comparison's indicators are tied to.
COMPARISON_NORMALIZER_VERSION = INDICATOR_NORMALIZER_VERSION

#: The configuration version, including which categories are compared.
COMPARISON_CONFIGURATION_VERSION = "1.0"

#: The engines whose records describe the manifest of an application.
_MANIFEST_ENGINES = ("androguard", "droidtrace-static")

#: The engine whose records describe the signing certificate.
_CERTIFICATE_ENGINES = ("certificates",)

#: The engine whose records describe the libraries and the advisories.
_SUPPLY_CHAIN_ENGINES = ("sca",)

#: The engines that contribute findings and indicators of every kind.
_EVIDENCE_ENGINES = (
    "androguard",
    "droidtrace-static",
    "quark",
    "apkid",
    "sca",
    "certificates",
    "dynamic-trace",
)


class ComparisonOutcome(str, Enum):
    """The outcome of a comparison.

    ``PARTIAL`` means the comparison ran but some source was missing; that is
    reported as partial rather than as a completed comparison that happened to
    find nothing.
    """

    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    MISSING_SOURCE = "missing_source"


class DifferenceState(str, Enum):
    """The state of one item in a comparison.

    The vocabulary the project already uses, so that a skipped engine is never
    conflated with an engine that succeeded and found nothing.
    """

    ADDED = "added"
    REMOVED = "removed"
    CHANGED = "changed"
    UNCHANGED = "unchanged"
    UNKNOWN = "unknown"
    NOT_ANALYZED = "not_analyzed"
    UNSUPPORTED = "unsupported"
    INCOMPLETE = "incomplete"
    FAILED = "failed"
    #: A source that exists but did not complete: an engine that failed, or a
    #: trace that was only partially recorded.
    PARTIAL = "partial"


@dataclass(frozen=True)
class ComparisonCategory:
    """One compared category and its items.

    ``coverage`` records what the comparison actually looked at: an empty
    category with full coverage is a real "no difference", and an empty
    category with no coverage is "we did not look".
    """

    name: str
    items: list[dict[str, Any]] = field(default_factory=list)
    coverage: str = "full"
    missing_sources: list[str] = field(default_factory=list)


@dataclass
class ComparisonResult:
    """The deterministic content of a comparison."""

    outcome: ComparisonOutcome
    categories: dict[str, ComparisonCategory] = field(default_factory=dict)
    missing_sources: list[str] = field(default_factory=list)
    manifest: dict[str, Any] = field(default_factory=dict)


def comparison_configuration_digest(configuration: dict[str, Any]) -> str:
    """The digest of a comparison configuration.

    The configuration is serialized canonically (sorted keys) so that two
    configurations that mean the same thing produce the same digest.
    """
    canonical = json.dumps(configuration, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{COMPARISON_CONFIGURATION_VERSION}|{canonical}".encode()).hexdigest()


def comparison_input_digest(left: _Side, right: _Side) -> str:
    """The digest of the source records a comparison was computed from.

    The content of a comparison depends on the findings that existed when it
    ran, so the source state is part of its identity. Without this, comparing
    the same two artifacts again after a fresh analysis would return the
    previous run's answer instead of comparing the new evidence.
    """
    parts = []
    for side in (left, right):
        parts.append(
            json.dumps(
                {
                    "artifact_id": str(side.artifact.id),
                    "artifact_sha256": side.artifact.sha256,
                    "analysis_run_id": (str(side.analysis_run.id) if side.analysis_run else None),
                    "engine_runs": sorted(
                        f"{run.engine}:{run.engine_version}:{run.ruleset_version}"
                        for run in side.engine_runs
                    ),
                    "findings": sorted(
                        f"{finding.finding_id}:{finding.rule_id}" for finding in side.findings
                    ),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


# ──────────────────────────────────────────────────────────────────────
# Loading the source records
# ──────────────────────────────────────────────────────────────────────


@dataclass
class _Side:
    """One side of a comparison: its artifact, runs, indicators and findings."""

    artifact: Artifact
    analysis_run: AnalysisRun | None
    engine_runs: list[EngineRun]
    findings: list[Finding]
    indicators: dict[str, Indicator] = field(default_factory=dict)
    indicator_locations: dict[str, EvidenceLocation] = field(default_factory=dict)
    finding_digests: dict[str, str] = field(default_factory=dict)
    #: The analysis runs of this artifact that this comparison did not use,
    #: because the comparison compares one run per side.
    other_analysis_runs: list[UUID] = field(default_factory=list)
    #: The triage score of this side's analysis run, when one has been
    #: computed. Phase 10 owns the score; the comparison only reads it.
    triage_score: TriageScore | None = None
    #: The analysis opacity of this side's analysis run, when one exists.
    opacity: OpacityResult | None = None


async def load_side(db: AsyncSession, *, artifact: Artifact) -> _Side:
    """Load one side of a comparison from persisted records.

    The side is one *analysis run*, not the artifact: an artifact that was
    analysed twice has two runs, and a comparison that reported the findings
    of both while naming only one of the runs would point a reader at a run
    that does not contain them. The newest run is the one that reflects the
    artifact's current state, so it is the one the comparison uses, and the
    side records the runs it did not use.
    """
    runs = await _load_analysis_runs(db, artifact_id=artifact.id)
    analysis = runs[-1] if runs else None
    engine_runs = (
        await _load_engine_runs(db, artifact_id=artifact.id, analysis_run_id=analysis.id)
        if analysis is not None
        else []
    )
    findings = (
        await _load_findings(db, artifact_id=artifact.id, analysis_run_id=analysis.id)
        if analysis is not None
        else []
    )

    side = _Side(
        artifact=artifact,
        analysis_run=analysis,
        engine_runs=engine_runs,
        findings=findings,
        other_analysis_runs=[run.id for run in runs[:-1]],
    )
    if analysis is not None:
        # The Phase 10 outputs of this side, when they have been computed.
        # A side without them is compared as "not computed", never as zero.
        side.triage_score = await _load_triage_score(db, analysis_run_id=analysis.id)
        side.opacity = await _load_opacity(db, analysis_run_id=analysis.id)
    for finding in findings:
        for indicator, location in _findings_indicators(finding):
            side.indicators.setdefault(indicator.digest, indicator)
            side.indicator_locations.setdefault(indicator.digest, location)
        side.finding_digests[finding.finding_id] = _finding_identity(finding)
    return side


async def _load_triage_score(db: AsyncSession, *, analysis_run_id: UUID) -> TriageScore | None:
    """The stored triage score of one analysis run, when there is one.

    The newest score is the one that reflects the run's current evidence. A
    run without a score has simply not been scored, which is not the same
    as having been scored as zero.
    """
    result = await db.execute(
        select(TriageScore)
        .where(TriageScore.analysis_run_id == analysis_run_id)
        .order_by(TriageScore.created_at.desc(), TriageScore.id.desc())
        .limit(1)
    )
    return result.scalars().first()


async def _load_opacity(db: AsyncSession, *, analysis_run_id: UUID) -> OpacityResult | None:
    """The stored analysis opacity of one analysis run, when there is one."""
    result = await db.execute(
        select(OpacityResult)
        .where(OpacityResult.analysis_run_id == analysis_run_id)
        .order_by(OpacityResult.created_at.desc(), OpacityResult.id.desc())
        .limit(1)
    )
    return result.scalars().first()


async def _load_analysis_runs(db: AsyncSession, *, artifact_id: UUID) -> list[AnalysisRun]:
    result = await db.execute(
        select(AnalysisRun)
        .where(AnalysisRun.artifact_id == artifact_id)
        .order_by(AnalysisRun.created_at, AnalysisRun.id)
    )
    return list(result.scalars().all())


async def _load_engine_runs(
    db: AsyncSession, *, artifact_id: UUID, analysis_run_id: UUID | None = None
) -> list[EngineRun]:
    stmt = select(EngineRun).where(EngineRun.artifact_id == artifact_id)
    if analysis_run_id is not None:
        stmt = stmt.where(EngineRun.analysis_run_id == analysis_run_id)
    result = await db.execute(stmt.order_by(EngineRun.engine, EngineRun.id))
    return list(result.scalars().all())


async def _load_findings(
    db: AsyncSession, *, artifact_id: UUID, analysis_run_id: UUID | None = None
) -> list[Finding]:
    stmt = select(Finding).where(Finding.artifact_id == artifact_id)
    if analysis_run_id is not None:
        stmt = stmt.where(Finding.analysis_run_id == analysis_run_id)
    result = await db.execute(stmt.order_by(Finding.finding_id))
    return list(result.scalars().all())


def _findings_indicators(finding: Finding) -> list[tuple[Indicator, EvidenceLocation]]:
    extracted = extract_indicators(finding)
    extracted += [
        (indicator, _location_for(finding, indicator))
        for indicator in library_indicators_from_finding(finding)
    ]
    extracted += [
        (indicator, _location_for(finding, indicator))
        for indicator in vulnerability_indicators_from_finding(finding)
    ]
    return extracted


def _location_for(finding: Finding, indicator: Indicator) -> EvidenceLocation:
    return EvidenceLocation(
        finding_id=finding.finding_id,
        engine_run_id=finding.engine_run_id,
        artifact_id=finding.artifact_id,
        artifact_sha256=finding.source_artifact_sha256,
        rule_id=finding.rule_id,
        engine=finding.engine,
        ruleset_version=finding.ruleset_version,
        evidence_identifier=indicator.original[:2048],
        original_value=indicator.original[:2048],
    )


def _finding_identity(finding: Finding) -> str:
    """The engine-independent identity of a finding.

    An engine namespace, a rule ID, a ruleset version and the issue the
    finding reports. Two findings with the same rule name under different
    namespaces or versions are different findings, and this is what keeps
    them apart. The issue key is part of the identity because one rule
    reports many observations — every permission of an application comes
    from the same rule — and a rule-only identity would collapse them into
    one and hide a difference between the two applications.
    """
    material = "|".join(
        (
            finding.engine,
            finding.rule_id,
            finding.ruleset_version or "",
            finding.normalizer_version,
            finding.issue_key or "",
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


# ──────────────────────────────────────────────────────────────────────
# The comparison
# ──────────────────────────────────────────────────────────────────────


def compare_sides(
    *,
    case_id: UUID,
    left: _Side,
    right: _Side,
    configuration: dict[str, Any] | None = None,
) -> ComparisonResult:
    """Compare two loaded sides and produce the deterministic delta model."""
    configuration = configuration or {}
    missing: list[str] = []
    categories: dict[str, ComparisonCategory] = {}

    # The configuration may narrow the comparison to a subset of the
    # categories. It is not inert: a configuration that names a category
    # restricts the comparison to it, and the categories it left out are
    # reported as not compared rather than silently dropped.
    wanted = _selected_categories(configuration)
    categories["artifact_identity"] = _compare_artifact_identity(left, right)
    categories["manifest_and_permissions"] = _compare_permissions(left, right)
    categories["components"] = _compare_components(left, right)
    categories["manifest_settings"] = _compare_manifest_settings(left, right)
    categories["certificates_and_signers"] = _compare_certificates(left, right)
    categories["libraries"] = _compare_libraries(left, right)
    categories["vulnerabilities"] = _compare_vulnerabilities(left, right)
    categories["indicators"] = _compare_indicators(left, right)
    categories["findings"] = _compare_findings(left, right)
    categories["analysis_coverage"] = _compare_analysis_coverage(left, right)
    # Dynamic evidence is its own category, so that a recorded runtime
    # observation can never be merged into the static indicator comparison.
    categories["dynamic_evidence"] = _dynamic_evidence_category(left, right)
    # The triage score is Phase 10's output. The comparison reads the
    # stored scores; it never computes one, and it never treats a missing
    # score as a score of zero.
    categories["scores"] = _score_category(left, right)

    if wanted is not None:
        categories = {name: category for name, category in categories.items() if name in wanted}

    for category in categories.values():
        missing.extend(category.missing_sources)

    outcome = ComparisonOutcome.PARTIAL if missing else ComparisonOutcome.SUCCEEDED
    return ComparisonResult(
        outcome=outcome,
        categories=categories,
        missing_sources=sorted(set(missing)),
        manifest={
            "comparison_schema_version": COMPARISON_SCHEMA_VERSION,
            "normalizer_version": COMPARISON_NORMALIZER_VERSION,
            "configuration_version": COMPARISON_CONFIGURATION_VERSION,
            "configuration_digest": comparison_configuration_digest(configuration),
            "input_digest": comparison_input_digest(left, right),
            "left": _side_manifest(left),
            "right": _side_manifest(right),
            "case_id": str(case_id),
        },
    )


#: Every category a comparison can produce.
COMPARISON_CATEGORIES = (
    "artifact_identity",
    "manifest_and_permissions",
    "components",
    "manifest_settings",
    "certificates_and_signers",
    "libraries",
    "vulnerabilities",
    "indicators",
    "findings",
    "analysis_coverage",
    "dynamic_evidence",
    "scores",
)


def _selected_categories(
    configuration: dict[str, Any],
) -> set[str] | None:
    """The categories a configuration asks for, when it asks for any.

    ``None`` means every category. The configuration is part of the
    comparison's identity, so a narrowed comparison is a different
    comparison and is stored as one.
    """
    requested = configuration.get("categories")
    if requested is None:
        return None
    if not isinstance(requested, list) or not all(isinstance(name, str) for name in requested):
        raise ValueError("the configuration's 'categories' must be a list of category names")
    unknown = sorted(set(requested) - set(COMPARISON_CATEGORIES))
    if unknown:
        raise ValueError(f"unknown comparison categories: {', '.join(unknown)}")
    return set(requested)


def _side_manifest(side: _Side) -> dict[str, Any]:
    """The reproducible identity of one side."""
    return {
        "artifact_id": str(side.artifact.id),
        "artifact_sha256": side.artifact.sha256,
        "size_bytes": side.artifact.size_bytes,
        "mime_type": side.artifact.mime_type,
        "source": side.artifact.source.value if side.artifact.source else None,
        "analysis_run_id": str(side.analysis_run.id) if side.analysis_run else None,
        "other_analysis_run_ids": [str(run) for run in side.other_analysis_runs],
        "engine_runs": [
            {
                "engine": run.engine,
                "engine_version": run.engine_version,
                "ruleset_version": run.ruleset_version,
                "status": run.status.value,
                "outcome": run.outcome.value,
            }
            for run in side.engine_runs
        ],
        "finding_count": len(side.findings),
    }


def _compare_artifact_identity(left: _Side, right: _Side) -> ComparisonCategory:
    """Artifact digests mean identical content, nothing more."""
    same = left.artifact.sha256 == right.artifact.sha256
    return ComparisonCategory(
        name="artifact_identity",
        items=[
            {
                "item": "sha256",
                "state": DifferenceState.UNCHANGED.value if same else DifferenceState.CHANGED.value,
                "left": left.artifact.sha256,
                "right": right.artifact.sha256,
                "meaning": (
                    "identical file content, subject to the hash algorithm's "
                    "collision resistance"
                    if same
                    else "the two files are not the same bytes"
                ),
            },
            {
                "item": "size_bytes",
                "state": DifferenceState.UNCHANGED.value
                if left.artifact.size_bytes == right.artifact.size_bytes
                else DifferenceState.CHANGED.value,
                "left": left.artifact.size_bytes,
                "right": right.artifact.size_bytes,
                "meaning": "the size of the stored artifact",
            },
        ],
        coverage="full",
    )


def _compare_permissions(left: _Side, right: _Side) -> ComparisonCategory:
    """The permissions each artifact's findings declare.

    A permission the analysis never saw is ``not_analyzed``, never ``removed``.
    """
    left_permissions = _permissions_of(left)
    right_permissions = _permissions_of(right)
    left_covers = _side_covers(left, _MANIFEST_ENGINES)
    right_covers = _side_covers(right, _MANIFEST_ENGINES)
    items = []
    for name in sorted(set(left_permissions) | set(right_permissions)):
        in_left = name in left_permissions
        in_right = name in right_permissions
        state = _difference_state(
            in_left=in_left,
            in_right=in_right,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        items.append({"item": name, "state": state, "left": in_left, "right": in_right})

    missing = _missing_engines(left, right, expected=_MANIFEST_ENGINES)
    return ComparisonCategory(
        name="manifest_and_permissions",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _permissions_of(side: _Side) -> set[str]:
    permissions: set[str] = set()
    for finding in side.findings:
        if not finding.rule_id.startswith("androguard.observation.permission"):
            continue
        for item in finding.evidence or []:
            if isinstance(item, dict) and item.get("identifier"):
                permissions.add(str(item["identifier"]))
    return permissions


def _compare_components(left: _Side, right: _Side) -> ComparisonCategory:
    """The components each artifact's manifest declares as exported.

    The comparison covers the components the analysis *saw*. An exported
    component is the only component kind the integrated manifest engine
    reports, so the category says which kind it covers rather than implying
    a complete component inventory.
    """
    left_components = _components_of(left)
    right_components = _components_of(right)
    left_covers = _side_covers(left, _MANIFEST_ENGINES)
    right_covers = _side_covers(right, _MANIFEST_ENGINES)
    items = []
    for name in sorted(set(left_components) | set(right_components)):
        in_left = name in left_components
        in_right = name in right_components
        state = _difference_state(
            in_left=in_left,
            in_right=in_right,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        items.append({"item": name, "state": state, "left": in_left, "right": in_right})

    missing = _missing_engines(left, right, expected=_MANIFEST_ENGINES)
    return ComparisonCategory(
        name="components",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _components_of(side: _Side) -> dict[str, str]:
    """The exported components of a side, mapped to their kind."""
    components: dict[str, str] = {}
    for finding in side.findings:
        if finding.rule_id != "androguard.observation.exported_component":
            continue
        for item in finding.evidence or []:
            if not isinstance(item, dict):
                continue
            name = item.get("identifier")
            if not name:
                continue
            raw_data = item.get("data")
            data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
            components[str(name)] = str(data.get("kind") or "unknown")
    return components


def _compare_manifest_settings(left: _Side, right: _Side) -> ComparisonCategory:
    """The manifest attributes the analysis observed on each side.

    The attributes compared are the ones the integrated manifest engine
    records: the package identifier, the version, the SDK levels and the
    application flags. An attribute that was never observed is ``unknown``,
    not "absent".
    """
    left_settings = _manifest_settings_of(left)
    right_settings = _manifest_settings_of(right)
    left_covers = _side_covers(left, _MANIFEST_ENGINES)
    right_covers = _side_covers(right, _MANIFEST_ENGINES)
    items = []
    for name in sorted(set(left_settings) | set(right_settings)):
        in_left = left_settings.get(name)
        in_right = right_settings.get(name)
        if in_left is None and in_right is None:
            state = DifferenceState.UNKNOWN.value
        elif in_left is None or in_right is None:
            # One side never observed the attribute. When that side was not
            # examined for it, the attribute is unknown rather than changed.
            state = (
                DifferenceState.NOT_ANALYZED.value
                if not (left_covers and right_covers)
                else DifferenceState.UNKNOWN.value
            )
        elif in_left == in_right:
            state = DifferenceState.UNCHANGED.value
        else:
            state = DifferenceState.CHANGED.value
        items.append(
            {
                "item": name,
                "state": state,
                "left": in_left,
                "right": in_right,
            }
        )

    missing = _missing_engines(left, right, expected=_MANIFEST_ENGINES)
    return ComparisonCategory(
        name="manifest_settings",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _manifest_settings_of(side: _Side) -> dict[str, str | None]:
    """The manifest attributes one side's findings record."""
    settings: dict[str, str | None] = {}
    for finding in side.findings:
        if finding.rule_id == "androguard.observation.manifest_metadata":
            for item in finding.evidence or []:
                if not isinstance(item, dict):
                    continue
                raw_data = item.get("data")
                data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
                for key in (
                    "package",
                    "version_code",
                    "version_name",
                    "min_sdk",
                    "target_sdk",
                    "max_sdk",
                ):
                    value = data.get(key)
                    settings[key] = None if value is None else str(value)
        elif finding.rule_id == "androguard.observation.application_flag":
            for item in finding.evidence or []:
                if not isinstance(item, dict):
                    continue
                name = item.get("identifier")
                if name:
                    settings[f"flag:{name}"] = "true"
    return settings


def _score_category(left: _Side, right: _Side) -> ComparisonCategory:
    """The triage scores of the two sides, and what their difference means.

    The score is a priority, not a probability, and a difference between
    two priorities is not a difference in risk: it says which artifact the
    supported evidence would be looked at first. The category says so, and
    it refuses to compare two scores that were computed under different
    policies, because their difference would be an artefact of the policy
    change rather than of the artifacts.
    """
    left_score = left.triage_score
    right_score = right.triage_score

    if left_score is None and right_score is None:
        return ComparisonCategory(
            name="scores",
            items=[
                {
                    "item": "triage_score",
                    "state": DifferenceState.NOT_ANALYZED.value,
                    "left": None,
                    "right": None,
                    "meaning": (
                        "no triage score has been computed for either artifact. The "
                        "comparison does not invent one, and an absent score is not "
                        "a score of zero"
                    ),
                }
            ],
            coverage="none",
        )

    if left_score is None or right_score is None:
        present = "left" if left_score is not None else "right"
        return ComparisonCategory(
            name="scores",
            items=[
                {
                    "item": "triage_score",
                    "state": DifferenceState.INCOMPLETE.value,
                    "left": _score_value(left_score),
                    "right": _score_value(right_score),
                    "meaning": (
                        f"a triage score exists for the {present} artifact only, so the "
                        "two cannot be compared. A missing score is not a score of zero"
                    ),
                }
            ],
            coverage="partial",
            missing_sources=["triage_score"] if left_score is None else ["triage_score"],
        )

    if left_score.policy_digest != right_score.policy_digest:
        return ComparisonCategory(
            name="scores",
            items=[
                {
                    "item": "triage_score",
                    "state": DifferenceState.UNSUPPORTED.value,
                    "left": _score_value(left_score),
                    "right": _score_value(right_score),
                    "meaning": (
                        "the two scores were computed under different policies "
                        f"({left_score.policy_name} {left_score.policy_version} against "
                        f"{right_score.policy_name} {right_score.policy_version}), so their "
                        "difference is a difference between policies and not between the "
                        "artifacts"
                    ),
                }
            ],
            coverage="partial",
            missing_sources=["comparable_triage_score"],
        )

    state = (
        DifferenceState.UNCHANGED.value
        if left_score.score == right_score.score
        else DifferenceState.CHANGED.value
    )
    return ComparisonCategory(
        name="scores",
        items=[
            {
                "item": "triage_score",
                "state": state,
                "left": _score_value(left_score),
                "right": _score_value(right_score),
                "meaning": (
                    "the triage priority of the two artifacts under one policy. It "
                    "ranks which artifact the supported evidence would be reviewed "
                    "first; it is not a probability of malware and the difference is "
                    "not a difference in risk"
                ),
            },
            {
                "item": "triage_band",
                "state": (
                    DifferenceState.UNCHANGED.value
                    if left_score.band == right_score.band
                    else DifferenceState.CHANGED.value
                ),
                "left": left_score.band,
                "right": right_score.band,
                "meaning": (
                    "the operational band each priority falls in. The bands rank "
                    "attention, not malice"
                ),
            },
        ],
        coverage="full",
    )


def _score_value(score: TriageScore | None) -> dict[str, Any] | None:
    """The comparable part of a score, without its explanation."""
    if score is None:
        return None
    return {
        "score": score.score,
        "band": score.band,
        "policy_name": score.policy_name,
        "policy_version": score.policy_version,
        "policy_digest": score.policy_digest,
    }


def _compare_certificates(left: _Side, right: _Side) -> ComparisonCategory:
    """Certificate fingerprints, with signer verification kept distinct.

    A changed certificate is a *comparison result*, not evidence of tampering:
    legitimate signing rotation is possible, and an unknown lineage stays
    unknown.
    """
    left_certs = _certificates_of(left)
    right_certs = _certificates_of(right)
    left_covers = _side_covers(left, _CERTIFICATE_ENGINES)
    right_covers = _side_covers(right, _CERTIFICATE_ENGINES)
    items = []
    for digest in sorted(set(left_certs) | set(right_certs)):
        in_left = digest in left_certs
        in_right = digest in right_certs
        state = _difference_state(
            in_left=in_left,
            in_right=in_right,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        items.append(
            {
                "item": digest,
                "state": state,
                "left": in_left,
                "right": in_right,
                "meaning": (
                    "the same signing certificate; a changed signing certificate "
                    "is a comparison result and does not by itself establish "
                    "tampering — legitimate rotation is possible, and a missing "
                    "historical signer remains unknown"
                ),
            }
        )
    missing = _missing_engines(left, right, expected=_CERTIFICATE_ENGINES)
    return ComparisonCategory(
        name="certificates_and_signers",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _certificates_of(side: _Side) -> set[str]:
    digests: set[str] = set()
    for finding in side.findings:
        for indicator, _ in _findings_indicators(finding):
            if (
                indicator.indicator_type.value
                in {
                    "certificate_fingerprint",
                    "public_key_fingerprint",
                }
                and indicator.valid
            ):
                digests.add(indicator.canonical)
    return digests


def _compare_libraries(left: _Side, right: _Side) -> ComparisonCategory:
    """Library coordinates, keeping an unknown version an unknown version."""
    left_libs = _libraries_of(left)
    right_libs = _libraries_of(right)
    left_covers = _side_covers(left, _SUPPLY_CHAIN_ENGINES)
    right_covers = _side_covers(right, _SUPPLY_CHAIN_ENGINES)
    items = []
    for digest in sorted(set(left_libs) | set(right_libs)):
        left_indicator = left_libs.get(digest)
        right_indicator = right_libs.get(digest)
        state = _difference_state(
            in_left=left_indicator is not None,
            in_right=right_indicator is not None,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        reference = right_indicator or left_indicator
        if reference is None:
            # The digest is in one of the two sets, so one of the two sides
            # has it. The guard is here so that the type is narrowed, not
            # because the case is expected.
            continue
        entry = {
            "item": reference.canonical,
            "state": state,
            "canonical": reference.canonical,
            "version_state": reference.attributes.get("version_state"),
        }
        policy = annotate_indicator("library_coordinate", reference.canonical)
        if policy is not None:
            entry["policy_id"] = policy.entry.policy_id
            entry["policy_note"] = (
                "a shared library is a common development choice and is not "
                "evidence of common behaviour"
            )
        items.append(entry)

    missing = _missing_engines(left, right, expected=_SUPPLY_CHAIN_ENGINES)
    return ComparisonCategory(
        name="libraries",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _libraries_of(side: _Side) -> dict[str, Indicator]:
    found: dict[str, Indicator] = {}
    for finding in side.findings:
        for indicator in library_indicators_from_finding(finding):
            if indicator.valid:
                found.setdefault(indicator.digest, indicator)
    return found


def _compare_vulnerabilities(left: _Side, right: _Side) -> ComparisonCategory:
    """Advisory references with the snapshot they were matched under."""
    left_refs = _vulnerabilities_of(left)
    right_refs = _vulnerabilities_of(right)
    left_covers = _side_covers(left, _SUPPLY_CHAIN_ENGINES)
    right_covers = _side_covers(right, _SUPPLY_CHAIN_ENGINES)
    items = []
    for digest in sorted(set(left_refs) | set(right_refs)):
        left_indicator = left_refs.get(digest)
        right_indicator = right_refs.get(digest)
        reference = right_indicator or left_indicator
        if reference is None:
            # The digest is in one of the two sets, so one of the two sides
            # has it. The guard is here so that the type is narrowed, not
            # because the case is expected.
            continue
        state = _difference_state(
            in_left=left_indicator is not None,
            in_right=right_indicator is not None,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        items.append(
            {
                "item": reference.canonical,
                "state": state,
                "snapshot_id": reference.attributes.get("snapshot_id"),
                "meaning": (
                    "the same advisory reference matched under the recorded "
                    "snapshot; a changed advisory snapshot can change this match "
                    "without any software change"
                ),
            }
        )
    missing = _missing_engines(left, right, expected=_SUPPLY_CHAIN_ENGINES)
    return ComparisonCategory(
        name="vulnerabilities",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _vulnerabilities_of(side: _Side) -> dict[str, Indicator]:
    found: dict[str, Indicator] = {}
    for finding in side.findings:
        for indicator in vulnerability_indicators_from_finding(finding):
            if indicator.valid:
                found.setdefault(indicator.digest, indicator)
    return found


_NETWORK_TYPES = {
    "domain",
    "subdomain",
    "ipv4",
    "ipv6",
    "url",
    "package_id",
    "certificate_fingerprint",
    "public_key_fingerprint",
}


def _compare_indicators(left: _Side, right: _Side) -> ComparisonCategory:
    """Normalized indicators, each with its origin and its policy state.

    An indicator shared by both sides keeps its provenance: a static string and
    a recorded runtime event are different evidence, and the comparison says so
    rather than merging them.
    """
    left_covers = _side_covers(left, _EVIDENCE_ENGINES)
    right_covers = _side_covers(right, _EVIDENCE_ENGINES)
    items = []
    for digest in sorted(set(left.indicators) | set(right.indicators)):
        left_indicator = left.indicators.get(digest)
        right_indicator = right.indicators.get(digest)
        reference = right_indicator or left_indicator
        if reference is None:
            # The digest is in one of the two sets, so one of the two sides
            # has it. The guard is here so that the type is narrowed, not
            # because the case is expected.
            continue
        state = _difference_state(
            in_left=left_indicator is not None,
            in_right=right_indicator is not None,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        entry: dict[str, Any] = {
            "item": reference.canonical,
            "indicator_type": reference.indicator_type.value,
            "state": state,
            "normalization_method": reference.normalization_method.value,
        }
        for label, side in (("left", left), ("right", right)):
            if digest in side.indicators:
                location = side.indicator_locations.get(digest)
                entry[label] = {
                    "original": side.indicators[digest].original,
                    "origin": _origin_of(side.indicators[digest]),
                    "finding_id": location.finding_id if location else None,
                    "rule_id": location.rule_id if location else None,
                }
        policy = annotate_indicator(reference.indicator_type.value, reference.canonical)
        if policy is not None:
            entry["policy_id"] = policy.entry.policy_id
            entry["policy_note"] = (
                "annotated as widely shared by local policy; the annotation "
                "asserts nothing about either application"
            )
        items.append(entry)

    missing = _missing_engines(left, right, expected=())
    return ComparisonCategory(
        name="indicators",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _origin_of(indicator: Indicator) -> str:
    """Where an indicator came from, in the contract's vocabulary.

    A runtime observation and a static string are different evidence even when
    their canonical values are equal, and this is what keeps them apart.
    """
    if indicator.indicator_type.value in {"ipv4", "ipv6", "domain", "url"}:
        attributes = indicator.attributes
        if attributes.get("origin") == "runtime":
            return "dynamic"
    return "static"


def _compare_findings(left: _Side, right: _Side) -> ComparisonCategory:
    """Findings by their engine-independent identity.

    The identity of a finding includes the observation it reports, not only
    the rule that reported it. Every permission of an application is reported
    under one rule, so a rule-only identity would collapse them into a
    single item and hide a permission that was added or removed.
    """
    left_by_identity: dict[str, Finding] = {}
    for finding in left.findings:
        left_by_identity.setdefault(_finding_identity(finding), finding)
    right_by_identity: dict[str, Finding] = {}
    for finding in right.findings:
        right_by_identity.setdefault(_finding_identity(finding), finding)

    left_covers = _side_covers(left, _EVIDENCE_ENGINES)
    right_covers = _side_covers(right, _EVIDENCE_ENGINES)

    items = []
    for identity in sorted(set(left_by_identity) | set(right_by_identity)):
        left_finding = left_by_identity.get(identity)
        right_finding = right_by_identity.get(identity)
        state = _difference_state(
            in_left=left_finding is not None,
            in_right=right_finding is not None,
            left_covers=left_covers,
            right_covers=right_covers,
        )
        reference = right_finding or left_finding
        if reference is None:
            continue
        items.append(
            {
                "item": f"{reference.engine}:{reference.rule_id}:{reference.issue_key}",
                "state": state,
                "rule_id": reference.rule_id,
                "engine": reference.engine,
                "issue_key": reference.issue_key,
                "ruleset_version": reference.ruleset_version,
                "severity": reference.severity,
                "evidence_classification": reference.evidence_classification,
                "left_finding_id": left_finding.finding_id if left_finding else None,
                "right_finding_id": right_finding.finding_id if right_finding else None,
            }
        )
    missing = _missing_engines(left, right, expected=())
    return ComparisonCategory(
        name="findings",
        items=items,
        coverage="full" if not missing else "partial",
        missing_sources=missing,
    )


def _compare_analysis_coverage(left: _Side, right: _Side) -> ComparisonCategory:
    """Which engines ran on each side, and what each actually did.

    A skipped engine and an engine that ran and found nothing are different
    outcomes, and the comparison keeps them different.
    """
    left_runs = {run.engine: run for run in left.engine_runs}
    right_runs = {run.engine: run for run in right.engine_runs}
    items = []
    for engine in sorted(set(left_runs) | set(right_runs)):
        left_run = left_runs.get(engine)
        right_run = right_runs.get(engine)
        items.append(
            {
                "item": engine,
                "state": _coverage_state(left_run, right_run),
                "left": _run_state(left_run),
                "right": _run_state(right_run),
                "meaning": (
                    "an engine that never ran is not an engine that ran and found " "nothing"
                ),
            }
        )
    return ComparisonCategory(name="analysis_coverage", items=items, coverage="full")


def _coverage_state(left_run: EngineRun | None, right_run: EngineRun | None) -> str:
    """How one engine's coverage compares between the two sides.

    The state names the coverage, not a verdict: an engine that ran on one
    side and not on the other is a difference in the analysis, not in the
    software.
    """
    left_ok = left_run is not None and left_run.outcome.value.startswith("succeeded")
    right_ok = right_run is not None and right_run.outcome.value.startswith("succeeded")
    if left_ok and right_ok:
        return DifferenceState.UNCHANGED.value
    if left_ok or right_ok:
        return DifferenceState.NOT_ANALYZED.value
    if left_run is None and right_run is None:
        return DifferenceState.NOT_ANALYZED.value
    return DifferenceState.FAILED.value


def _run_state(run: EngineRun | None) -> dict[str, Any] | None:
    if run is None:
        return None
    return {
        "status": run.status.value,
        "outcome": run.outcome.value,
        "coverage": run.coverage,
    }


def _missing_engines(
    left: _Side,
    right: _Side,
    *,
    expected: tuple[str, ...],
    left_name: str = "left",
    right_name: str = "right",
) -> list[str]:
    """The expected engines that did not run, and on which side.

    The side matters. An engine that never ran at all is reported by its
    name; an engine that ran on one side and not on the other is reported
    with the side that lacks it, because a difference between the two sides
    is not a difference in the software when one of them was never
    examined.
    """
    left_states = _engine_states(left)
    right_states = _engine_states(right)
    missing: list[str] = []
    for engine in expected:
        left_ok = left_states.get(engine) == "succeeded"
        right_ok = right_states.get(engine) == "succeeded"
        if not left_ok and not right_ok:
            missing.append(engine)
        elif not left_ok:
            missing.append(f"{engine}:not_analyzed:{left_name}")
        elif not right_ok:
            missing.append(f"{engine}:not_analyzed:{right_name}")
    return missing


def _engine_states(side: _Side) -> dict[str, str]:
    """The state of every engine that ran on one side."""
    states: dict[str, str] = {}
    for run in side.engine_runs:
        if run.outcome.value.startswith("succeeded"):
            states[run.engine] = "succeeded"
        elif states.get(run.engine) != "succeeded":
            states[run.engine] = "failed" if run.outcome.value == "failed" else "incomplete"
    return states


def _side_covers(side: _Side, producers: tuple[str, ...]) -> bool:
    """Whether one side's analysis could have found the records of a category.

    A side that was never analysed covers nothing: every difference that
    would involve it is *not analyzed*, never "added" or "removed". A side
    that was analysed covers a category when one of the engines that
    produces that category's records completed.
    """
    states = _engine_states(side)
    if not states:
        return False
    if not producers:
        # Any successful engine run covers the categories that every engine
        # contributes to, such as the findings and the indicators.
        return any(state == "succeeded" for state in states.values())
    return any(states.get(producer) == "succeeded" for producer in producers)


def _difference_state(
    *,
    in_left: bool,
    in_right: bool,
    left_covers: bool,
    right_covers: bool,
) -> str:
    """The state of one item, given what each side was actually examined for.

    The rule that matters: an item that one side has and the other does not
    is only "added" or "removed" when the side that lacks it was actually
    examined for it. Otherwise it is "not analyzed" — a gap in the
    evidence, never a statement about the software.
    """
    if in_left and in_right:
        return DifferenceState.UNCHANGED.value
    if in_right:
        if not left_covers:
            return DifferenceState.NOT_ANALYZED.value
        return DifferenceState.ADDED.value
    if in_left:
        if not right_covers:
            return DifferenceState.NOT_ANALYZED.value
        return DifferenceState.REMOVED.value
    return DifferenceState.UNKNOWN.value


# ──────────────────────────────────────────────────────────────────────
# The comparison
# ──────────────────────────────────────────────────────────────────────
# Dynamic evidence: reported, never invented
# ──────────────────────────────────────────────────────────────────────


def _dynamic_evidence_category(left: _Side, right: _Side) -> ComparisonCategory:
    """Whether trace data exists on each side, and what kind.

    A trace on one side and no trace on the other is *not* proof that behaviour
    was added or removed: the comparison reports the coverage state and marks
    the behaviour comparison unavailable.
    """
    items = []
    for label, side in (("left", left), ("right", right)):
        trace_runs = [run for run in side.engine_runs if run.engine == "dynamic-trace"]
        if not trace_runs:
            items.append(
                {
                    "item": f"{label}_dynamic_trace",
                    "state": DifferenceState.NOT_ANALYZED.value,
                    "meaning": (
                        "no trace record exists on this side; the absence of a "
                        "trace is not evidence that no behaviour occurred, and "
                        "no behaviour comparison is available"
                    ),
                }
            )
            continue
        for run in trace_runs:
            items.append(
                {
                    "item": f"{label}_dynamic_trace",
                    "state": _dynamic_state(run),
                    "outcome": run.outcome.value,
                    "report_object_id": run.raw_output_object_id or "",
                    "report_sha256": run.raw_output_sha256 or "",
                    "meaning": (
                        "a recorded trace; an imported or synthetic trace is not "
                        "an observation of the application on a real device, and "
                        "no live dynamic capture has been verified"
                    ),
                }
            )
    return ComparisonCategory(
        name="dynamic_evidence",
        items=items,
        coverage="partial",
        missing_sources=[] if items else ["dynamic_trace_records"],
    )


def _dynamic_state(run: EngineRun) -> str:
    if run.outcome.value.startswith("succeeded"):
        return DifferenceState.UNCHANGED.value
    if run.outcome.value in {"partial", "tool_unavailable", "unsupported_input"}:
        return DifferenceState.PARTIAL.value
    return DifferenceState.FAILED.value


# ──────────────────────────────────────────────────────────────────────
# Persisting a comparison
# ──────────────────────────────────────────────────────────────────────


async def save_comparison(
    db: AsyncSession,
    *,
    case_id: UUID,
    left: Artifact,
    right: Artifact,
    left_analysis_run_id: UUID | None,
    right_analysis_run_id: UUID | None,
    result: ComparisonResult,
    created_by: str,
) -> tuple[ApkComparison, bool]:
    """Store a comparison as immutable derived content.

    Returns the row and whether it was newly created. An identical comparison
    (same pair, same schema version, same configuration digest) is returned as
    it stands rather than rewritten, so a re-run never edits a previous
    conclusion.
    """
    digest = result.manifest["configuration_digest"]
    input_digest = result.manifest["input_digest"]
    existing = await _find_comparison(
        db,
        case_id=case_id,
        left_artifact_id=left.id,
        right_artifact_id=right.id,
        schema_version=COMPARISON_SCHEMA_VERSION,
        configuration_digest=digest,
        input_digest=input_digest,
    )

    content = _serialize(result)

    if existing is not None:
        return existing, False

    row = ApkComparison(
        case_id=case_id,
        left_artifact_id=left.id,
        left_analysis_run_id=left_analysis_run_id,
        left_artifact_sha256=left.sha256,
        right_artifact_id=right.id,
        right_analysis_run_id=right_analysis_run_id,
        right_artifact_sha256=right.sha256,
        comparison_schema_version=COMPARISON_SCHEMA_VERSION,
        configuration_digest=digest,
        input_digest=input_digest,
        engine_versions={
            "comparison_schema_version": COMPARISON_SCHEMA_VERSION,
            "comparison_normalizer_version": COMPARISON_NORMALIZER_VERSION,
            "configuration_version": COMPARISON_CONFIGURATION_VERSION,
        },
        comparison_result=content,
        outcome=result.outcome.value,
        missing_sources=list(result.missing_sources),
        created_by=created_by,
    )
    db.add(row)
    await db.flush()
    return row, True


async def _find_comparison(
    db: AsyncSession,
    *,
    case_id: UUID,
    left_artifact_id: UUID,
    right_artifact_id: UUID,
    schema_version: str,
    configuration_digest: str,
    input_digest: str,
) -> ApkComparison | None:
    result = await db.execute(
        select(ApkComparison)
        .where(
            ApkComparison.case_id == case_id,
            ApkComparison.left_artifact_id == left_artifact_id,
            ApkComparison.right_artifact_id == right_artifact_id,
            ApkComparison.comparison_schema_version == schema_version,
            ApkComparison.configuration_digest == configuration_digest,
            ApkComparison.input_digest == input_digest,
        )
        .order_by(ApkComparison.created_at.desc(), ApkComparison.id.desc())
        .limit(1)
    )
    return result.scalars().first()


def _serialize(result: ComparisonResult) -> dict[str, Any]:
    """The comparison content, without its creation metadata.

    Only the deterministic content is serialized, so that two comparisons of
    the same inputs under the same configuration produce identical content.
    """
    return {
        "schema_version": result.manifest["comparison_schema_version"],
        "normalizer_version": result.manifest["normalizer_version"],
        "configuration_version": result.manifest["configuration_version"],
        "configuration_digest": result.manifest["configuration_digest"],
        "input_digest": result.manifest["input_digest"],
        "left": result.manifest["left"],
        "right": result.manifest["right"],
        "categories": {
            name: {
                "coverage": category.coverage,
                "missing_sources": category.missing_sources,
                "items": category.items,
            }
            for name, category in sorted(result.categories.items())
        },
    }


async def build_and_store_comparison(
    db: AsyncSession,
    *,
    case_id: UUID,
    left_artifact_id: UUID,
    right_artifact_id: UUID,
    created_by: str,
    configuration: dict[str, Any] | None = None,
) -> tuple[ApkComparison, ComparisonResult, bool]:
    """Load both sides, compare them and store the result."""
    from droidtrace.db.models import ApkComparison  # noqa: F401  (re-exported type)
    from droidtrace.services.errors import ResourceNotFoundError

    left = await db.get(Artifact, left_artifact_id)
    right = await db.get(Artifact, right_artifact_id)
    if left is None or right is None:
        raise ResourceNotFoundError("One of the artifacts to compare does not exist.")
    if left.case_id != case_id or right.case_id != case_id:
        raise ResourceNotFoundError("Both artifacts must belong to the same case.")

    left_side = await load_side(db, artifact=left)
    right_side = await load_side(db, artifact=right)
    result = compare_sides(
        case_id=case_id, left=left_side, right=right_side, configuration=configuration
    )

    row, created = await save_comparison(
        db,
        case_id=case_id,
        left=left,
        right=right,
        left_analysis_run_id=left_side.analysis_run.id if left_side.analysis_run else None,
        right_analysis_run_id=right_side.analysis_run.id if right_side.analysis_run else None,
        result=result,
        created_by=created_by,
    )
    return row, result, created


__all__ = [
    "COMPARISON_CONFIGURATION_VERSION",
    "COMPARISON_NORMALIZER_VERSION",
    "COMPARISON_SCHEMA_VERSION",
    "ComparisonCategory",
    "ComparisonOutcome",
    "ComparisonResult",
    "DifferenceState",
    "build_and_store_comparison",
    "compare_sides",
    "comparison_configuration_digest",
    "load_side",
    "save_comparison",
]
