"""The triage-score service (Phase 10 Slice E).

The service loads what the analysis already persisted, computes the three
outputs of this phase, and stores them. It never re-derives a finding, never
copies a finding's payload into a score table, and never changes the
evidence it reads.

Three outputs, three meanings, three tables:

* the **triage priority** — a bounded operational ranking computed from the
  grouped findings under a versioned policy,
* the **analysis opacity** — how much of the artifact's behaviour could not
  be observed,
* the **analysis coverage** — which analysis modules were intended and what
  each of them actually did.

They are stored separately and are read together. None of them is a
probability of malware, and the opacity never feeds the score: a concealed
artifact and an unexamined artifact are both gaps in what DroidTrace could
see, and neither of them is evidence of malice.

The arithmetic lives in the shared evidence contract
(:mod:`droidtrace_evidence.scoring`, :mod:`droidtrace_evidence.coverage` and
:mod:`droidtrace_evidence.opacity`). What lives here is the loading, the
identity and the storage.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import UUID

from droidtrace_evidence.capabilities import PLANNED_ENGINES
from droidtrace_evidence.coverage import (
    CoverageResult,
    CoverageState,
    ModuleRecord,
    compute_coverage,
)
from droidtrace_evidence.fingerprint import group_key
from droidtrace_evidence.opacity import (
    DIMENSION_WEIGHT,
    OpacityFamily,
    OpacityResult,
    OpacitySignal,
    compute_opacity,
    concealment_dimension,
)
from droidtrace_evidence.scoring import (
    ScoreableFinding,
    ScoreableGroup,
    compute_triage_score,
)
from droidtrace_evidence.scoring_policy import ScoringPolicy
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.db.models import (
    AnalysisRun,
    AuditAction,
    AuditEvent,
    EngineRun,
    Finding,
    FindingGroup,
    FindingGroupMember,
    TriageScore,
)
from droidtrace.db.models import (
    CoverageResult as CoverageResultRow,
)
from droidtrace.db.models import (
    OpacityResult as OpacityResultRow,
)
from droidtrace.db.models import (
    ScoreContribution as ScoreContributionRow,
)
from droidtrace.services.errors import ResourceNotFoundError

#: The version of the scoring policy this service applies when the caller
#: does not supply one. It is recorded in the score, so a stored score can
#: always be read back under the policy that produced it.
DEFAULT_POLICY_NAME = "droidtrace-default"
DEFAULT_POLICY_VERSION = "1.0.0"

#: The engines that are part of the analysis plan but are not integrated in
#: this release. They are listed in the coverage result so that the surface
#: they would have covered is visibly unknown, rather than quietly absent.
#:
#: The list lives in the shared evidence contract, because it is a fact
#: about the *plan* rather than about this component, and the worker's
#: engine registry is checked against it by a worker test.
NOT_INTEGRATED_ENGINES: tuple[str, ...] = PLANNED_ENGINES


def default_policy() -> ScoringPolicy:
    """The policy this service applies by default.

    The defaults are operational and provisional. They are not calibrated:
    no labelled corpus exists in this project, and the policy says so in
    the text it attaches to every score.
    """
    return ScoringPolicy(
        policy_name=DEFAULT_POLICY_NAME,
        policy_version=DEFAULT_POLICY_VERSION,
    )


def _digest(values: list[str]) -> str:
    """A stable digest over a list of material."""
    material = "\n".join(sorted(values))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _finding_material(finding: Finding) -> str:
    """Everything about a finding that can change what it contributes.

    The digest of a result must cover the *content* that determines the
    answer, not only the identities of the inputs. A finding that is
    re-normalized keeps its fingerprint while its severity, its evidence
    and its confidence change, and a result keyed on the fingerprint alone
    would be returned unchanged for a question that now has a different
    answer.
    """
    evidence = ",".join(
        f"{item.get('raw_output_object_id') or ''}:{item.get('identifier') or ''}"
        for item in (finding.evidence or [])
        if isinstance(item, dict)
    )
    return "|".join(
        (
            finding.engine,
            finding.finding_id,
            finding.rule_id,
            finding.issue_key,
            finding.category,
            finding.severity,
            finding.evidence_strength,
            finding.evidence_classification,
            "" if finding.confidence is None else repr(finding.confidence),
            "" if finding.native_score is None else repr(finding.native_score),
            finding.native_severity or "",
            finding.normalizer_version,
            evidence,
            finding.raw_output_object_id or "",
        )
    )


def _engine_run_material(engine_run: EngineRun, findings_count: int) -> str:
    """Everything about an engine run that can change the coverage matrix."""
    coverage = ",".join(
        f"{key}={value!r}" for key, value in sorted((engine_run.coverage or {}).items())
    )
    return "|".join(
        (
            engine_run.engine,
            str(engine_run.id),
            engine_run.outcome.value,
            engine_run.status.value,
            engine_run.engine_version,
            engine_run.ruleset_version or "",
            engine_run.config_digest,
            coverage,
            ",".join(engine_run.errors or ()),
            ",".join(engine_run.skipped_reasons or ()),
            str(findings_count),
        )
    )


async def _analysis_run(db: AsyncSession, analysis_run_id: UUID) -> AnalysisRun:
    """The analysis run the outputs are computed for."""
    run = await db.get(AnalysisRun, analysis_run_id)
    if run is None:
        raise ResourceNotFoundError("Analysis run not found")
    return run


async def _load_findings(db: AsyncSession, analysis_run_id: UUID) -> list[Finding]:
    """The findings of one analysis run."""
    result = await db.execute(
        select(Finding)
        .where(Finding.analysis_run_id == analysis_run_id)
        .order_by(Finding.finding_id, Finding.engine, Finding.id)
    )
    return list(result.scalars().all())


async def _load_groups(db: AsyncSession, analysis_run_id: UUID) -> list[FindingGroup]:
    """The persisted finding groups of one analysis run."""
    result = await db.execute(
        select(FindingGroup)
        .where(FindingGroup.analysis_run_id == analysis_run_id)
        .order_by(FindingGroup.group_id)
    )
    return list(result.scalars().all())


async def _load_group_members(
    db: AsyncSession, groups: list[FindingGroup]
) -> dict[UUID, list[FindingGroupMember]]:
    """The members of each group, keyed by the group's row id."""
    if not groups:
        return {}
    result = await db.execute(
        select(FindingGroupMember).where(
            FindingGroupMember.group_id.in_([group.id for group in groups])
        )
    )
    members: dict[UUID, list[FindingGroupMember]] = {group.id: [] for group in groups}
    for member in result.scalars().all():
        members.setdefault(member.group_id, []).append(member)
    return members


def _scoreable_finding(finding: Finding) -> tuple[ScoreableFinding | None, str | None]:
    """Reduce a persisted finding to what the score needs.

    A row that does not satisfy the contract's shape is refused, and the
    refusal is reported. One malformed row must not cost the analyst every
    other group of the analysis, and it must not be silently dropped
    either: the finding is named in the warnings and the rest of the
    analysis is still scored.
    """
    evidence = finding.evidence or []
    references = tuple(
        sorted(
            {
                str(reference.get("raw_output_object_id"))
                for reference in evidence
                if isinstance(reference, dict) and reference.get("raw_output_object_id")
            }
        )
    )
    try:
        return (
            ScoreableFinding(
                finding_id=finding.finding_id,
                engine=finding.engine,
                rule_id=finding.rule_id,
                category=finding.category,
                issue_key=finding.issue_key,
                severity=finding.severity,
                evidence_strength=finding.evidence_strength,
                evidence_classification=finding.evidence_classification,
                confidence=finding.confidence,
                evidence_reference_count=len(evidence),
                evidence_object_ids=references,
                native_score=finding.native_score,
                native_severity=finding.native_severity,
                raw_output_object_id=finding.raw_output_object_id,
            ),
            None,
        )
    except ValidationError as exc:
        return None, "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or '(root)'}: {error['msg']}"
            for error in exc.errors()
        )


async def build_scoreable_groups(
    db: AsyncSession, analysis_run_id: UUID
) -> tuple[tuple[ScoreableGroup, ...], tuple[str, ...]]:
    """The grouped evidence of one analysis run, ready to be scored.

    **One rule groups everything.** Every finding is bucketed by the
    evidence contract's own group key — the artifact digest and the
    normalized issue key — and the persisted groups are consulted only for
    the *kind* of a group, never to create a second group for the same
    key. Two engines that reported the same issue therefore contribute once
    whether or not the grouping was persisted, and a finding that no
    persisted group claims is grouped by the same rule.

    The findings that could not be reduced to the contract's shape are
    returned as warnings rather than aborting the computation.
    """
    findings = await _load_findings(db, analysis_run_id)
    if not findings:
        return (), ()
    groups = await _load_groups(db, analysis_run_id)
    kinds = {group.group_id: group.kind for group in groups}

    buckets: dict[str, list[Finding]] = {}
    for finding in findings:
        key = group_key(finding.source_artifact_sha256, finding.issue_key)
        buckets.setdefault(key, []).append(finding)

    scoreable: list[ScoreableGroup] = []
    warnings: list[str] = []
    for key, bucket in sorted(buckets.items()):
        members: list[ScoreableFinding] = []
        for finding in bucket:
            reduced, refusal = _scoreable_finding(finding)
            if reduced is None:
                warnings.append(
                    f"the finding '{finding.finding_id}' of engine "
                    f"'{finding.engine}' does not satisfy the evidence contract's shape "
                    f"({refusal}) and was refused rather than scored. Every other group "
                    "of this analysis was still scored."
                )
                continue
            members.append(reduced)
        if not members:
            continue
        scoreable.append(
            ScoreableGroup(
                group_id=key,
                issue_key=bucket[0].issue_key,
                kind=kinds.get(key),
                findings=tuple(members),
            )
        )
    return tuple(scoreable), tuple(warnings)


def _module_records(
    engine_runs: list[EngineRun], findings_by_engine: dict[str, int]
) -> tuple[ModuleRecord, ...]:
    """One record per engine run, for the coverage matrix."""
    records: list[ModuleRecord] = []
    for run in engine_runs:
        records.append(
            ModuleRecord(
                module=run.engine,
                outcome=run.outcome.value,
                engine_version=run.engine_version,
                ruleset_version=run.ruleset_version,
                config_digest=run.config_digest,
                coverage={key: float(value) for key, value in (run.coverage or {}).items()},
                errors=tuple(run.errors or ()),
                skipped_reasons=tuple(run.skipped_reasons or ()),
                findings_count=findings_by_engine.get(run.engine, 0),
                engine_run_id=str(run.id),
            )
        )
    return tuple(records)


async def _load_engine_runs(db: AsyncSession, analysis_run_id: UUID) -> list[EngineRun]:
    """The engine runs of one analysis run."""
    result = await db.execute(
        select(EngineRun)
        .where(EngineRun.analysis_run_id == analysis_run_id)
        .order_by(EngineRun.engine, EngineRun.id)
    )
    return list(result.scalars().all())


def _intended_modules(run: AnalysisRun, engine_runs: list[EngineRun]) -> tuple[str, ...]:
    """The modules the analysis was intended to use.

    The analysis run records the engines it was configured with, which is
    the honest source of "intended". A module that has a run but was not
    intended is reported as a warning by the coverage computation, not
    counted as a gap.
    """
    intended = list(run.engine_versions.keys())
    for engine_run in engine_runs:
        if engine_run.engine not in intended:
            intended.append(engine_run.engine)
    return tuple(sorted(intended))


def _unrequested_modules(run: AnalysisRun, engine_runs: list[EngineRun]) -> tuple[str, ...]:
    """The modules that ran although the run did not ask for them."""
    configured = set(run.engine_versions.keys())
    return tuple(sorted({engine_run.engine for engine_run in engine_runs} - configured))


def _concealment_signals(
    findings: list[Finding],
) -> tuple[OpacitySignal, ...]:
    """The concealment signals the findings actually report.

    A finding contributes a signal only when its rule identifier is one
    the contract's concealment table names. An engine whose rules are not
    listed contributes nothing, because guessing would be a fabricated
    observation.
    """
    by_dimension: dict[str, list[Finding]] = {}
    for finding in findings:
        dimension = concealment_dimension(finding.rule_id)
        if dimension is None:
            continue
        by_dimension.setdefault(dimension.value, []).append(finding)

    signals: list[OpacitySignal] = []
    for dimension_value, members in sorted(by_dimension.items()):
        dimension = concealment_dimension(members[0].rule_id)
        if dimension is None:  # pragma: no cover - the key came from the table
            continue
        signals.append(
            OpacitySignal(
                dimension=dimension,
                family=OpacityFamily.CONCEALMENT,
                description=(
                    f"{len(members)} finding(s) report the '{dimension_value}' trait of "
                    "the artifact, which limits what a static analysis can read."
                ),
                weight=DIMENSION_WEIGHT[dimension],
                source_finding_ids=tuple(sorted(member.finding_id for member in members)),
            )
        )
    return tuple(signals)


async def compute_analysis_surface(
    db: AsyncSession,
    *,
    analysis_run_id: UUID,
    policy: ScoringPolicy | None = None,
    created_by: str,
) -> tuple[TriageScore, OpacityResultRow, CoverageResultRow]:
    """Compute and store the three outputs of one analysis run.

    The three are computed from the same records in one call, because an
    analyst asks for the analysis surface of a run rather than for three
    unrelated numbers, and because the opacity is defined in terms of the
    coverage: they must not be able to disagree.

    The stored rows are immutable. Recomputing over the same findings
    under the same policy returns the rows that are already there, and a
    changed policy writes a new row beside them.
    """
    active_policy = policy or default_policy()
    run = await _analysis_run(db, analysis_run_id)
    findings = await _load_findings(db, analysis_run_id)
    engine_runs = await _load_engine_runs(db, analysis_run_id)
    findings_by_engine: dict[str, int] = {}
    for finding in findings:
        findings_by_engine[finding.engine] = findings_by_engine.get(finding.engine, 0) + 1

    # --- Coverage -------------------------------------------------------
    # The digest covers the *content* of the engine runs, not only their
    # identities: an engine run whose outcome changes is a different
    # question, and the stored matrix of the old question must not be
    # returned for it.
    coverage_input_digest = _digest(
        [
            _engine_run_material(engine_run, findings_by_engine.get(engine_run.engine, 0))
            for engine_run in engine_runs
        ]
        + [f"intended:{'|'.join(_intended_modules(run, engine_runs))}"]
    )
    coverage = compute_coverage(
        _intended_modules(run, engine_runs),
        _module_records(engine_runs, findings_by_engine),
        not_integrated_engines=NOT_INTEGRATED_ENGINES,
    )
    unrequested = _unrequested_modules(run, engine_runs)
    if unrequested:
        coverage = coverage.model_copy(
            update={
                "warnings": coverage.warnings
                + (
                    "the analysis produced runs for modules it was not configured with: "
                    + ", ".join(unrequested)
                    + ". They are listed because they really ran, but the run itself "
                    "does not record them as intended.",
                ),
            }
        )

    # --- Opacity --------------------------------------------------------
    opacity_signals = _concealment_signals(findings)
    opacity_input_digest = _digest(
        [_finding_material(finding) for finding in findings] + [f"coverage:{coverage_input_digest}"]
    )
    opacity = compute_opacity(opacity_signals, coverage)

    # --- Triage priority ------------------------------------------------
    groups, group_warnings = await build_scoreable_groups(db, analysis_run_id)
    score_input_digest = _digest(
        [_finding_material(finding) for finding in findings] + [f"coverage:{coverage_input_digest}"]
    )
    normalizer_versions = sorted(
        {finding.normalizer_version for finding in findings if finding.normalizer_version}
    )
    result = compute_triage_score(
        active_policy,
        groups,
        normalizer_version=normalizer_versions[0] if normalizer_versions else "unknown",
        extra_warnings=group_warnings,
    )
    if coverage.state is CoverageState.INDETERMINATE:
        # The sentence is built from what actually happened, because a
        # fixed "0.0" in it would be a false statement whenever a module
        # recorded findings before it failed.
        result = result.model_copy(
            update={
                "warnings": result.warnings
                + (
                    f"no analysis module completed for this run. The triage priority of "
                    f"{result.score} therefore rests on the {len(findings)} finding(s) "
                    "that were recorded before the failure, or on nothing at all; it is "
                    "not a statement that the artifact was examined and found "
                    "unremarkable.",
                ),
            }
        )

    score_row = await _store_triage_score(
        db,
        run=run,
        result=result,
        input_digest=score_input_digest,
        created_by=created_by,
    )
    coverage_row = await _store_coverage(
        db,
        run=run,
        coverage=coverage,
        input_digest=coverage_input_digest,
        created_by=created_by,
    )
    opacity_row = await _store_opacity(
        db,
        run=run,
        opacity=opacity,
        input_digest=opacity_input_digest,
        created_by=created_by,
    )

    db.add(
        AuditEvent(
            case_id=run.case_id,
            action=AuditAction.SCORE_COMPUTE,
            actor=created_by,
            details={
                "analysis_run_id": str(run.id),
                "triage_score_id": str(score_row.id),
                "score": score_row.score,
                "band": score_row.band,
                "policy_digest": score_row.policy_digest,
                "input_digest": score_row.input_digest,
            },
        )
    )
    db.add(
        AuditEvent(
            case_id=run.case_id,
            action=AuditAction.COVERAGE_COMPUTE,
            actor=created_by,
            details={
                "analysis_run_id": str(run.id),
                "coverage_result_id": str(coverage_row.id),
                "state": coverage_row.state,
                "completed_module_percent": coverage_row.completed_module_percent,
                "gaps": [gap["module"] for gap in coverage_row.gaps],
            },
        )
    )
    db.add(
        AuditEvent(
            case_id=run.case_id,
            action=AuditAction.OPACITY_COMPUTE,
            actor=created_by,
            details={
                "analysis_run_id": str(run.id),
                "opacity_result_id": str(opacity_row.id),
                "score": opacity_row.score,
                "concealment_score": opacity_row.concealment_score,
                "limit_score": opacity_row.limit_score,
                "state": opacity_row.state,
            },
        )
    )

    # The analysis run keeps the latest values as a convenience pointer.
    # The history lives in the three tables above, which are never
    # rewritten. The pointer follows the most recent computation, whatever
    # policy produced it — it is a pointer to the newest conclusion, not
    # a canonical value — and the API returns that same newest result.
    run.score = score_row.score
    run.opacity = opacity_row.score
    run.coverage = {
        "completed_module_percent": coverage_row.completed_module_percent,
        "intended_module_count": coverage_row.intended_module_count,
        "succeeded_count": coverage_row.succeeded_count,
        "failed_count": coverage_row.failed_count,
        "skipped_count": coverage_row.skipped_count,
        "partial_count": coverage_row.partial_count,
        "not_applicable_count": coverage_row.not_applicable_count,
        "not_started_count": coverage_row.not_started_count,
    }
    run.config_digests = {
        **(run.config_digests or {}),
        "scoring_policy": score_row.policy_digest,
        "coverage_schema": coverage_row.coverage_schema_version,
        "opacity_schema": opacity_row.opacity_schema_version,
    }
    await db.commit()
    return score_row, opacity_row, coverage_row


async def _store_triage_score(
    db: AsyncSession,
    *,
    run: AnalysisRun,
    result: object,
    input_digest: str,
    created_by: str,
) -> TriageScore:
    """Store one score, or return the identical one that is already stored."""
    from droidtrace_evidence.scoring import ScoreResult

    assert isinstance(result, ScoreResult)
    existing = await db.execute(
        select(TriageScore).where(
            TriageScore.analysis_run_id == run.id,
            TriageScore.policy_digest == result.policy_digest,
            TriageScore.input_digest == input_digest,
        )
    )
    found = existing.scalars().first()
    if found is not None:
        return found

    row = TriageScore(
        case_id=run.case_id,
        analysis_run_id=run.id,
        artifact_id=run.artifact_id,
        policy_name=result.policy_name,
        policy_version=result.policy_version,
        policy_digest=result.policy_digest,
        policy_schema_version=result.schema_version,
        service_version=result.service_version,
        evidence_schema_version=result.evidence_schema_version,
        normalizer_version=result.normalizer_version,
        input_digest=input_digest,
        score=result.score,
        band=result.band,
        band_meaning=result.band_meaning,
        interpretation=result.interpretation,
        limitations=result.limitations,
        contribution_count=len(result.contributions),
        included_count=result.included_count,
        capped_count=result.capped_count,
        suppressed_count=result.suppressed_count,
        not_scored_count=result.not_scored_count,
        truncated_group_count=result.truncated_group_count,
        applied_fallbacks=list(result.applied_fallbacks),
        warnings=list(result.warnings),
        created_at=datetime.now(UTC),
        created_by=created_by,
    )
    try:
        # A savepoint: two concurrent computations of the same score must
        # not leave the second one with a broken session. The loser of the
        # race reads the row the winner wrote.
        async with db.begin_nested():
            db.add(row)
            await db.flush()
    except IntegrityError:
        existing = await db.execute(
            select(TriageScore).where(
                TriageScore.analysis_run_id == run.id,
                TriageScore.policy_digest == result.policy_digest,
                TriageScore.input_digest == input_digest,
            )
        )
        found = existing.scalars().first()
        if found is not None:
            return found
        raise
    for contribution in result.contributions:
        db.add(
            ScoreContributionRow(
                triage_score_id=row.id,
                case_id=run.case_id,
                contribution_id=contribution.contribution_id,
                group_id=contribution.group_id,
                issue_key=contribution.issue_key,
                rule_id=contribution.rule_id,
                category=contribution.category,
                engines=list(contribution.engines),
                supporting_finding_ids=list(contribution.supporting_finding_ids),
                contribution_count=contribution.contribution_count,
                severity=contribution.severity,
                severity_source=contribution.severity_source,
                evidence_strength=contribution.evidence_strength,
                evidence_strength_source=contribution.evidence_strength_source,
                classification=contribution.classification,
                classification_source=contribution.classification_source,
                confidence=contribution.confidence,
                confidence_source=contribution.confidence_source,
                confidence_was_fallback=contribution.confidence_was_fallback,
                severity_weight=contribution.severity_weight,
                strength_factor=contribution.strength_factor,
                confidence_factor=contribution.confidence_factor,
                classification_factor=contribution.classification_factor,
                corroboration_factor=contribution.corroboration_factor,
                corroboration_source=contribution.corroboration_source,
                suppression_factor=contribution.suppression_factor,
                suppression_source=contribution.suppression_source,
                raw_amount=contribution.raw_amount,
                applied_cap=contribution.applied_cap,
                amount=contribution.amount,
                state=contribution.state.value,
                exclusion_reason=(
                    contribution.exclusion_reason.value if contribution.exclusion_reason else None
                ),
                explanation=contribution.explanation,
                evidence_references=list(contribution.evidence_references),
                native_scores=[dict(entry) for entry in contribution.native_scores],
            )
        )
    await db.flush()
    return row


async def _store_coverage(
    db: AsyncSession,
    *,
    run: AnalysisRun,
    coverage: CoverageResult,
    input_digest: str,
    created_by: str,
) -> CoverageResultRow:
    """Store one coverage matrix, or return the identical stored one."""
    existing = await db.execute(
        select(CoverageResultRow).where(
            CoverageResultRow.analysis_run_id == run.id,
            CoverageResultRow.coverage_schema_version == coverage.schema_version,
            CoverageResultRow.input_digest == input_digest,
        )
    )
    found = existing.scalars().first()
    if found is not None:
        return found

    row = CoverageResultRow(
        case_id=run.case_id,
        analysis_run_id=run.id,
        artifact_id=run.artifact_id,
        coverage_schema_version=coverage.schema_version,
        input_digest=input_digest,
        modules=[module.model_dump(mode="json") for module in coverage.modules],
        intended_module_count=coverage.intended_module_count,
        succeeded_count=coverage.succeeded_count,
        partial_count=coverage.partial_count,
        failed_count=coverage.failed_count,
        skipped_count=coverage.skipped_count,
        not_applicable_count=coverage.not_applicable_count,
        not_started_count=coverage.not_started_count,
        completed_module_percent=coverage.completed_module_percent,
        covered_regions=dict(coverage.covered_regions),
        gaps=[gap.model_dump(mode="json") for gap in coverage.gaps],
        not_integrated_engines=list(coverage.not_integrated_engines),
        state=coverage.state.value,
        interpretation=coverage.interpretation,
        limitations=coverage.limitations,
        warnings=list(coverage.warnings),
        created_at=datetime.now(UTC),
        created_by=created_by,
    )
    try:
        async with db.begin_nested():
            db.add(row)
            await db.flush()
    except IntegrityError:
        existing = await db.execute(
            select(CoverageResultRow).where(
                CoverageResultRow.analysis_run_id == run.id,
                CoverageResultRow.coverage_schema_version == coverage.schema_version,
                CoverageResultRow.input_digest == input_digest,
            )
        )
        found = existing.scalars().first()
        if found is not None:
            return found
        raise
    return row


async def _store_opacity(
    db: AsyncSession,
    *,
    run: AnalysisRun,
    opacity: OpacityResult,
    input_digest: str,
    created_by: str,
) -> OpacityResultRow:
    """Store one opacity result, or return the identical stored one."""
    existing = await db.execute(
        select(OpacityResultRow).where(
            OpacityResultRow.analysis_run_id == run.id,
            OpacityResultRow.opacity_schema_version == opacity.schema_version,
            OpacityResultRow.input_digest == input_digest,
        )
    )
    found = existing.scalars().first()
    if found is not None:
        return found

    row = OpacityResultRow(
        case_id=run.case_id,
        analysis_run_id=run.id,
        artifact_id=run.artifact_id,
        opacity_schema_version=opacity.schema_version,
        input_digest=input_digest,
        score=opacity.score,
        concealment_score=opacity.concealment_score,
        limit_score=opacity.limit_score,
        dimension_scores=dict(opacity.dimension_scores),
        state=opacity.state.value,
        signals=[signal.model_dump(mode="json") for signal in opacity.signals],
        contributing_finding_ids=list(opacity.contributing_finding_ids),
        contributing_engine_run_ids=list(opacity.contributing_engine_run_ids),
        interpretation=opacity.interpretation,
        limitations=opacity.limitations,
        warnings=list(opacity.warnings),
        created_at=datetime.now(UTC),
        created_by=created_by,
    )
    try:
        async with db.begin_nested():
            db.add(row)
            await db.flush()
    except IntegrityError:
        existing = await db.execute(
            select(OpacityResultRow).where(
                OpacityResultRow.analysis_run_id == run.id,
                OpacityResultRow.opacity_schema_version == opacity.schema_version,
                OpacityResultRow.input_digest == input_digest,
            )
        )
        found = existing.scalars().first()
        if found is not None:
            return found
        raise
    return row


async def get_latest_triage_score(db: AsyncSession, *, case_id: UUID) -> TriageScore | None:
    """The most recent triage score of a case, when there is one."""
    result = await db.execute(
        select(TriageScore)
        .where(TriageScore.case_id == case_id)
        .order_by(TriageScore.created_at.desc(), TriageScore.id.desc())
        .limit(1)
    )
    return result.scalars().first()


async def get_latest_opacity(db: AsyncSession, *, case_id: UUID) -> OpacityResultRow | None:
    """The most recent opacity result of a case, when there is one."""
    result = await db.execute(
        select(OpacityResultRow)
        .where(OpacityResultRow.case_id == case_id)
        .order_by(OpacityResultRow.created_at.desc(), OpacityResultRow.id.desc())
        .limit(1)
    )
    return result.scalars().first()


async def get_latest_coverage(db: AsyncSession, *, case_id: UUID) -> CoverageResultRow | None:
    """The most recent coverage matrix of a case, when there is one."""
    result = await db.execute(
        select(CoverageResultRow)
        .where(CoverageResultRow.case_id == case_id)
        .order_by(CoverageResultRow.created_at.desc(), CoverageResultRow.id.desc())
        .limit(1)
    )
    return result.scalars().first()


async def list_score_contributions(
    db: AsyncSession, *, triage_score_id: UUID
) -> list[ScoreContributionRow]:
    """The contributions of one score, in the order they were computed."""
    result = await db.execute(
        select(ScoreContributionRow)
        .where(ScoreContributionRow.triage_score_id == triage_score_id)
        .order_by(ScoreContributionRow.issue_key, ScoreContributionRow.rule_id)
    )
    return list(result.scalars().all())


__all__ = [
    "DEFAULT_POLICY_NAME",
    "DEFAULT_POLICY_VERSION",
    "NOT_INTEGRATED_ENGINES",
    "build_scoreable_groups",
    "compute_analysis_surface",
    "default_policy",
    "get_latest_coverage",
    "get_latest_opacity",
    "get_latest_triage_score",
    "list_score_contributions",
]
