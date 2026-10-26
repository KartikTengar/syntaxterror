"""Tests for the Phase 10 services against the real database.

These are the tests that prove the phase's promises hold on *persisted*
records rather than on a list built in memory:

* a score is computed from the grouped evidence that was actually stored,
* the three outputs are stored separately and never merged,
* the stored rows are immutable and the identity of a result is what makes
  a recomputation the same question,
* a case boundary is a boundary: one case's score is never returned for
  another case,
* a module that did not complete is a gap, and the matrix says so.

The fixtures are the shape the API persists: a case, an artifact, an
analysis run, engine runs with their real outcomes, and findings with their
groups.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
    FindingGroup,
    FindingGroupMember,
    TriageScore,
)
from droidtrace.services.errors import ResourceNotFoundError
from droidtrace.services.scoring_service import (
    build_scoreable_groups,
    compute_analysis_surface,
    get_latest_coverage,
    get_latest_opacity,
    get_latest_triage_score,
    list_score_contributions,
)
from droidtrace_evidence.fingerprint import group_key
from sqlalchemy import select


def _artifact(case_id) -> Artifact:
    return Artifact(
        id=uuid.uuid4(),
        case_id=case_id,
        object_id=uuid.uuid4().hex,
        #: The digest is unique per case, so a test may seed several
        #: artifacts into one case.
        sha256=uuid.uuid4().hex * 2,
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )


def _analysis(case_id, artifact, *, engines: dict[str, str]) -> AnalysisRun:
    return AnalysisRun(
        id=uuid.uuid4(),
        case_id=case_id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        engine_versions=engines,
        requested_by="test",
    )


def _engine_run(analysis, artifact, *, engine: str, outcome: EngineOutcome) -> EngineRun:
    return EngineRun(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        engine=engine,
        engine_version="1.0.0",
        ruleset_version="rules-1",
        config_digest="c" * 64,
        idempotency_key=uuid.uuid4().hex,
        status=EngineRunStatus.SUCCEEDED,
        outcome=outcome,
        error_category=ErrorCategory.NONE,
        coverage={"dex_classes": 1.0},
        errors=[],
        skipped_reasons=[],
    )


def _finding(
    analysis,
    artifact,
    engine_run,
    *,
    finding_id: str,
    engine: str,
    rule_id: str,
    issue_key: str,
    severity: str = "high",
    strength: str = "single_source",
    classification: str = "observed",
    confidence: float | None = 0.8,
    native_score: float | None = None,
) -> Finding:
    return Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=engine_run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id=finding_id,
        engine=engine,
        engine_version="1.0.0",
        ruleset_version="rules-1",
        rule_id=rule_id,
        title="an observation",
        category="permission",
        severity=severity,
        native_severity="HIGH" if native_score is not None else None,
        native_score=native_score,
        confidence=confidence,
        evidence_strength=strength,
        evidence_classification=classification,
        source_artifact_sha256=artifact.sha256,
        evidence=[
            {"type": "manifest", "identifier": "manifest.xml", "raw_output_object_id": "raw-1"}
        ],
        issue_key=issue_key,
        observed_at=datetime.now(UTC),
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
        raw_output_object_id="raw-1",
    )


async def _seed(db, *, case_id, packer: bool = False, quark_fails: bool = False):
    """A completed analysis with two engines and a group of two findings."""
    artifact = _artifact(case_id)
    analysis = _analysis(case_id, artifact, engines={"androguard": "3.3.5", "quark": "26.10.1"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()

    androguard_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    quark_run = _engine_run(
        analysis,
        artifact,
        engine="quark",
        outcome=(
            EngineOutcome.TOOL_FAILURE if quark_fails else EngineOutcome.SUCCEEDED_WITH_FINDINGS
        ),
    )
    db.add(androguard_run)
    db.add(quark_run)
    await db.flush()

    first = _finding(
        analysis,
        artifact,
        androguard_run,
        finding_id="1" * 64,
        engine="androguard",
        rule_id="androguard.rule.sms",
        issue_key="android.permission.READ_SMS",
    )
    second = _finding(
        analysis,
        artifact,
        quark_run,
        finding_id="2" * 64,
        engine="quark",
        rule_id="quark.rule.sms",
        issue_key="android.permission.READ_SMS",
    )
    db.add(first)
    db.add(second)
    await db.flush()

    group = FindingGroup(
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        group_id="d" * 64,
        kind="cross_engine_agreement",
        issue_key="android.permission.READ_SMS",
        primary_finding_id=first.finding_id,
        distinct_engines=["androguard", "quark"],
        member_count=2,
    )
    db.add(group)
    await db.flush()
    db.add(
        FindingGroupMember(
            group_id=group.id,
            finding_id=first.finding_id,
            engine="androguard",
            relation="primary",
        )
    )
    db.add(
        FindingGroupMember(
            group_id=group.id,
            finding_id=second.finding_id,
            engine="quark",
            relation="cross_engine",
        )
    )
    if packer:
        apkid_run = _engine_run(
            analysis, artifact, engine="apkid", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
        )
        db.add(apkid_run)
        await db.flush()
        db.add(
            _finding(
                analysis,
                artifact,
                apkid_run,
                finding_id="3" * 64,
                engine="apkid",
                rule_id="apkid.indicator.packer",
                issue_key="apkid:packer:Acme",
                severity="info",
                strength="confirmed",
            )
        )
    await db.commit()
    return artifact, analysis


@pytest.fixture
async def case(db):
    from droidtrace.db.models import Case

    row = Case(id=uuid.uuid4(), name="a case")
    db.add(row)
    await db.commit()
    return row


# ── The triage score ───────────────────────────────────────────────────────


async def test_the_score_is_computed_from_the_stored_findings(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.score > 0.0
    assert score.band
    assert score.contribution_count == 1


async def test_a_group_contributes_once_however_many_members_it_has(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    contributions = await list_score_contributions(db, triage_score_id=score.id)
    assert len(contributions) == 1
    assert contributions[0].contribution_count == 2
    assert sorted(contributions[0].supporting_finding_ids) == ["1" * 64, "2" * 64]


async def test_the_contribution_traces_to_its_rule_and_its_evidence(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    contributions = await list_score_contributions(db, triage_score_id=score.id)
    contribution = contributions[0]
    assert contribution.rule_id in ("androguard.rule.sms", "quark.rule.sms")
    assert contribution.evidence_references == ["raw-1"]
    assert contribution.explanation


async def test_the_score_records_the_policy_that_produced_it(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.policy_name == "droidtrace-default"
    assert len(score.policy_digest) == 64
    assert score.policy_schema_version
    assert score.service_version
    assert score.evidence_schema_version
    assert score.input_digest


async def test_recomputing_the_same_run_under_the_same_policy_is_the_same_row(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    first, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    second, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert first.id == second.id
    stored = await db.execute(select(TriageScore))
    assert len(list(stored.scalars().all())) == 1


async def test_a_changed_policy_produces_a_new_row_and_keeps_the_old_one(db, case) -> None:
    from droidtrace_evidence.scoring_policy import ScoringPolicy

    _, analysis = await _seed(db, case_id=case.id)
    first, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    changed = ScoringPolicy(policy_name="droidtrace-default", policy_version="2.0.0")
    second, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, policy=changed, created_by="analyst"
    )
    assert second.id != first.id
    assert second.policy_digest != first.policy_digest
    stored = await db.execute(select(TriageScore).order_by(TriageScore.created_at))
    rows = list(stored.scalars().all())
    assert len(rows) == 2
    # The old row is unchanged.
    assert rows[0].score == first.score
    assert rows[0].policy_digest == first.policy_digest


async def test_the_stored_contributions_are_not_rewritten(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    before = await list_score_contributions(db, triage_score_id=score.id)
    await compute_analysis_surface(db, analysis_run_id=analysis.id, created_by="analyst")
    after = await list_score_contributions(db, triage_score_id=score.id)
    assert len(before) == len(after)
    assert [item.explanation for item in before] == [item.explanation for item in after]


async def test_the_engine_native_score_is_stored_but_not_blended_in(db, case) -> None:
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(run)
    await db.flush()
    db.add(
        _finding(
            analysis,
            artifact,
            run,
            finding_id="9" * 64,
            engine="androguard",
            rule_id="androguard.rule.sms",
            issue_key="android.permission.READ_SMS",
            native_score=9.5,
        )
    )
    await db.commit()

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    contributions = await list_score_contributions(db, triage_score_id=score.id)
    native = contributions[0].native_scores
    assert native
    assert native[0]["native_score"] == 9.5
    # 60 (high) x 0.7 (single source) x 0.92 (confidence) x 1.0 (observed).
    assert contributions[0].amount == pytest.approx(38.64)


# ── The analysis surface: three separate values ───────────────────────────


async def test_the_three_outputs_are_stored_separately(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, opacity, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.id != opacity.id
    assert score.analysis_run_id == analysis.id
    assert opacity.analysis_run_id == analysis.id
    assert coverage.analysis_run_id == analysis.id


async def test_the_coverage_matrix_reports_the_modules_that_ran(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    _, _, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    modules = {module["module"]: module for module in coverage.modules}
    assert set(modules) == {"androguard", "quark"}
    assert modules["androguard"]["state"] == "succeeded"
    assert coverage.completed_module_percent == 100.0
    assert coverage.gaps == []


async def test_a_failed_module_is_a_coverage_gap_and_not_a_clean_result(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id, quark_fails=True)
    _, _, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    modules = {module["module"]: module for module in coverage.modules}
    assert modules["quark"]["state"] == "failed"
    assert len(coverage.gaps) == 1
    assert coverage.gaps[0]["module"] == "quark"
    assert coverage.completed_module_percent == 50.0


async def test_the_engines_that_are_not_integrated_are_listed(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    _, _, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert "evasion" in coverage.not_integrated_engines
    assert "not integrated" in coverage.limitations


async def test_a_packed_artifact_is_reported_as_concealed(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id, packer=True)
    _, opacity, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert opacity.concealment_score > 0.0
    assert opacity.score == opacity.concealment_score
    assert "packer" in opacity.dimension_scores


async def test_opacity_does_not_change_the_triage_score(db, case) -> None:
    """A concealed artifact is not a higher-priority artifact.

    The packed run has one more *finding*, and that finding is scored on
    its own merits like any other. The SMS finding's contribution is
    exactly the same in both runs: the opacity value is not a term in the
    score, and it is not a term in any contribution either.
    """
    _, plain = await _seed(db, case_id=case.id)
    _, packed = await _seed(db, case_id=case.id, packer=True)
    plain_score, plain_opacity, _ = await compute_analysis_surface(
        db, analysis_run_id=plain.id, created_by="analyst"
    )
    packed_score, packed_opacity, _ = await compute_analysis_surface(
        db, analysis_run_id=packed.id, created_by="analyst"
    )
    assert plain_opacity.concealment_score == 0.0
    assert packed_opacity.concealment_score > 0.0

    plain_contributions = await list_score_contributions(db, triage_score_id=plain_score.id)
    packed_contributions = await list_score_contributions(db, triage_score_id=packed_score.id)
    plain_sms = next(
        item for item in plain_contributions if item.issue_key == "android.permission.READ_SMS"
    )
    packed_sms = next(
        item for item in packed_contributions if item.issue_key == "android.permission.READ_SMS"
    )
    assert plain_sms.amount == pytest.approx(packed_sms.amount)
    assert packed_sms.amount == pytest.approx(38.64)


async def test_the_analysis_run_keeps_the_latest_values_as_a_pointer(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    score, opacity, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    await db.refresh(analysis)
    assert analysis.score == score.score
    assert analysis.opacity == opacity.score
    assert analysis.coverage["completed_module_percent"] == coverage.completed_module_percent
    assert analysis.config_digests["scoring_policy"] == score.policy_digest


# ── The audit trail ────────────────────────────────────────────────────────


async def test_the_computation_is_audited(db, case) -> None:
    _, analysis = await _seed(db, case_id=case.id)
    await compute_analysis_surface(db, analysis_run_id=analysis.id, created_by="analyst")
    result = await db.execute(
        select(AuditEvent).where(AuditEvent.case_id == case.id).order_by(AuditEvent.id)
    )
    actions = {event.action for event in result.scalars().all()}
    assert AuditAction.SCORE_COMPUTE in actions
    assert AuditAction.OPACITY_COMPUTE in actions
    assert AuditAction.COVERAGE_COMPUTE in actions


# ── Case scoping ───────────────────────────────────────────────────────────


async def test_a_score_of_one_case_is_never_returned_for_another(db, case) -> None:
    from droidtrace.db.models import Case

    _, analysis = await _seed(db, case_id=case.id)
    await compute_analysis_surface(db, analysis_run_id=analysis.id, created_by="analyst")

    other = Case(id=uuid.uuid4(), name="another case")
    db.add(other)
    await db.commit()

    assert await get_latest_triage_score(db, case_id=other.id) is None
    assert await get_latest_opacity(db, case_id=other.id) is None
    assert await get_latest_coverage(db, case_id=other.id) is None

    mine = await get_latest_triage_score(db, case_id=case.id)
    assert mine is not None
    assert mine.case_id == case.id


async def test_an_unknown_analysis_run_is_a_not_found(db) -> None:
    with pytest.raises(ResourceNotFoundError):
        await compute_analysis_surface(db, analysis_run_id=uuid.uuid4(), created_by="analyst")


# ── The grouping the score is computed from ───────────────────────────────


async def test_a_finding_no_group_claims_still_contributes(db, case) -> None:
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(run)
    await db.flush()
    db.add(
        _finding(
            analysis,
            artifact,
            run,
            finding_id="5" * 64,
            engine="androguard",
            rule_id="androguard.rule.sms",
            issue_key="android.permission.READ_SMS",
        )
    )
    await db.commit()

    groups, warnings = await build_scoreable_groups(db, analysis.id)
    assert warnings == ()
    assert len(groups) == 1
    assert len(groups[0].findings) == 1

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.contribution_count == 1
    assert score.score > 0.0


async def test_two_engines_reporting_the_same_issue_contribute_once(db, case) -> None:
    """The grouping is the contract's, whether or not it was persisted."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5", "quark": "26.10.1"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    androguard_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    quark_run = _engine_run(
        analysis, artifact, engine="quark", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(androguard_run)
    db.add(quark_run)
    await db.flush()
    db.add(
        _finding(
            analysis,
            artifact,
            androguard_run,
            finding_id="6" * 64,
            engine="androguard",
            rule_id="androguard.rule.sms",
            issue_key="android.permission.READ_SMS",
        )
    )
    db.add(
        _finding(
            analysis,
            artifact,
            quark_run,
            finding_id="7" * 64,
            engine="quark",
            rule_id="quark.rule.sms",
            issue_key="android.permission.READ_SMS",
        )
    )
    await db.commit()

    groups, warnings = await build_scoreable_groups(db, analysis.id)
    assert warnings == ()
    assert len(groups) == 1
    assert len(groups[0].findings) == 2

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.contribution_count == 1


async def test_an_analysis_with_no_findings_scores_zero_without_claiming_cleanness(
    db, case
) -> None:
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_NO_FINDINGS
    )
    db.add(run)
    await db.commit()

    score, opacity, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.score == 0.0
    assert score.band == "routine"
    # The band meaning itself says that an empty analysis is not a clean one.
    assert "not a clean one" in score.band_meaning
    assert coverage.state == "measured"
    assert opacity.score == 0.0
    assert any("not a statement that the artifact conceals nothing" in w for w in opacity.warnings)


# ── The review findings, as regression tests ──────────────────────────────


async def test_a_changed_engine_outcome_produces_a_new_coverage_matrix(db, case) -> None:
    """A result keyed on identities would be returned unchanged for a new question.

    The engine run keeps its id when its outcome changes, so a matrix
    keyed on the run id would report "never started" for an engine that
    has since failed.
    """
    _, analysis = await _seed(db, case_id=case.id, quark_fails=True)
    _, _, first = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    modules = {module["module"]: module for module in first.modules}
    assert modules["quark"]["state"] == "failed"

    # The engine run is retried and fails differently.
    run = (
        (
            await db.execute(
                select(EngineRun).where(
                    EngineRun.analysis_run_id == analysis.id, EngineRun.engine == "quark"
                )
            )
        )
        .scalars()
        .first()
    )
    run.outcome = EngineOutcome.TIMEOUT
    run.errors = ["the engine timed out"]
    await db.commit()

    _, _, second = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert second.id != first.id
    modules = {module["module"]: module for module in second.modules}
    assert modules["quark"]["state"] == "failed"
    assert "timed out" in modules["quark"]["explanation"]


async def test_a_changed_finding_produces_a_new_score(db, case) -> None:
    """A finding that keeps its fingerprint but changes its severity is a new answer."""
    _, analysis = await _seed(db, case_id=case.id)
    first, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert first.score == pytest.approx(38.64)

    finding = (
        (
            await db.execute(
                select(Finding).where(
                    Finding.analysis_run_id == analysis.id, Finding.engine == "androguard"
                )
            )
        )
        .scalars()
        .first()
    )
    finding.severity = "critical"
    await db.commit()

    second, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert second.id != first.id
    assert second.score > first.score
    contributions = await list_score_contributions(db, triage_score_id=second.id)
    assert contributions[0].severity == "critical"


async def test_the_same_issue_is_not_scored_twice(db, case) -> None:
    """A persisted group and an ungrouped finding of the same issue are one group."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5", "quark": "26.10.1"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    androguard_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    quark_run = _engine_run(
        analysis, artifact, engine="quark", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(androguard_run)
    db.add(quark_run)
    await db.flush()
    first = _finding(
        analysis,
        artifact,
        androguard_run,
        finding_id="a" * 64,
        engine="androguard",
        rule_id="androguard.rule.sms",
        issue_key="android.permission.READ_SMS",
    )
    second = _finding(
        analysis,
        artifact,
        quark_run,
        finding_id="b" * 64,
        engine="quark",
        rule_id="quark.rule.sms",
        issue_key="android.permission.READ_SMS",
    )
    db.add(first)
    db.add(second)
    await db.flush()

    # The persisted group claims the androguard finding only. The quark
    # finding is grouped by the contract's own key, which is the same key:
    # one issue, one contribution.
    group = FindingGroup(
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        group_id=group_key(artifact.sha256, "android.permission.READ_SMS"),
        kind="cross_engine_agreement",
        issue_key="android.permission.READ_SMS",
        primary_finding_id=first.finding_id,
        distinct_engines=["androguard"],
        member_count=1,
    )
    db.add(group)
    await db.flush()
    db.add(
        FindingGroupMember(
            group_id=group.id,
            finding_id=first.finding_id,
            engine="androguard",
            relation="primary",
        )
    )
    await db.commit()

    groups, warnings = await build_scoreable_groups(db, analysis.id)
    assert warnings == ()
    assert len(groups) == 1
    assert len(groups[0].findings) == 2

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.contribution_count == 1
    assert score.score == pytest.approx(38.64)


async def test_one_malformed_finding_does_not_abort_the_computation(db, case) -> None:
    """A bad row costs the analyst that row, not the whole analysis."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    engine_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(engine_run)
    await db.flush()
    good = _finding(
        analysis,
        artifact,
        engine_run,
        finding_id="1" * 64,
        engine="androguard",
        rule_id="androguard.rule.sms",
        issue_key="android.permission.READ_SMS",
    )
    bad = _finding(
        analysis,
        artifact,
        engine_run,
        finding_id="2" * 64,
        engine="androguard",
        rule_id="androguard.rule.other",
        issue_key="android.permission.OTHER",
    )
    # A confidence outside the contract's 0..1 range.
    bad.confidence = 1.5
    db.add(good)
    db.add(bad)
    await db.commit()

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.contribution_count == 1
    assert score.score > 0
    assert any("does not satisfy the evidence contract" in w for w in score.warnings)


async def test_the_score_is_the_same_when_two_engines_share_a_fingerprint(db, case) -> None:
    """Two engines, one fingerprint: two observations, and a stable order."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5", "quark": "26.10.1"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    androguard_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    quark_run = _engine_run(
        analysis, artifact, engine="quark", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(androguard_run)
    db.add(quark_run)
    await db.flush()
    # The same fingerprint from two engines, with different severities.
    db.add(
        _finding(
            analysis,
            artifact,
            androguard_run,
            finding_id="c" * 64,
            engine="androguard",
            rule_id="shared.rule.sms",
            issue_key="android.permission.READ_SMS",
            severity="info",
        )
    )
    db.add(
        _finding(
            analysis,
            artifact,
            quark_run,
            finding_id="c" * 64,
            engine="quark",
            rule_id="shared.rule.sms",
            issue_key="android.permission.READ_SMS",
            severity="critical",
        )
    )
    await db.commit()

    first, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    second, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert first.score == second.score
    assert first.id == second.id
    contributions = await list_score_contributions(db, triage_score_id=first.id)
    assert contributions[0].contribution_count == 2
    assert contributions[0].severity == "critical"


async def test_an_analysis_that_ran_nothing_says_so_on_the_score(db, case) -> None:
    """A score of zero from an analysis that never ran must not read as clean."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    engine_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.NOT_STARTED
    )
    db.add(engine_run)
    await db.commit()

    score, opacity, coverage = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.score == 0.0
    assert any("no analysis module completed" in warning for warning in score.warnings)
    assert coverage.state == "indeterminate"
    assert opacity.state == "indeterminate"


async def test_the_score_identity_covers_the_engine_runs(db, case) -> None:
    """The score's warnings depend on the coverage, so the coverage is in its identity."""
    _, analysis = await _seed(db, case_id=case.id)
    first, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )

    runs = (
        (await db.execute(select(EngineRun).where(EngineRun.analysis_run_id == analysis.id)))
        .scalars()
        .all()
    )
    for run in runs:
        run.outcome = EngineOutcome.NOT_STARTED
    await db.commit()

    second, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert second.id != first.id
    assert any("no analysis module completed" in w for w in second.warnings)


async def test_the_score_identity_covers_the_content_it_stores(db, case) -> None:
    """A contribution's own category and native values are part of its identity."""
    _, analysis = await _seed(db, case_id=case.id)
    first, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )

    finding = (
        (
            await db.execute(
                select(Finding).where(
                    Finding.analysis_run_id == analysis.id, Finding.engine == "androguard"
                )
            )
        )
        .scalars()
        .first()
    )
    finding.category = "behaviour"
    finding.native_score = 1.25
    await db.commit()

    second, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert second.id != first.id
    contributions = await list_score_contributions(db, triage_score_id=second.id)
    assert contributions[0].category == "behaviour"
    assert contributions[0].native_scores[0]["native_score"] == 1.25


async def test_a_contribution_traces_to_the_evidence_items_of_its_findings(db, case) -> None:
    """A finding that cites its evidence only through its evidence items still traces."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    engine_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS
    )
    db.add(engine_run)
    await db.flush()
    finding = _finding(
        analysis,
        artifact,
        engine_run,
        finding_id="1" * 64,
        engine="androguard",
        rule_id="androguard.rule.sms",
        issue_key="android.permission.READ_SMS",
    )
    # The evidence is cited by its items; the finding itself names no report.
    finding.evidence = [
        {
            "type": "manifest",
            "identifier": "AndroidManifest.xml",
            "raw_output_object_id": "raw-manifest",
        },
        {"type": "dex", "identifier": "classes.dex", "raw_output_object_id": "raw-dex"},
    ]
    finding.raw_output_object_id = None
    db.add(finding)
    await db.commit()

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    contributions = await list_score_contributions(db, triage_score_id=score.id)
    assert contributions[0].state == "included"
    assert contributions[0].evidence_references == ["raw-dex", "raw-manifest"]


async def test_the_score_warning_names_the_score_it_was_actually_given(db, case) -> None:
    """A fixed '0.0' in the warning would be false whenever a module recorded findings."""
    artifact = _artifact(case.id)
    analysis = _analysis(case.id, artifact, engines={"androguard": "3.3.5"})
    db.add(artifact)
    db.add(analysis)
    await db.flush()
    engine_run = _engine_run(
        analysis, artifact, engine="androguard", outcome=EngineOutcome.TOOL_FAILURE
    )
    db.add(engine_run)
    await db.flush()
    db.add(
        _finding(
            analysis,
            artifact,
            engine_run,
            finding_id="1" * 64,
            engine="androguard",
            rule_id="androguard.rule.sms",
            issue_key="android.permission.READ_SMS",
        )
    )
    await db.commit()

    score, _, _ = await compute_analysis_surface(
        db, analysis_run_id=analysis.id, created_by="analyst"
    )
    assert score.score > 0
    warning = next(w for w in score.warnings if "no analysis module completed" in w)
    assert f"triage priority of {score.score}" in warning
    assert "0.0" not in warning.split("triage priority of")[1].split(".")[0]
