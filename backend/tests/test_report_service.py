"""Tests for the JSON report service (Phase 13, Slice B).

A report is a view of saved, authorized evidence: it never re-runs an
engine, never rewrites a finding, and nothing it reports was not already
stored. These tests cover assembly, digest integrity, regeneration from a
saved row, and the case boundary.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from uuid import UUID

import pytest
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
    ReportRecord,
)
from droidtrace.services.authorization import Principal
from droidtrace.services.errors import ResourceNotFoundError
from droidtrace.services.report_schema import report_digest
from droidtrace.services.report_service import build_report, get_latest_report_for_run
from fastapi import HTTPException
from sqlalchemy import select

PRINCIPAL = Principal(
    user_id="test-user",
    roles=frozenset({"analyst"}),
    auth_method="test",
    authenticated=True,
)


async def _seed(db, *, case_id, owned_by: str = "test-user") -> tuple[UUID, UUID, UUID]:
    """A completed analysis with one finding, owned by ``owned_by``."""
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case_id,
        object_id=uuid.uuid4().hex,
        sha256=uuid.uuid4().hex * 2,
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    analysis = AnalysisRun(
        id=uuid.uuid4(),
        case_id=case_id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        engine_versions={"androguard": "3.3.5"},
        requested_by=owned_by,
    )
    db.add(artifact)
    await db.flush()
    db.add(analysis)
    await db.flush()
    engine_run = EngineRun(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        artifact_id=artifact.id,
        engine="androguard",
        engine_version="3.3.5",
        ruleset_version="androguard-rules-1.0",
        config_digest="c" * 64,
        idempotency_key=uuid.uuid4().hex,
        status=EngineRunStatus.SUCCEEDED,
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        error_category=ErrorCategory.NONE,
        coverage={"dex_classes": 1.0},
        errors=[],
        skipped_reasons=[],
    )
    db.add(engine_run)
    await db.flush()
    db.add(
        Finding(
            id=uuid.uuid4(),
            analysis_run_id=analysis.id,
            engine_run_id=engine_run.id,
            artifact_id=artifact.id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id="1" * 64,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            rule_id="androguard.rule.sms",
            title="an observation",
            category="permission",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            confidence=0.8,
            source_artifact_sha256=artifact.sha256,
            evidence=[
                {"type": "manifest", "identifier": "manifest.xml", "raw_output_object_id": "raw-1"}
            ],
            issue_key="android.permission.READ_SMS",
            observed_at=datetime.now(UTC),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
            raw_output_object_id="raw-1",
        )
    )
    await db.commit()
    return case_id, analysis.id, artifact.id


@pytest.fixture
async def case(db):
    row = Case(id=uuid.uuid4(), name="a case", created_by="test-user")
    db.add(row)
    await db.commit()
    return row


async def test_build_report_produces_a_digest_addressed_report(db, case):
    _, run_id, _ = await _seed(db, case_id=case.id)
    report, row = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    # The digest is a 64-char hex string and matches the serializer.
    assert len(report.digest) == 64
    int(report.digest, 16)
    assert report.report_id
    assert report.schema_version == "1.0"
    assert str(report.analysis_run_id) == str(run_id)
    assert report.case.case_id == str(case.id)
    assert report.artifact.sha256
    assert len(report.findings) == 1
    assert report.findings[0].finding_id == "1" * 64
    assert report_digest(report) == report.digest
    # The saved row carries the same digest.
    assert row.digest == report.digest
    assert row.report_id == report.report_id


async def test_regenerating_from_the_saved_row_reproduces_the_digest(db, case):
    _, run_id, _ = await _seed(db, case_id=case.id)
    report, _ = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    rehydrated = await get_latest_report_for_run(db, analysis_run_id=run_id, principal=PRINCIPAL)
    assert rehydrated is not None
    assert rehydrated.report_id == report.report_id
    assert rehydrated.digest == report.digest
    assert rehydrated.findings[0].finding_id == report.findings[0].finding_id


OTHER_PRINCIPAL = Principal(
    user_id="other-user",
    roles=frozenset({"analyst"}),
    auth_method="test",
    authenticated=True,
)


async def test_another_principal_cannot_read_a_report(db, case):
    _, run_id, _ = await _seed(db, case_id=case.id)
    with pytest.raises(HTTPException) as exc:
        await build_report(
            db,
            case_id=case.id,
            analysis_run_id=run_id,
            principal=OTHER_PRINCIPAL,
            created_by="other-user",
        )
    assert exc.value.status_code == 404


async def test_a_run_of_another_case_is_not_found(db, case):
    other_case = Case(id=uuid.uuid4(), name="another case", created_by="test-user")
    db.add(other_case)
    await db.commit()
    _, run_id, _ = await _seed(db, case_id=case.id)
    with pytest.raises(ResourceNotFoundError):
        await build_report(
            db,
            case_id=other_case.id,
            analysis_run_id=run_id,
            principal=PRINCIPAL,
            created_by="test-user",
        )


async def test_a_case_without_an_artifact_still_reports(db, case):
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case.id,
        object_id=uuid.uuid4().hex,
        sha256=uuid.uuid4().hex * 2,
        size_bytes=1024,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.STAGING,
        acquired_by="test",
    )
    db.add(artifact)
    await db.flush()
    run = AnalysisRun(
        id=uuid.uuid4(),
        case_id=case.id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        engine_versions={},
        requested_by="test-user",
    )
    db.add(run)
    await db.commit()
    report, _ = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run.id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    assert report.artifact.sha256 == artifact.sha256
    assert report.findings == []
    assert report.triage_score is None
    assert report.opacity is None
    assert report.coverage is None


async def test_digest_changes_when_evidence_changes(db, case):
    _, run_id, _ = await _seed(db, case_id=case.id)
    first, _ = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    # Add a second finding: the digest must change.
    # Find the real artifact by re-seeding is complex; instead build a second
    # run with an extra finding and compare.
    _, run_id_b, _ = await _seed(db, case_id=case.id)
    # Add an extra finding to run b.
    runs_b = await db.execute(select(EngineRun).where(EngineRun.analysis_run_id == run_id_b))
    engine_run_b = runs_b.scalars().first()
    artifact_b = await db.get(Artifact, engine_run_b.artifact_id)
    db.add(
        Finding(
            id=uuid.uuid4(),
            analysis_run_id=run_id_b,
            engine_run_id=engine_run_b.id,
            artifact_id=artifact_b.id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id="2" * 64,
            engine="androguard",
            engine_version="3.3.5",
            rule_id="androguard.rule.sms",
            title="a second observation",
            category="permission",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            source_artifact_sha256=artifact_b.sha256,
            evidence=[],
            issue_key="android.permission.READ_CONTACTS",
            observed_at=datetime.now(UTC),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
        )
    )
    await db.commit()
    second, _ = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id_b,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    assert first.digest != second.digest
    assert len(second.findings) == 2


__all__ = []


async def test_regenerating_over_an_unchanged_snapshot_is_idempotent(db, case):
    """The content identity deduplicates: one snapshot, one report row."""
    _, run_id, _ = await _seed(db, case_id=case.id)
    first, first_row = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    second, second_row = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="someone-else",
    )
    assert second_row.id == first_row.id
    assert second.report_id == first.report_id
    assert second.digest == first.digest

    result = await db.execute(select(ReportRecord).where(ReportRecord.analysis_run_id == run_id))
    assert len(list(result.scalars().all())) == 1


async def test_saved_report_survives_changed_evidence(db, case):
    """Reading a saved report never re-interprets current evidence."""
    _, run_id, artifact_id = await _seed(db, case_id=case.id)
    saved, _ = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )

    engine_result = await db.execute(select(EngineRun).where(EngineRun.analysis_run_id == run_id))
    engine_run = engine_result.scalars().first()
    db.add(
        Finding(
            id=uuid.uuid4(),
            analysis_run_id=run_id,
            engine_run_id=engine_run.id,
            artifact_id=artifact_id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id="9" * 64,
            engine="androguard",
            engine_version="3.3.5",
            rule_id="androguard.rule.later",
            title="a later observation",
            category="manifest",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            source_artifact_sha256="a" * 64,
            evidence=[],
            issue_key="android.permission.LATER",
            observed_at=datetime.now(UTC),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
        )
    )
    await db.commit()

    from droidtrace.services.report_service import get_report

    reread = await get_report(db, report_id=saved.report_id, principal=PRINCIPAL)
    assert reread is not None
    assert reread.digest == saved.digest
    assert [f.finding_id for f in reread.findings] == [f.finding_id for f in saved.findings]

    regenerated, _ = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    assert regenerated.digest != saved.digest
    assert len(regenerated.findings) == 2


async def test_a_tampered_saved_payload_is_refused(db, case):
    from droidtrace.services.report_service import ReportIntegrityError, rehydrate_report

    _, run_id, _ = await _seed(db, case_id=case.id)
    _, row = await build_report(
        db,
        case_id=case.id,
        analysis_run_id=run_id,
        principal=PRINCIPAL,
        created_by="test-user",
    )
    tampered = dict(row.payload)
    tampered["findings"] = []
    row.payload = tampered
    await db.commit()
    await db.refresh(row)

    with pytest.raises(ReportIntegrityError):
        await rehydrate_report(row)
