"""Tests for the Phase 10 API (Phase 10 Slice H).

The API is where an analyst meets the three outputs, so these tests are
about what the response *says* as much as about what it contains:

* the three values are present separately and are never merged,
* a value is never presented without the interpretation and the
  limitations that keep it from being read as a probability,
* "not computed" is not "computed as zero",
* a case boundary is a boundary: another case's record is not found, not
  leaked.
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
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    ErrorCategory,
    Finding,
)
from sqlalchemy import select


async def _seed(db, *, case_id):
    """A completed analysis with one grouped pair of findings."""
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
        requested_by="test",
    )
    db.add(artifact)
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
    return analysis


@pytest.fixture
async def case(db):
    row = Case(id=uuid.uuid4(), name="a case")
    db.add(row)
    await db.commit()
    return row


async def test_a_case_without_an_analysis_surface_reports_three_empty_values(client, case):
    response = await client.get(f"/api/v1/scoring/cases/{case.id}")
    assert response.status_code == 200
    body = response.json()
    assert body["triage_score"] is None
    assert body["opacity"] is None
    assert body["coverage"] is None


async def test_computing_the_surface_returns_the_three_values_separately(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    response = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["triage_score"]["score"] > 0
    assert body["triage_score"]["band"]
    assert body["opacity"]["score"] is not None
    assert body["coverage"]["completed_module_percent"] == 100.0

    # The three are separate objects with separate meanings.
    assert body["triage_score"]["interpretation"] != body["opacity"]["interpretation"]
    assert body["opacity"]["interpretation"] != body["coverage"]["interpretation"]


async def test_the_score_response_carries_its_interpretation_and_limitations(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    response = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    score = response.json()["triage_score"]
    assert "not a probability" in score["interpretation"].lower()
    assert "provisional" in score["limitations"].lower()
    assert score["policy_digest"]
    assert score["policy_name"]


async def test_the_opacity_response_keeps_its_two_components_apart(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    response = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    opacity = response.json()["opacity"]
    assert "concealment_score" in opacity
    assert "limit_score" in opacity
    assert "not a claim about" in opacity["interpretation"].lower()


async def test_the_coverage_response_names_the_modules(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    response = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    coverage = response.json()["coverage"]
    modules = {module["module"]: module for module in coverage["modules"]}
    assert "androguard" in modules
    assert modules["androguard"]["state"] == "succeeded"
    assert "evasion" in coverage["not_integrated_engines"]


async def test_the_contributions_trace_to_their_evidence(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    computed = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    score_id = computed.json()["triage_score"]["id"]
    response = await client.get(f"/api/v1/scoring/cases/{case.id}/scores/{score_id}/contributions")
    assert response.status_code == 200
    page = response.json()
    assert page["total"] == 1
    assert page["truncated"] is False
    contributions = page["items"]
    assert len(contributions) == 1
    contribution = contributions[0]
    assert contribution["rule_id"] == "androguard.rule.sms"
    assert contribution["supporting_finding_ids"] == ["1" * 64]
    assert contribution["evidence_references"] == ["raw-1"]
    assert contribution["explanation"]
    assert contribution["state"] == "included"


async def test_computing_twice_returns_the_same_result(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    first = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    second = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    assert first.json()["triage_score"]["id"] == second.json()["triage_score"]["id"]

    from droidtrace.db.models import TriageScore

    stored = await db.execute(select(TriageScore))
    assert len(list(stored.scalars().all())) == 1


async def test_an_unknown_case_is_a_not_found(client):
    response = await client.get(f"/api/v1/scoring/cases/{uuid.uuid4()}")
    assert response.status_code == 404


async def test_an_analysis_run_of_another_case_is_not_found(client, db, case):
    """The cross-case boundary: not found, not forbidden."""
    from droidtrace.db.models import Case

    other = Case(id=uuid.uuid4(), name="another case")
    db.add(other)
    await db.commit()
    analysis = await _seed(db, case_id=other.id)

    response = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    assert response.status_code == 404


async def test_a_score_of_another_case_is_not_found(client, db, case):
    from droidtrace.db.models import Case, TriageScore

    other = Case(id=uuid.uuid4(), name="another case")
    db.add(other)
    await db.commit()
    analysis = await _seed(db, case_id=other.id)
    computed = await client.post(
        f"/api/v1/scoring/cases/{other.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    score_id = computed.json()["triage_score"]["id"]

    response = await client.get(f"/api/v1/scoring/cases/{case.id}/scores/{score_id}/contributions")
    assert response.status_code == 404

    assert await db.get(TriageScore, uuid.UUID(score_id)) is not None


async def test_the_surface_of_a_case_is_readable_after_computation(client, db, case):
    analysis = await _seed(db, case_id=case.id)
    await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    response = await client.get(f"/api/v1/scoring/cases/{case.id}")
    body = response.json()
    assert body["triage_score"] is not None
    assert body["opacity"] is not None
    assert body["coverage"] is not None
    assert body["triage_score"]["case_id"] == str(case.id)


async def test_a_malformed_finding_row_does_not_abort_the_request(client, db, case) -> None:
    """One bad row must cost the analyst that row, not the whole analysis.

    The refusal is reported in the score's warnings, so the reader knows
    that part of the evidence was not scored.
    """
    artifact = Artifact(
        id=uuid.uuid4(),
        case_id=case.id,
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
        case_id=case.id,
        artifact_id=artifact.id,
        status=AnalysisRunStatus.SUCCEEDED,
        engine_versions={"androguard": "3.3.5"},
        requested_by="test",
    )
    db.add(artifact)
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
    good = Finding(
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
    bad = Finding(
        id=uuid.uuid4(),
        analysis_run_id=analysis.id,
        engine_run_id=engine_run.id,
        artifact_id=artifact.id,
        contract_version="1.0",
        normalizer_version="1.0.0",
        finding_id="2" * 64,
        engine="androguard",
        engine_version="3.3.5",
        rule_id="androguard.rule.other",
        title="an observation",
        category="permission",
        severity="high",
        evidence_strength="single_source",
        evidence_classification="observed",
        # Outside the contract's 0..1 range.
        confidence=1.5,
        source_artifact_sha256=artifact.sha256,
        evidence=[
            {"type": "manifest", "identifier": "manifest.xml", "raw_output_object_id": "raw-1"}
        ],
        issue_key="android.permission.OTHER",
        observed_at=datetime.now(UTC),
        provenance={},
        tags=[],
        mitre_attack=[],
        triage_status="unreviewed",
    )
    db.add(good)
    db.add(bad)
    await db.commit()

    response = await client.post(
        f"/api/v1/scoring/cases/{case.id}/compute",
        json={"analysis_run_id": str(analysis.id)},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["triage_score"]["score"] > 0
    assert any(
        "does not satisfy the evidence contract" in warning
        for warning in body["triage_score"]["warnings"]
    )
