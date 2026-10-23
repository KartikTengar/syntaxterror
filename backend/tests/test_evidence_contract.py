"""The normalized evidence contract (Phase 04).

These tests drive the persistence and the HTTP surface of the evidence
contract: the findings a worker reports, the groups they form, the preserved
raw reports and the re-normalization of a stored report with another
normalizer version.

The raw report is the evidence. Everything here checks that it is preserved,
that it is linked to the observation it produced, and that a new
normalization never destroys the previous one.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from droidtrace.db.models import (
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunReport,
    Finding,
    FindingGroup,
    FindingGroupMember,
    NormalizationRun,
)
from droidtrace.services.analysis_service import (
    EngineRequest,
    JobRequest,
    claim_task,
    complete_task,
    submit_job,
)
from droidtrace.services.authorization import LOCAL_PRINCIPAL
from droidtrace.services.evidence_service import (
    FindingValidationError,
    renormalize_report,
)
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.integration

WORKER_TOKEN = "test-worker-token"

#: The captured reports of the real engines.
_FIXTURES = Path(__file__).resolve().parents[2] / "worker" / "tests" / "fixtures" / "engine_outputs"


@pytest.fixture(autouse=True)
def _worker_token(monkeypatch) -> None:
    monkeypatch.setenv("WORKER_API_TOKEN", WORKER_TOKEN)


def _fixture(name: str) -> bytes:
    return (_FIXTURES / name).read_bytes()


async def _make_case_and_artifact(db: AsyncSession) -> tuple[UUID, UUID]:
    case = Case(name=f"case-{uuid.uuid4().hex[:8]}", tags=[])
    db.add(case)
    await db.flush()
    artifact = Artifact(
        case_id=case.id,
        object_id=uuid.uuid4().hex,
        sha256=uuid.uuid4().hex * 2,
        size_bytes=64,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    db.add(artifact)
    await db.commit()
    return case.id, artifact.id


async def _make_task(db: AsyncSession, engine: str = "androguard") -> EngineRun:
    """A claimed task, ready to receive a result."""
    case_id, artifact_id = await _make_case_and_artifact(db)
    outcome = await submit_job(
        db,
        JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[EngineRequest(engine=engine, engine_version="1.0.0")],
            requested_by=LOCAL_PRINCIPAL.user_id,
        ),
        LOCAL_PRINCIPAL,
    )
    claim = await claim_task(db, outcome.tasks[0].id, "worker-test")
    return await db.get(EngineRun, claim.engine_run_id)  # type: ignore[return-value]


def _normalized_finding(**overrides) -> dict:
    """A finding that satisfies the contract."""
    payload = {
        "schema_version": "1.0",
        "normalizer_version": "1.0.0",
        "finding_id": "a" * 64,
        "rule_id": "androguard.observation.permission",
        "title": "The application declares the permission android.permission.INTERNET",
        "category": "permission",
        "severity": "info",
        "evidence_strength": "confirmed",
        "evidence_classification": "observed",
        "engine": "androguard",
        "engine_version": "3.3.5",
        "source_artifact": {"sha256": "b" * 64},
        "issue_key": "permission:android.permission.internet",
        "observed_at": datetime.now(UTC).isoformat(),
        "provenance": {
            "engine": "androguard",
            "engine_version": "3.3.5",
            "raw_output_format": "droidtrace.androguard.report/1.0",
            "raw_output_object_id": "raw-object",
            "raw_output_sha256": "c" * 64,
        },
    }
    payload.update(overrides)
    return payload


# --- the persistence of the findings ----------------------------------------


async def test_the_findings_of_a_task_are_stored(db: AsyncSession) -> None:
    task = await _make_task(db)
    finding = _normalized_finding()

    await complete_task(
        db,
        task.id,
        (await _claim_token(db, task.id)),
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"finding_id": finding["finding_id"]}],
        findings=[finding],
        raw_output_object_id="raw-object",
        raw_output_sha256="c" * 64,
        raw_output_format="droidtrace.androguard.report/1.0",
        adapter_version="1.0.0",
        normalizer_version="1.0.0",
        coverage={"manifest": 1.0},
    )

    stored = await _findings(db, task.analysis_run_id)
    assert len(stored) == 1
    row = stored[0]
    assert row.finding_id == finding["finding_id"]
    assert row.engine == "androguard"
    assert row.source_artifact_sha256 == "b" * 64
    assert row.normalizer_version == "1.0.0"
    assert row.contract_version == "1.0"
    assert row.raw_output_object_id == "raw-object"
    assert row.triage_status == "unreviewed"


async def test_a_finding_that_does_not_satisfy_the_contract_is_refused(
    db: AsyncSession,
) -> None:
    """A broken finding is never stored as if it were a real one."""
    task = await _make_task(db)
    broken = _normalized_finding()
    del broken["finding_id"]

    await complete_task(
        db,
        task.id,
        (await _claim_token(db, task.id)),
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"title": "x"}],
        findings=[broken],
    )
    stored = await _findings(db, task.analysis_run_id)
    assert stored == []


async def test_a_retry_replaces_the_findings_of_the_task(db: AsyncSession) -> None:
    """A retry must not duplicate the findings of the attempt before it."""
    from droidtrace.services.evidence_service import store_findings

    task = await _make_task(db)
    finding = _normalized_finding()

    await store_findings(db, task=task, payloads=[finding])
    await store_findings(db, task=task, payloads=[finding])
    stored = await _findings(db, task.analysis_run_id)
    assert len(stored) == 1


async def test_a_retry_keeps_the_findings_of_another_normalizer_version(
    db: AsyncSession,
) -> None:
    """Two representations of the same task can coexist."""
    from droidtrace.services.evidence_service import store_findings

    task = await _make_task(db)
    finding = _normalized_finding()
    await store_findings(db, task=task, payloads=[finding], normalizer_version="1.0.0")
    await store_findings(
        db,
        task=task,
        payloads=[_normalized_finding(normalizer_version="1.1.0")],
        normalizer_version="1.1.0",
    )
    stored = await _findings(db, task.analysis_run_id)
    assert len(stored) == 2
    assert {row.normalizer_version for row in stored} == {"1.0.0", "1.1.0"}


async def test_the_coverage_of_the_job_is_the_coverage_of_its_tasks(
    db: AsyncSession,
) -> None:
    task = await _make_task(db)
    await complete_task(
        db,
        task.id,
        (await _claim_token(db, task.id)),
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"x": 1}],
        findings=[_normalized_finding()],
        coverage={"manifest": 1.0, "dex_classes": 0.5},
    )
    from droidtrace.db.models import AnalysisRun

    job = await db.get(AnalysisRun, task.analysis_run_id)
    assert job is not None
    assert job.coverage == {"manifest": 1.0, "dex_classes": 0.5}


# --- the groups ---------------------------------------------------------------


async def test_two_engines_that_report_the_same_issue_form_a_group(
    db: AsyncSession,
) -> None:
    """The group is a view; the observations keep their own rows."""
    case_id, artifact_id = await _make_case_and_artifact(db)
    outcome = await submit_job(
        db,
        JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[
                EngineRequest(engine="androguard", engine_version="3.3.5"),
                EngineRequest(engine="quark", engine_version="26.10.1"),
            ],
            requested_by=LOCAL_PRINCIPAL.user_id,
        ),
        LOCAL_PRINCIPAL,
    )

    first = _normalized_finding(
        engine="androguard",
        finding_id="1" * 64,
        issue_key="permission:android.permission.internet",
    )
    second = _normalized_finding(
        engine="quark",
        finding_id="2" * 64,
        issue_key="permission:android.permission.internet",
        rule_id="quark.rule.00153",
    )

    for task, finding in zip(outcome.tasks, (first, second), strict=True):
        claim = await claim_task(db, task.id, "worker-test")
        await complete_task(
            db,
            task.id,
            claim.dispatch_token,
            "worker-test",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            findings_summary=[{"finding_id": finding["finding_id"]}],
            findings=[finding],
        )

    groups = await _groups(db, outcome.job.id)
    assert len(groups) == 1
    group = groups[0]
    assert group.kind == "cross_engine_agreement"
    assert sorted(group.distinct_engines) == ["androguard", "quark"]
    # Cross-engine agreement is corroboration, not a confirmation.
    assert group.constitutes_confirmation is False

    members = await _members(db, group.id)
    assert len(members) == 2
    # The observations themselves are still there.
    findings = await _findings(db, outcome.job.id)
    assert len(findings) == 2


async def test_different_issues_are_not_merged(db: AsyncSession) -> None:
    task = await _make_task(db)
    await complete_task(
        db,
        task.id,
        (await _claim_token(db, task.id)),
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"a": 1}, {"b": 2}],
        findings=[
            _normalized_finding(
                finding_id="1" * 64,
                issue_key="permission:android.permission.internet",
            ),
            _normalized_finding(
                finding_id="2" * 64,
                issue_key="permission:android.permission.read_sms",
                rule_id="androguard.observation.permission.other",
            ),
        ],
    )
    groups = await _groups(db, task.analysis_run_id)
    assert groups == []


# --- the preserved raw reports --------------------------------------------------


async def test_the_raw_report_is_linked_to_the_task(db: AsyncSession, client: AsyncClient) -> None:
    """The preserved report is linked to the task, the engine and the tool."""
    task = await _make_task(db)
    raw = _fixture("apkid-insecure.json")
    digest = hashlib.sha256(raw).hexdigest()

    upload = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(task.artifact_id),
            "engine": "apkid",
            "engine_version": "2.1.3",
            "engine_run_id": str(task.id),
            "attempt_number": 1,
            "raw_output_format": "apkid.json/1.0",
            "raw_output_sha256": digest,
            "adapter_version": "1.0.0",
            "tool_version": "2.1.3",
            "normalizer_version": "1.0.0",
        },
        content=raw,
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert upload.status_code == 200, upload.text
    stored = upload.json()
    assert stored["sha256"] == digest

    reports = await _reports(db, task.id)
    assert len(reports) == 1
    report = reports[0]
    assert report.raw_output_object_id == stored["object_id"]
    assert report.raw_output_sha256 == digest
    assert report.raw_output_format == "apkid.json/1.0"
    assert report.engine == "apkid"
    assert report.tool_version == "2.1.3"
    assert report.adapter_version == "1.0.0"
    assert report.artifact_id == task.artifact_id


async def test_a_report_whose_digest_does_not_match_is_refused(
    db: AsyncSession, client: AsyncClient
) -> None:
    """The bytes that arrived must be the bytes the worker analysed."""
    task = await _make_task(db)
    raw = _fixture("apkid-insecure.json")
    response = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(task.artifact_id),
            "engine": "apkid",
            "engine_version": "2.1.3",
            "engine_run_id": str(task.id),
            "raw_output_format": "apkid.json/1.0",
            "raw_output_sha256": "d" * 64,
        },
        content=raw,
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert response.status_code == 400
    assert await _reports(db, task.id) == []


# --- the re-normalization -------------------------------------------------------


async def test_a_report_can_be_normalized_again_with_another_version(
    db: AsyncSession, client: AsyncClient
) -> None:
    """The artifact is not scanned again; the report is read again."""
    task = await _make_task(db)
    raw = _fixture("apkid-insecure.json")
    digest = hashlib.sha256(raw).hexdigest()

    # The report is preserved as a derived artifact of the analysed artifact.
    upload = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(task.artifact_id),
            "engine": "apkid",
            "engine_version": "2.1.3",
            "engine_run_id": str(task.id),
            "attempt_number": 1,
            "raw_output_format": "apkid.json/1.0",
            "raw_output_sha256": digest,
            "adapter_version": "1.0.0",
            "normalizer_version": "1.0.0",
        },
        content=raw,
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert upload.status_code == 200, upload.text
    stored = upload.json()

    await complete_task(
        db,
        task.id,
        (await _claim_token(db, task.id)),
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"x": 1}],
        findings=[_normalized_finding()],
        raw_output_object_id=stored["object_id"],
        raw_output_sha256=digest,
        raw_output_format="apkid.json/1.0",
    )

    before = await _findings(db, task.analysis_run_id)
    assert len(before) == 1

    response = await client.post(
        f"/api/v1/analysis/engine-runs/{task.id}/renormalize",
        json={"normalizer_version": "1.1.0"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "succeeded"
    assert payload["normalizer_version"] == "1.1.0"
    assert payload["raw_output_sha256"] == digest
    assert payload["findings_created"] >= 1

    after = await _findings(db, task.analysis_run_id)
    # The previous representation is preserved, and the new one is added.
    assert len(after) == len(before) + payload["findings_created"]
    versions = {row.normalizer_version for row in after}
    assert versions == {"1.0.0", "1.1.0"}

    normalizations = await _normalizations(db, task.id)
    assert len(normalizations) == 1
    assert normalizations[0].status == "succeeded"


async def test_a_failed_re_normalization_destroys_nothing(
    db: AsyncSession, client: AsyncClient
) -> None:
    """A report that cannot be read leaves the previous one untouched."""
    task = await _make_task(db)
    raw = _fixture("apkid-malformed.json")
    digest = hashlib.sha256(raw).hexdigest()

    upload = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(task.artifact_id),
            "engine": "apkid",
            "engine_version": "2.1.3",
            "engine_run_id": str(task.id),
            "raw_output_format": "apkid.json/1.0",
            "raw_output_sha256": digest,
        },
        content=raw,
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert upload.status_code == 200

    await complete_task(
        db,
        task.id,
        (await _claim_token(db, task.id)),
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"x": 1}],
        findings=[_normalized_finding()],
        raw_output_object_id=upload.json()["object_id"],
        raw_output_sha256=digest,
        raw_output_format="apkid.json/1.0",
    )
    before = await _findings(db, task.analysis_run_id)

    response = await client.post(
        f"/api/v1/analysis/engine-runs/{task.id}/renormalize",
        json={"normalizer_version": "1.1.0"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "failed"
    assert payload["findings_created"] == 0

    after = await _findings(db, task.analysis_run_id)
    assert len(after) == len(before)


async def test_an_unknown_normalizer_version_is_refused(db: AsyncSession) -> None:
    task = await _make_task(db)
    with pytest.raises(FindingValidationError):
        await renormalize_report(
            db,
            engine_run_id=task.id,
            normalizer_version="9.9.9",
            actor="tester",
        )


async def test_a_task_without_a_report_cannot_be_normalized_again(
    db: AsyncSession,
) -> None:
    task = await _make_task(db)
    with pytest.raises(FindingValidationError):
        await renormalize_report(
            db,
            engine_run_id=task.id,
            normalizer_version="1.1.0",
            actor="tester",
        )


# --- the public surface ----------------------------------------------------------


async def test_the_findings_of_a_job_are_published(db: AsyncSession, client: AsyncClient) -> None:
    case_id, artifact_id = await _make_case_and_artifact(db)
    outcome = await submit_job(
        db,
        JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[EngineRequest(engine="androguard", engine_version="3.3.5")],
            requested_by=LOCAL_PRINCIPAL.user_id,
        ),
        LOCAL_PRINCIPAL,
    )
    task = outcome.tasks[0]
    claim = await claim_task(db, task.id, "worker-test")
    finding = _normalized_finding()
    await complete_task(
        db,
        task.id,
        claim.dispatch_token,
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"finding_id": finding["finding_id"]}],
        findings=[finding],
        raw_output_object_id="raw-object",
        raw_output_sha256="c" * 64,
        raw_output_format="droidtrace.androguard.report/1.0",
    )

    response = await client.get(f"/api/v1/analysis/jobs/{outcome.job.id}/findings")
    assert response.status_code == 200
    payload = response.json()
    assert payload["contract_version"] == "1.0"
    assert payload["total"] == 1
    item = payload["items"][0]
    assert item["finding_id"] == finding["finding_id"]
    assert item["severity"] == "info"
    assert item["source_artifact_sha256"] == "b" * 64
    assert item["raw_output_object_id"] == "raw-object"
    # The engine's own opinion is kept apart from the normalized values.
    assert item["native_severity"] is None
    assert item["native_score"] is None
    assert item["evidence_classification"] == "observed"


async def test_the_groups_of_a_job_are_published(db: AsyncSession, client: AsyncClient) -> None:
    case_id, artifact_id = await _make_case_and_artifact(db)
    outcome = await submit_job(
        db,
        JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[EngineRequest(engine="androguard", engine_version="3.3.5")],
            requested_by=LOCAL_PRINCIPAL.user_id,
        ),
        LOCAL_PRINCIPAL,
    )
    task = outcome.tasks[0]
    claim = await claim_task(db, task.id, "worker-test")
    await complete_task(
        db,
        task.id,
        claim.dispatch_token,
        "worker-test",
        outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        findings_summary=[{"a": 1}, {"b": 2}],
        findings=[
            _normalized_finding(finding_id="1" * 64),
            _normalized_finding(finding_id="2" * 64, issue_key="permission:other"),
        ],
    )
    response = await client.get(f"/api/v1/analysis/jobs/{outcome.job.id}/finding-groups")
    assert response.status_code == 200
    assert response.json()["total"] == 0


# --- helpers ----------------------------------------------------------------------


async def _claim_token(db: AsyncSession, engine_run_id: UUID) -> str:
    """The fencing token of the running task."""
    task = await db.get(EngineRun, engine_run_id)
    assert task is not None
    if task.dispatch_token is None:
        claim = await claim_task(db, engine_run_id, "worker-test")
        return claim.dispatch_token
    return task.dispatch_token


async def _findings(db: AsyncSession, analysis_run_id: UUID) -> list[Finding]:
    from sqlalchemy import select

    stmt = select(Finding).where(Finding.analysis_run_id == analysis_run_id)
    return list((await db.execute(stmt)).scalars().all())


async def _groups(db: AsyncSession, analysis_run_id: UUID) -> list[FindingGroup]:
    from sqlalchemy import select

    stmt = select(FindingGroup).where(FindingGroup.analysis_run_id == analysis_run_id)
    return list((await db.execute(stmt)).scalars().all())


async def _members(db: AsyncSession, group_id: UUID) -> list[FindingGroupMember]:
    from sqlalchemy import select

    stmt = select(FindingGroupMember).where(FindingGroupMember.group_id == group_id)
    return list((await db.execute(stmt)).scalars().all())


async def _reports(db: AsyncSession, engine_run_id: UUID) -> list[EngineRunReport]:
    from sqlalchemy import select

    stmt = select(EngineRunReport).where(EngineRunReport.engine_run_id == engine_run_id)
    return list((await db.execute(stmt)).scalars().all())


async def _normalizations(db: AsyncSession, engine_run_id: UUID) -> list[NormalizationRun]:
    from sqlalchemy import select

    stmt = select(NormalizationRun).where(NormalizationRun.engine_run_id == engine_run_id)
    return list((await db.execute(stmt)).scalars().all())


# --- the generated copies ------------------------------------------------------


def test_the_contract_copies_are_in_sync_with_their_source() -> None:
    """The contract has exactly one source of truth.

    The backend and the worker each carry a *generated* copy of the shared
    contract. A copy that was edited by hand would make the two components
    disagree about what a finding is, so the drift is a test failure.
    """
    import importlib.util
    from pathlib import Path

    repository = Path(__file__).resolve().parents[2]
    script = repository / "scripts" / "generate_evidence_contract.py"
    assert script.is_file()

    spec = importlib.util.spec_from_file_location("generate_evidence_contract", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    problems = module.check()
    assert problems == [], "the evidence contract copies are out of sync"


def test_the_published_schema_is_the_schema_of_the_models() -> None:
    """The JSON Schema describes the same contract as the models."""
    from pathlib import Path

    from droidtrace_evidence.schema import build_schema

    repository = Path(__file__).resolve().parents[2]
    published = repository / "shared" / "evidence-contracts" / "evidence-contract-v1.schema.json"
    assert published.is_file()
    assert json.loads(published.read_text(encoding="utf-8")) == build_schema()
