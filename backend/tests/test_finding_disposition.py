"""Tests for the analyst's disposition of a finding (Phase 11, Slice J).

The rules under test:

* the **finding is never rewritten** — the engine's observation and its
  payload stay exactly as they were;
* the **history is append-only** — a change of mind is a new record that
  names the one it replaced, and nothing is erased;
* a **rejection or an acceptance has to be justified**;
* the decision is **scoped to the case** — another principal's finding is
  not found;
* the decision is **audited**.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from uuid import UUID

import pytest
from droidtrace.artifact_store.factory import reset_artifact_store
from droidtrace.db.models import AuditAction, AuditEvent, Finding
from droidtrace.db.session import async_session_maker, close_db
from droidtrace.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

OWNER_KEY = "owner-test-key"
OTHER_KEY = "other-test-key"
OWNER = {"X-API-Key": OWNER_KEY}
OTHER = {"X-API-Key": OTHER_KEY}

FINDING_ID = "1" * 64


@pytest.fixture(autouse=True)
def configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEYS", f"owner:{OWNER_KEY},other:{OTHER_KEY}")
    monkeypatch.setenv("API_KEY_ROLES", "owner=analyst,other=analyst")


@pytest.fixture(autouse=True)
async def cleanup() -> AsyncIterator[None]:
    reset_artifact_store()
    yield
    await close_db()
    reset_artifact_store()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


async def _job_with_a_finding(
    client: AsyncClient, headers: dict[str, str] = OWNER
) -> tuple[UUID, str]:
    """A case, an artifact, an analysis run and one finding in it."""
    from datetime import UTC, datetime

    from droidtrace.db.models import (
        AnalysisRun,
        AnalysisRunStatus,
        Artifact,
        EngineOutcome,
        EngineRun,
        EngineRunStatus,
        ErrorCategory,
    )

    case = await client.post("/api/v1/cases", json={"name": "a case"}, headers=headers)
    case_id = UUID(case.json()["id"])

    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        manifest = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2020, 1, 1, 0, 0, 0))
        archive.writestr(manifest, "<?xml version='1.0' encoding='utf-8'?><manifest/>")
    uploaded = await client.post(
        f"/api/v1/artifacts/upload?case_id={case_id}",
        files={"file": ("a.apk", io.BytesIO(buffer.getvalue()), "application/zip")},
        headers=headers,
    )
    artifact_id = UUID(uploaded.json()["id"])

    async with async_session_maker() as session:
        artifact = await session.get(Artifact, artifact_id)
        assert artifact is not None
        run = AnalysisRun(
            case_id=case_id,
            artifact_id=artifact_id,
            status=AnalysisRunStatus.SUCCEEDED,
            requested_by="owner",
        )
        session.add(run)
        await session.flush()
        engine_run = EngineRun(
            analysis_run_id=run.id,
            artifact_id=artifact_id,
            engine="androguard",
            engine_version="3.3.5",
            ruleset_version="androguard-rules-1.0",
            config_digest="c" * 64,
            idempotency_key=uuid.uuid4().hex,
            status=EngineRunStatus.SUCCEEDED,
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            error_category=ErrorCategory.NONE,
        )
        session.add(engine_run)
        await session.flush()
        finding = Finding(
            id=uuid.uuid4(),
            analysis_run_id=run.id,
            engine_run_id=engine_run.id,
            artifact_id=artifact_id,
            contract_version="1.0",
            normalizer_version="1.0.0",
            finding_id=FINDING_ID,
            engine="androguard",
            engine_version="3.3.5",
            rule_id="androguard.rule.sms",
            title="an observation",
            category="permission",
            severity="high",
            evidence_strength="single_source",
            evidence_classification="observed",
            confidence=0.8,
            source_artifact_sha256=artifact.sha256,
            evidence=[{"type": "manifest", "identifier": "m.xml"}],
            issue_key="android.permission.READ_SMS",
            observed_at=datetime.now(UTC),
            provenance={},
            tags=[],
            mitre_attack=[],
            triage_status="unreviewed",
        )
        session.add(finding)
        await session.commit()
        return run.id, finding.finding_id


class TestDisposition:
    async def test_the_analyst_records_a_decision(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        response = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "confirmed", "note": "reproduced by hand"},
            headers=OWNER,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["status"] == "confirmed"
        assert body["previous_status"] is None
        assert body["actor"] == "owner"
        assert body["note"] == "reproduced by hand"

    async def test_the_finding_is_not_rewritten(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        before = await client.get(f"/api/v1/analysis/jobs/{job_id}/findings", headers=OWNER)
        await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "rejected", "reason": "a false positive in this family"},
            headers=OWNER,
        )
        after = await client.get(f"/api/v1/analysis/jobs/{job_id}/findings", headers=OWNER)
        assert (
            before.json()["items"] == after.json()["items"]
        ), "the analyst's decision changed the engine's finding"

    async def test_a_change_of_mind_names_the_decision_it_replaces(
        self, client: AsyncClient
    ) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "rejected", "reason": "looked wrong at first"},
            headers=OWNER,
        )
        second = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "confirmed", "note": "reproduced after all"},
            headers=OWNER,
        )
        assert second.status_code == 200
        assert second.json()["previous_status"] == "rejected"

        history = await client.get(f"/api/v1/analysis/jobs/{job_id}/dispositions", headers=OWNER)
        assert history.status_code == 200
        items = history.json()
        assert len(items) == 2
        assert [item["status"] for item in items] == ["rejected", "confirmed"]

    async def test_a_rejection_without_a_reason_is_refused(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        response = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "rejected"},
            headers=OWNER,
        )
        assert response.status_code == 400
        assert "reason" in response.json()["message"]

    async def test_a_confirmation_needs_no_reason(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        response = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "confirmed"},
            headers=OWNER,
        )
        assert response.status_code == 200

    async def test_an_unknown_status_is_refused(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        response = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "probably_bad"},
            headers=OWNER,
        )
        assert response.status_code == 400

    async def test_another_principal_cannot_decide(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        response = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "confirmed"},
            headers=OTHER,
        )
        assert response.status_code == 404

    async def test_another_principal_cannot_read_the_history(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "confirmed"},
            headers=OWNER,
        )
        response = await client.get(f"/api/v1/analysis/jobs/{job_id}/dispositions", headers=OTHER)
        assert response.status_code == 404

    async def test_the_decision_is_audited(self, client: AsyncClient) -> None:
        job_id, finding_id = await _job_with_a_finding(client)
        await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{finding_id}/disposition",
            json={"status": "confirmed"},
            headers=OWNER,
        )
        async with async_session_maker() as session:
            result = await session.execute(
                select(AuditEvent).where(AuditEvent.action == AuditAction.FINDING_DISPOSITION)
            )
            events = list(result.scalars().all())
        assert len(events) == 1
        assert events[0].actor == "owner"
        assert events[0].details["finding_id"] == finding_id

    async def test_a_decision_about_a_finding_that_does_not_exist_is_refused(
        self, client: AsyncClient
    ) -> None:
        job_id, _ = await _job_with_a_finding(client)
        response = await client.post(
            f"/api/v1/analysis/jobs/{job_id}/findings/{'9' * 64}/disposition",
            json={"status": "confirmed"},
            headers=OWNER,
        )
        assert response.status_code == 400
