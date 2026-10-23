"""The analysis API and the internal worker interface (Phase 03).

These tests drive the HTTP surface, because the contract that matters is the
one a client and a worker see: status codes, error payloads, and the
guarantees that the internal interface is closed to anyone without the worker
token.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from droidtrace.api.v1 import analysis as analysis_api
from droidtrace.db.models import (
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
)
from droidtrace.db.session import async_session_maker
from droidtrace.queue.redis_queue import InMemoryJobQueue
from droidtrace.services.analysis_service import (
    EngineRequest,
    JobRequest,
    claim_task,
    complete_task,
    promote_retry_scheduled_tasks,
    recover_stale_tasks,
    submit_job,
)
from droidtrace.services.authorization import LOCAL_PRINCIPAL
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.integration

WORKER_TOKEN = "test-worker-token"


@pytest.fixture(autouse=True)
def _worker_token(monkeypatch) -> None:
    monkeypatch.setenv("WORKER_API_TOKEN", WORKER_TOKEN)


@pytest.fixture
def queue() -> InMemoryJobQueue:
    """Install an in-memory dispatch queue for the API."""
    instance = InMemoryJobQueue()
    analysis_api.set_queue(instance)
    return instance


async def _make_case_and_artifact(db: AsyncSession) -> tuple[UUID, UUID]:
    from droidtrace.db.models import Case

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


def _body(case_id: UUID, artifact_id: UUID, engines: list[str] | None = None) -> dict:
    return {
        "case_id": str(case_id),
        "artifact_id": str(artifact_id),
        "engines": [
            {
                "engine": engine,
                "engine_version": "1.0.0",
                "ruleset_version": "r1",
                "config_digest": uuid.uuid4().hex,
            }
            for engine in (engines or ["harness"])
        ],
    }


# --- creating a job ---------------------------------------------------------


async def test_creating_a_job_returns_201_and_the_job(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)

    response = await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))
    assert response.status_code == 201
    payload = response.json()
    assert payload["status"] == AnalysisRunStatus.QUEUED.value
    assert payload["case_id"] == str(case_id)
    assert len(payload["tasks"]) == 1
    assert payload["tasks"][0]["status"] == EngineRunStatus.QUEUED.value
    assert payload["tasks"][0]["analysis_completed"] is False


async def test_the_same_submission_twice_returns_the_same_job(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)

    body = _body(case_id, artifact_id)
    first = await client.post("/api/v1/analysis/jobs", json=body)
    second = await client.post("/api/v1/analysis/jobs", json=body)

    assert first.status_code == 201
    # A replay did not create anything: the route reports it with 200 and
    # the documented Idempotent-Replay header, not with 201.
    assert second.status_code == 200
    assert second.headers["Idempotent-Replay"] == "true"
    assert first.json()["id"] == second.json()["id"]

    listing = await client.get("/api/v1/analysis/jobs", params={"case_id": str(case_id)})
    assert listing.json()["total"] == 1


async def test_an_unknown_engine_is_rejected(client: AsyncClient, queue: InMemoryJobQueue) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)

    response = await client.post(
        "/api/v1/analysis/jobs", json=_body(case_id, artifact_id, ["/bin/sh"])
    )
    assert response.status_code == 400
    assert "Unknown engine" in response.json()["detail"]


async def test_a_job_for_an_unknown_case_is_404(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        _, artifact_id = await _make_case_and_artifact(db)

    response = await client.post("/api/v1/analysis/jobs", json=_body(uuid.uuid4(), artifact_id))
    assert response.status_code == 404


async def test_a_job_for_a_foreign_artifact_is_rejected(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        _, artifact_id = await _make_case_and_artifact(db)
        other_case, _ = await _make_case_and_artifact(db)

    response = await client.post("/api/v1/analysis/jobs", json=_body(other_case, artifact_id))
    assert response.status_code == 400
    assert "does not belong" in response.json()["detail"]


async def test_the_request_is_validated(client: AsyncClient, queue: InMemoryJobQueue) -> None:
    response = await client.post("/api/v1/analysis/jobs", json={"case_id": "not-a-uuid"})
    assert response.status_code == 422


# --- reading a job ----------------------------------------------------------


async def test_getting_a_job_returns_its_tasks(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()

    response = await client.get(f"/api/v1/analysis/jobs/{created['id']}")
    assert response.status_code == 200
    assert response.json()["id"] == created["id"]
    assert len(response.json()["tasks"]) == 1


async def test_getting_an_unknown_job_is_404(client: AsyncClient, queue: InMemoryJobQueue) -> None:
    response = await client.get(f"/api/v1/analysis/jobs/{uuid.uuid4()}")
    assert response.status_code == 404


async def test_listing_jobs_is_scoped_to_the_case(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        other_case, other_artifact = await _make_case_and_artifact(db)
    await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))
    await client.post("/api/v1/analysis/jobs", json=_body(other_case, other_artifact))

    scoped = await client.get("/api/v1/analysis/jobs", params={"case_id": str(case_id)})
    assert scoped.json()["total"] == 1
    assert scoped.json()["items"][0]["case_id"] == str(case_id)

    everything = await client.get("/api/v1/analysis/jobs")
    assert everything.json()["total"] == 2


async def test_the_job_history_is_available(client: AsyncClient, queue: InMemoryJobQueue) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()

    response = await client.get(f"/api/v1/analysis/jobs/{created['id']}/history")
    assert response.status_code == 200
    payload = response.json()
    assert payload["job_id"] == created["id"]
    assert len(payload["transitions"]) >= 1


# --- cancelling and retrying ------------------------------------------------


async def test_cancelling_a_job(client: AsyncClient, queue: InMemoryJobQueue) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()

    response = await client.post(
        f"/api/v1/analysis/jobs/{created['id']}/cancel", json={"reason": "not needed"}
    )
    assert response.status_code == 200
    assert response.json()["status"] == AnalysisRunStatus.CANCELLED.value
    assert response.json()["tasks"][0]["status"] == EngineRunStatus.CANCELLED.value


async def test_cancelling_a_finished_job_is_refused(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    """A cancellation that cannot happen must not be reported as one that did."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        request = JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[
                EngineRequest(
                    engine="harness", engine_version="1.0.0", config_digest=uuid.uuid4().hex
                )
            ],
        )
        outcome = await submit_job(db, request, LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_NO_FINDINGS,
        )

    response = await client.post(
        f"/api/v1/analysis/jobs/{outcome.job.id}/cancel", json={"reason": "too late"}
    )
    assert response.status_code == 409
    assert "already finished" in response.json()["detail"]

    # The result of the finished job is untouched.
    after = await client.get(f"/api/v1/analysis/jobs/{outcome.job.id}")
    assert after.json()["status"] == AnalysisRunStatus.SUCCEEDED.value
    assert after.json()["tasks"][0]["status"] == EngineRunStatus.SUCCEEDED.value


async def test_retrying_a_job_without_failures_is_refused(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()

    response = await client.post(f"/api/v1/analysis/jobs/{created['id']}/retry")
    assert response.status_code == 409
    assert "no failed" in response.json()["detail"]


async def test_retrying_a_failed_job_requeues_it(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        request = JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[
                EngineRequest(
                    engine="harness", engine_version="1.0.0", config_digest=uuid.uuid4().hex
                )
            ],
        )
        outcome = await submit_job(db, request, LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.TOOL_FAILURE,
            error_detail="boom",
        )

    response = await client.post(f"/api/v1/analysis/jobs/{outcome.job.id}/retry")
    assert response.status_code == 200
    assert response.json()["status"] == AnalysisRunStatus.QUEUED.value
    assert response.json()["retry_count"] == 1


# --- the internal worker interface ------------------------------------------


async def test_the_worker_interface_is_closed_without_a_token(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    response = await client.post(
        "/api/v1/internal/worker/engine-runs/00000000-0000-0000-0000-000000000000/claim",
        json={"worker_id": "worker-1"},
    )
    assert response.status_code == 401


async def test_the_worker_interface_is_closed_when_no_token_is_configured(
    client: AsyncClient, queue: InMemoryJobQueue, monkeypatch
) -> None:
    monkeypatch.setenv("WORKER_API_TOKEN", "")
    response = await client.post(
        "/api/v1/internal/worker/engine-runs/00000000-0000-0000-0000-000000000000/claim",
        json={"worker_id": "worker-1"},
        headers={"X-Worker-Token": "anything"},
    )
    assert response.status_code == 503


async def test_a_worker_can_claim_heartbeat_and_complete(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()
    task_id = created["tasks"][0]["id"]
    headers = {"X-Worker-Token": WORKER_TOKEN}

    claim = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-1", "hostname": "host-1"},
        headers=headers,
    )
    assert claim.status_code == 200
    payload = claim.json()
    assert payload["engine_run_id"] == task_id
    assert payload["dispatch_token"]
    assert payload["attempt_number"] == 1
    assert payload["artifact_id"] == str(artifact_id)

    beat = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/heartbeat",
        json={"worker_id": "worker-1", "dispatch_token": payload["dispatch_token"]},
        headers=headers,
    )
    assert beat.status_code == 200
    assert beat.json()["cancel_requested"] is False

    done = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/complete",
        json={
            "worker_id": "worker-1",
            "dispatch_token": payload["dispatch_token"],
            "outcome": "succeeded_with_findings",
            "findings_summary": [{"title": "a finding"}],
            "duration_ms": 42,
        },
        headers=headers,
    )
    assert done.status_code == 200
    assert done.json()["status"] == EngineRunStatus.SUCCEEDED.value

    status = await client.get(f"/api/v1/analysis/jobs/{created['id']}")
    assert status.json()["status"] == AnalysisRunStatus.SUCCEEDED.value
    assert status.json()["analysis_completed"] is True


async def test_a_second_worker_cannot_claim_a_claimed_task(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()
    task_id = created["tasks"][0]["id"]
    headers = {"X-Worker-Token": WORKER_TOKEN}

    first = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-1"},
        headers=headers,
    )
    assert first.status_code == 200

    second = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-2"},
        headers=headers,
    )
    assert second.status_code == 409


async def test_a_result_with_a_stale_token_is_refused(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()
    task_id = created["tasks"][0]["id"]
    headers = {"X-Worker-Token": WORKER_TOKEN}

    await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-1"},
        headers=headers,
    )

    response = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/complete",
        json={
            "worker_id": "worker-1",
            "dispatch_token": "not-the-token",
            "outcome": "succeeded_with_findings",
        },
        headers=headers,
    )
    assert response.status_code == 409


async def test_the_worker_heartbeat_endpoint_records_liveness(
    client: AsyncClient, queue: InMemoryJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    response = await client.post(
        "/api/v1/internal/worker/heartbeat",
        json={
            "worker_id": "worker-1",
            "hostname": "host-1",
            "version": "3.0.0",
            "draining": True,
        },
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert response.status_code == 200

    # The workers are a property of the deployment: their hostnames and
    # their versions are for an administrator, not for every caller.
    monkeypatch.setenv("API_KEYS", "admin:admin-test-key")
    monkeypatch.setenv("API_KEY_ROLES", "admin=admin")
    workers = await client.get("/api/v1/analysis/workers", headers={"X-API-Key": "admin-test-key"})
    assert workers.status_code == 200
    assert workers.json()[0]["worker_id"] == "worker-1"
    assert workers.json()[0]["stale"] is False
    assert workers.json()[0]["draining"] is True

    # An ordinary caller does not get the deployment's workers.
    refused = await client.get("/api/v1/analysis/workers")
    assert refused.status_code == 403


async def test_the_queue_status_is_reported(client: AsyncClient, queue: InMemoryJobQueue) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))

    response = await client.get("/api/v1/analysis/queue")
    assert response.status_code == 200
    payload = response.json()
    assert payload["queue_reachable"] is True
    assert payload["queue_depth"] == 1
    assert payload["counts_by_status"]["queued"] == 1
    assert payload["oldest_waiting_seconds"] is not None
    assert payload["workers"] == []


async def test_the_raw_output_is_stored_as_a_derived_artifact(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    """The raw output keeps the Phase 02 provenance chain."""
    from droidtrace.db.models import Artifact as ArtifactModel

    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()
    task_id = created["tasks"][0]["id"]
    headers = {"X-Worker-Token": WORKER_TOKEN}
    claim = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-1"},
        headers=headers,
    )
    assert claim.status_code == 200

    response = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(artifact_id),
            "engine": "harness",
            "engine_version": "1.0.0",
        },
        content=b'{"sha256": "abc"}',
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert response.status_code == 200
    stored = response.json()
    assert stored["size_bytes"] == len(b'{"sha256": "abc"}')

    async with async_session_maker() as db:
        # The derived artifact is linked to its parent.
        from sqlalchemy import select

        rows = list(
            (
                await db.execute(
                    select(ArtifactModel).where(
                        ArtifactModel.case_id == case_id,
                        ArtifactModel.source == ArtifactSource.DERIVED,
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(rows) == 1
        assert rows[0].parent_object_id is not None
        assert rows[0].transform == "engine-raw-output:harness:v1.0.0"


async def test_storing_the_same_raw_output_twice_is_idempotent(
    client: AsyncClient, queue: InMemoryJobQueue
) -> None:
    """A retried task produces the same raw output; it must not fail.

    Content addressing means the same bytes are the same object, so the
    second upload returns the existing record instead of violating the
    per-case digest constraint. Without this, a retried task could never
    report its result and the job would loop.
    """
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
    created = (await client.post("/api/v1/analysis/jobs", json=_body(case_id, artifact_id))).json()
    task_id = created["tasks"][0]["id"]
    headers = {"X-Worker-Token": WORKER_TOKEN}
    claim = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-1"},
        headers=headers,
    )
    assert claim.status_code == 200

    params = {
        "parent_artifact_id": str(artifact_id),
        "engine": "harness",
        "engine_version": "1.0.0",
    }
    first = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params=params,
        content=b'{"sha256": "abc"}',
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert first.status_code == 200

    second = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params=params,
        content=b'{"sha256": "abc"}',
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert second.status_code == 200
    assert second.json()["object_id"] == first.json()["object_id"]
    assert second.json()["sha256"] == first.json()["sha256"]


async def test_a_retried_task_can_still_report_its_result(
    client: AsyncClient, queue: InMemoryJobQueue, monkeypatch
) -> None:
    """The end-to-end retry: the raw output is re-uploaded and the result lands."""
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        request = JobRequest(
            case_id=case_id,
            artifact_id=artifact_id,
            engines=[
                EngineRequest(
                    engine="harness", engine_version="1.0.0", config_digest=uuid.uuid4().hex
                )
            ],
        )
        outcome = await submit_job(db, request, LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id

    headers = {"X-Worker-Token": WORKER_TOKEN}

    # Attempt 1: the worker uploads its raw output and then dies.
    claim = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-1"},
        headers=headers,
    )
    assert claim.status_code == 200
    first = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(artifact_id),
            "engine": "harness",
            "engine_version": "1.0.0",
        },
        content=b'{"sha256": "same"}',
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert first.status_code == 200

    async with async_session_maker() as db:
        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()
        await recover_stale_tasks(db)
        await promote_retry_scheduled_tasks(db)

    # Attempt 2: the same raw output is produced again.
    claim2 = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/claim",
        json={"worker_id": "worker-2"},
        headers=headers,
    )
    assert claim2.status_code == 200
    second = await client.post(
        "/api/v1/internal/worker/artifacts/raw-output",
        params={
            "parent_artifact_id": str(artifact_id),
            "engine": "harness",
            "engine_version": "1.0.0",
        },
        content=b'{"sha256": "same"}',
        headers={"X-Worker-Token": WORKER_TOKEN},
    )
    assert second.status_code == 200

    done = await client.post(
        f"/api/v1/internal/worker/engine-runs/{task_id}/complete",
        json={
            "worker_id": "worker-2",
            "dispatch_token": claim2.json()["dispatch_token"],
            "outcome": "succeeded_with_findings",
            "findings_summary": [{"title": "a finding"}],
        },
        headers=headers,
    )
    assert done.status_code == 200
    assert done.json()["status"] == EngineRunStatus.SUCCEEDED.value
