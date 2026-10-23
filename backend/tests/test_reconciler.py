"""The dispatch queue and the reconciler (Phase 03).

The reconciler is the component that turns "the database says a job exists"
into "the job progresses", and that stops a job from being stuck forever.
These tests exercise it against a real PostgreSQL database and a real Redis
server, because the guarantees are transactional and distributed.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from droidtrace.core.reconciler import Reconciler
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    EngineOutcome,
    EngineRun,
    EngineRunStatus,
    JobStateTransition,
)
from droidtrace.db.session import async_session_maker
from droidtrace.queue.redis_queue import (
    FailingJobQueue,
    InMemoryJobQueue,
    RedisJobQueue,
    build_queue,
    queue_key,
)
from droidtrace.services.analysis_service import (
    EngineRequest,
    JobRequest,
    claim_task,
    complete_task,
    submit_job,
)
from droidtrace.services.authorization import LOCAL_PRINCIPAL
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.integration


# --- the Redis queue --------------------------------------------------------


@pytest.fixture
async def redis_queue():
    """A real Redis-backed queue, on the local test server."""
    import redis.asyncio as redis
    from droidtrace.core.config import get_settings

    settings = get_settings()
    client = redis.from_url(str(settings.redis_url), decode_responses=True)
    queue = RedisJobQueue(client)
    for band in (1, 5, 10):
        await client.delete(queue_key(band))
    yield queue
    await client.delete(queue_key(1), queue_key(5), queue_key(10))
    await client.aclose()


async def test_the_redis_queue_delivers_in_order(redis_queue: RedisJobQueue) -> None:
    await redis_queue.publish("job-a", 10)
    await redis_queue.publish("job-b", 10)

    assert await redis_queue.depth(10) == 2
    assert await redis_queue.pop(10) == "job-a"
    assert await redis_queue.pop(10) == "job-b"
    assert await redis_queue.pop(10) is None


async def test_the_redis_queue_keeps_the_priority_bands_apart(
    redis_queue: RedisJobQueue,
) -> None:
    await redis_queue.publish("low", 10)
    await redis_queue.publish("high", 1)

    assert await redis_queue.depth(1) == 1
    assert await redis_queue.depth(10) == 1
    assert await redis_queue.pop(1) == "high"


async def test_the_redis_queue_reports_its_own_health(redis_queue: RedisJobQueue) -> None:
    assert await redis_queue.ping() is True


async def test_a_failing_queue_is_reported_as_unreachable() -> None:
    queue = FailingJobQueue()
    assert await queue.ping() is False
    with pytest.raises(RuntimeError):
        await queue.publish("job", 10)


async def test_the_queue_can_be_built_from_a_url() -> None:
    from droidtrace.core.config import get_settings

    settings = get_settings()
    queue = build_queue(str(settings.redis_url))
    assert isinstance(queue, RedisJobQueue)


# --- the reconciler ---------------------------------------------------------


async def _make_case_and_artifact(db: AsyncSession) -> tuple[UUID, UUID]:
    from droidtrace.db.models import Case

    case = Case(name=f"case-{uuid.uuid4().hex[:8]}", tags=[])
    db.add(case)
    await db.flush()
    artifact = Artifact(
        case_id=case.id,
        object_id=uuid.uuid4().hex,
        sha256=uuid.uuid4().hex * 2,
        size_bytes=32,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    db.add(artifact)
    await db.commit()
    return case.id, artifact.id


async def _reload(model: type, row_id: UUID):
    """Re-read a row after another session committed to it.

    The reconciler runs in its own session, so the test session's identity
    map would still show the old state. A fresh session reads what was
    actually committed.
    """
    async with async_session_maker() as verify_db:
        return await verify_db.get(model, row_id)


def _request(case_id: UUID, artifact_id: UUID) -> JobRequest:
    return JobRequest(
        case_id=case_id,
        artifact_id=artifact_id,
        engines=[
            EngineRequest(engine="harness", engine_version="1.0.0", config_digest=uuid.uuid4().hex)
        ],
    )


async def test_the_reconciler_publishes_work_that_never_reached_the_queue(
    monkeypatch,
) -> None:
    """The transactional outbox: a job that was not published is published."""
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        queue.fail_next_publish = True

        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        assert queue.published == []

        reconciler = Reconciler(queue)
        summary = await reconciler.run_once()

        assert summary["published"] == 1
        assert len(queue.published) == 1
        assert queue.published[0][0] == str(outcome.tasks[0].id)


async def test_the_reconciler_reclaims_a_task_whose_worker_died() -> None:
    """A dead worker's task is taken over, and waits for its backoff."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        reconciler = Reconciler(queue)
        summary = await reconciler.run_once()

        assert summary["recovered"] == 1
        task = await _reload(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.RETRY_SCHEDULED
        # The retry waits for its backoff before it is dispatched again.
        assert task.next_attempt_at is not None
        assert task.next_attempt_at > datetime.now(UTC)


async def test_the_reconciler_times_out_a_task_that_overran(monkeypatch) -> None:
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.deadline_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        reconciler = Reconciler(queue)
        summary = await reconciler.run_once()

        assert summary["timed_out"] == 1
        task = await _reload(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.TIMED_OUT


async def test_the_reconciler_finalises_a_cancellation(monkeypatch) -> None:
    from droidtrace.services.analysis_service import cancel_job

    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")
        await cancel_job(db, outcome.job.id, LOCAL_PRINCIPAL, "stop")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        reconciler = Reconciler(queue)
        summary = await reconciler.run_once()

        assert summary["cancelled"] == 1
        task = await _reload(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.CANCELLED

        job = await _reload(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.CANCELLED


async def test_the_reconciler_survives_an_unreachable_queue(monkeypatch) -> None:
    """A Redis outage must not stop the reconciler from reclaiming work."""
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = FailingJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        reconciler = Reconciler(queue)
        summary = await reconciler.run_once()

        # The recovery happened even though the queue is unreachable.
        assert summary["recovered"] == 1
        assert summary["published"] == 0
        assert reconciler.last_error is None


async def test_the_reconciler_is_idempotent(monkeypatch) -> None:
    """Running it twice changes nothing the second time."""
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        reconciler = Reconciler(queue)
        first = await reconciler.run_once()
        second = await reconciler.run_once()

        assert first["recovered"] == 1
        assert second["recovered"] == 0
        assert second["published"] == 0


async def test_the_reconciler_records_the_transitions_it_causes(monkeypatch) -> None:
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        reconciler = Reconciler(queue)
        await reconciler.run_once()

        from sqlalchemy import select

        stmt = select(JobStateTransition).where(JobStateTransition.engine_run_id == task_id)
        transitions = list((await db.execute(stmt)).scalars().all())
        assert ("running", "retry_scheduled") in [(t.from_state, t.to_state) for t in transitions]


async def test_the_reconciler_can_be_started_and_stopped() -> None:
    """Start-up and shutdown must not leave a task running."""
    import asyncio

    queue = InMemoryJobQueue()
    reconciler = Reconciler(queue, interval_seconds=60)
    reconciler.start()
    try:
        # Wait for the first pass rather than assuming it has already run.
        for _ in range(100):
            if reconciler.runs >= 1:
                break
            await asyncio.sleep(0.05)
        assert reconciler.runs >= 1
    finally:
        await reconciler.stop()

    # After the shutdown the loop is really stopped.
    await asyncio.sleep(0.2)
    runs_after_stop = reconciler.runs
    await asyncio.sleep(0.2)
    assert reconciler.runs == runs_after_stop


async def test_a_completed_task_is_not_reclaimed(monkeypatch) -> None:
    """A finished task stays finished, whatever the reconciler does."""
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        )

        reconciler = Reconciler(queue)
        summary = await reconciler.run_once()

        assert summary["recovered"] == 0
        assert summary["timed_out"] == 0
        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.SUCCEEDED


async def test_publishing_is_not_repeated_by_the_reconciler(redis_queue: RedisJobQueue) -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, redis_queue)

        reconciler = Reconciler(redis_queue)
        first = await reconciler.run_once()
        second = await reconciler.run_once()

        assert first["published"] == 0  # it was published at submission time
        assert second["published"] == 0
        assert await redis_queue.depth(10) == 1
        assert outcome.tasks[0].id
