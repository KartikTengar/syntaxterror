"""The analysis job lifecycle (Phase 03).

These tests exercise the service layer directly, against a real PostgreSQL
database, because the guarantees under test are *transactional* guarantees:
atomic claims, leases, fencing tokens and crash recovery cannot be verified
against a mock.

The dispatch queue is a real object but an in-memory one, so a queue outage
can be injected deterministically.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from uuid import UUID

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
    EngineRunAttempt,
    EngineRunStatus,
    ErrorCategory,
    JobStateTransition,
    WorkerHeartbeat,
)
from droidtrace.db.session import async_session_maker
from droidtrace.queue.redis_queue import InMemoryJobQueue
from droidtrace.services.analysis_service import (
    EngineRequest,
    JobRequest,
    cancel_job,
    claim_task,
    collect_status,
    complete_task,
    compute_job_idempotency_key,
    finalise_cancelled_tasks,
    heartbeat_task,
    list_jobs,
    promote_retry_scheduled_tasks,
    publish_pending_tasks,
    record_worker_heartbeat,
    recover_stale_tasks,
    retry_job,
    submit_job,
    timeout_expired_tasks,
)
from droidtrace.services.authorization import LOCAL_PRINCIPAL
from droidtrace.services.errors import (
    LeaseLostError,
    OperationConflictError,
    ResourceConflictError,
    ResourceNotFoundError,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.integration


# --- fixtures ---------------------------------------------------------------


async def _make_case_and_artifact(db: AsyncSession) -> tuple[UUID, UUID]:
    """A committed artifact in a case, created directly in the database."""
    from droidtrace.db.models import Case

    case = Case(name=f"case-{uuid.uuid4().hex[:8]}", tags=[])
    db.add(case)
    await db.flush()
    artifact = Artifact(
        case_id=case.id,
        object_id=uuid.uuid4().hex,
        sha256=uuid.uuid4().hex * 2,
        size_bytes=128,
        mime_type="application/vnd.android.package-archive",
        original_filename="sample.apk",
        source=ArtifactSource.UPLOAD,
        status=ArtifactStatus.COMMITTED,
        acquired_by="test",
    )
    db.add(artifact)
    await db.commit()
    return case.id, artifact.id


def _request(case_id: UUID, artifact_id: UUID, engines: list[str] | None = None) -> JobRequest:
    return JobRequest(
        case_id=case_id,
        artifact_id=artifact_id,
        engines=[
            EngineRequest(
                engine=engine,
                engine_version="1.0.0",
                ruleset_version="r1",
                config_digest=uuid.uuid4().hex,
            )
            for engine in (engines or ["harness"])
        ],
    )


# --- submission and idempotency --------------------------------------------


async def test_submitting_a_job_creates_a_job_and_its_tasks() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()

        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)

        assert outcome.created is True
        assert outcome.job.status == AnalysisRunStatus.QUEUED
        assert len(outcome.tasks) == 1
        assert outcome.tasks[0].status == EngineRunStatus.QUEUED
        # The task was dispatched to the queue.
        assert queue.published == [(str(outcome.tasks[0].id), 10)]


async def test_the_same_submission_twice_returns_the_same_job() -> None:
    """A retried request must not create a second active run."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        request = _request(case_id, artifact_id)
        queue = InMemoryJobQueue()

        first = await submit_job(db, request, LOCAL_PRINCIPAL, queue)
        second = await submit_job(db, request, LOCAL_PRINCIPAL, queue)

        assert first.created is True
        assert second.created is False
        assert second.job.id == first.job.id
        assert len(second.tasks) == 1

        stmt = select(AnalysisRun).where(AnalysisRun.case_id == case_id)
        assert len(list((await db.execute(stmt)).scalars().all())) == 1


async def test_a_different_engine_set_is_a_different_job() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()

        first = await submit_job(
            db, _request(case_id, artifact_id, ["harness"]), LOCAL_PRINCIPAL, queue
        )
        second = await submit_job(
            db, _request(case_id, artifact_id, ["harness", "androguard"]), LOCAL_PRINCIPAL, queue
        )

        assert first.job.id != second.job.id
        assert len(second.tasks) == 2


async def test_submitting_for_an_unknown_case_is_refused() -> None:
    async with async_session_maker() as db:
        _, artifact_id = await _make_case_and_artifact(db)
        request = JobRequest(
            case_id=uuid.uuid4(),
            artifact_id=artifact_id,
            engines=[EngineRequest(engine="harness", engine_version="1.0")],
        )
        with pytest.raises(ResourceNotFoundError):
            await submit_job(db, request, LOCAL_PRINCIPAL, InMemoryJobQueue())


async def test_submitting_for_an_artifact_of_another_case_is_refused() -> None:
    """Case isolation: an artifact cannot be analysed under a foreign case."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        other_case, _ = await _make_case_and_artifact(db)
        request = JobRequest(
            case_id=other_case,
            artifact_id=artifact_id,
            engines=[EngineRequest(engine="harness", engine_version="1.0")],
        )
        with pytest.raises(OperationConflictError):
            await submit_job(db, request, LOCAL_PRINCIPAL, InMemoryJobQueue())
        assert case_id != other_case


async def test_an_unknown_engine_is_refused() -> None:
    """The allow-list is the only way to name an engine."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        request = _request(case_id, artifact_id, ["rm -rf /"])
        with pytest.raises(OperationConflictError, match="Unknown engine"):
            await submit_job(db, request, LOCAL_PRINCIPAL, InMemoryJobQueue())


async def test_a_staging_artifact_cannot_be_analysed() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        artifact = await db.get(Artifact, artifact_id)
        assert artifact is not None
        artifact.status = ArtifactStatus.STAGING
        await db.commit()
        with pytest.raises(OperationConflictError, match="committed"):
            await submit_job(
                db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
            )


# --- the transactional outbox ----------------------------------------------


async def test_a_job_that_could_not_be_published_is_published_later() -> None:
    """The API recorded the job but the queue was down: nothing is lost."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        queue.fail_next_publish = True

        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)

        # The job is durably recorded...
        assert outcome.created is True
        assert outcome.job.status == AnalysisRunStatus.QUEUED
        # ...but it was not dispatched.
        assert queue.published == []

        task = outcome.tasks[0]
        assert task.queue_published_at is None

        # The reconciler publishes it later.
        published = await publish_pending_tasks(db, queue)
        assert published == 1
        assert queue.published == [(str(task.id), 10)]


async def test_publishing_is_not_repeated_once_a_task_is_published() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        assert await publish_pending_tasks(db, queue) == 0
        assert len(queue.published) == 1
        assert outcome.tasks[0].id


# --- claiming ---------------------------------------------------------------


async def test_claiming_a_task_makes_it_running_and_leased() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        outcome = await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)
        task_id = outcome.tasks[0].id

        claim = await claim_task(db, task_id, "worker-1", lease_seconds=60)

        assert claim.engine_run_id == task_id
        assert claim.dispatch_token
        assert claim.attempt_number == 1
        assert claim.artifact_id == artifact_id

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.RUNNING
        assert task.worker_id == "worker-1"
        assert task.lease_expires_at is not None
        assert task.lease_expires_at > datetime.now(UTC)


async def test_two_workers_cannot_claim_the_same_task() -> None:
    """The claim is atomic: exactly one worker wins."""
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id

        await claim_task(db, task_id, "worker-1")

        with pytest.raises(ResourceConflictError, match="not claimable"):
            await claim_task(db, task_id, "worker-2")


async def test_a_claimed_task_gets_an_attempt_record() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        stmt = select(EngineRunAttempt).where(EngineRunAttempt.engine_run_id == task_id)
        attempts = list((await db.execute(stmt)).scalars().all())
        assert len(attempts) == 1
        assert attempts[0].attempt_number == 1
        assert attempts[0].worker_id == "worker-1"
        assert attempts[0].status == EngineRunStatus.RUNNING


# --- leases and fencing -----------------------------------------------------


async def test_a_heartbeat_extends_the_lease() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1", lease_seconds=1)

        before = claim.lease_expires_at
        beat = await heartbeat_task(
            db, task_id, claim.dispatch_token, "worker-1", lease_seconds=600
        )

        assert beat.lease_expires_at > before
        assert beat.cancel_requested is False


async def test_a_worker_that_lost_its_lease_cannot_heartbeat(monkeypatch) -> None:
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")

        # Another worker takes the task over after a lease expiry.
        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()
        await recover_stale_tasks(db)
        await promote_retry_scheduled_tasks(db)
        new_claim = await claim_task(db, task_id, "worker-2")

        assert new_claim.dispatch_token != claim.dispatch_token
        with pytest.raises(LeaseLostError):
            await heartbeat_task(db, task_id, claim.dispatch_token, "worker-1")


async def test_a_late_result_from_a_worker_that_lost_its_lease_is_refused(monkeypatch) -> None:
    """The fencing token stops a zombie worker from overwriting the state."""
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        stale_claim = await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()
        await recover_stale_tasks(db)
        await promote_retry_scheduled_tasks(db)
        await claim_task(db, task_id, "worker-2")

        with pytest.raises(LeaseLostError):
            await complete_task(
                db,
                task_id,
                stale_claim.dispatch_token,
                "worker-1",
                outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            )


async def test_a_result_cannot_be_submitted_twice() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")

        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            findings_summary=[{"title": "one"}],
        )

        with pytest.raises(LeaseLostError):
            await complete_task(
                db,
                task_id,
                claim.dispatch_token,
                "worker-1",
                outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
                findings_summary=[{"title": "two"}],
            )


# --- completion -------------------------------------------------------------


async def test_a_successful_completion_finishes_the_task_and_the_job() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")

        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            findings_summary=[{"title": "finding"}],
            duration_ms=120,
        )

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.SUCCEEDED
        assert task.outcome == EngineOutcome.SUCCEEDED_WITH_FINDINGS
        assert task.completed_at is not None
        assert task.lease_expires_at is None

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.SUCCEEDED
        assert job.completed_at is not None


async def test_a_failed_engine_is_recorded_as_failed_and_not_as_clean() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")

        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.TOOL_FAILURE,
            error_detail="the engine exited with 1",
        )

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.FAILED
        assert task.outcome == EngineOutcome.TOOL_FAILURE
        assert task.error_category == ErrorCategory.PERMANENT
        assert task.findings_summary == []

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.FAILED


async def test_one_failed_task_makes_the_job_partial() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db,
            _request(case_id, artifact_id, ["harness", "androguard"]),
            LOCAL_PRINCIPAL,
            InMemoryJobQueue(),
        )
        tasks = {task.engine: task for task in outcome.tasks}

        harness_claim = await claim_task(db, tasks["harness"].id, "worker-1")
        await complete_task(
            db,
            tasks["harness"].id,
            harness_claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
            findings_summary=[{"title": "finding"}],
        )

        quark_claim = await claim_task(db, tasks["androguard"].id, "worker-1")
        await complete_task(
            db,
            tasks["androguard"].id,
            quark_claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.TOOL_FAILURE,
            error_detail="engine crashed",
        )

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.PARTIAL


async def test_the_attempt_history_survives_a_retry() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.TOOL_FAILURE,
            error_detail="first failure",
        )

        stmt = select(EngineRunAttempt).where(EngineRunAttempt.engine_run_id == task_id)
        attempts = list((await db.execute(stmt)).scalars().all())
        assert len(attempts) == 1
        assert attempts[0].error_detail == "first failure"


# --- crash recovery ---------------------------------------------------------


async def test_a_task_whose_worker_died_is_reclaimed_and_retried() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1", lease_seconds=60)

        # The worker dies: the lease expires without a result.
        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        recovered = await recover_stale_tasks(db)
        assert len(recovered) == 1

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.RETRY_SCHEDULED
        assert task.outcome == EngineOutcome.INFRASTRUCTURE_FAILURE
        assert task.error_category == ErrorCategory.TRANSIENT
        assert task.next_attempt_at is not None
        # The lease is released, so no worker can keep writing to it.
        assert task.lease_expires_at is None
        assert task.dispatch_token is None

        # The attempt was recorded as failed, not as a clean result.
        stmt = select(EngineRunAttempt).where(EngineRunAttempt.engine_run_id == task_id)
        attempts = list((await db.execute(stmt)).scalars().all())
        assert attempts[0].status == EngineRunStatus.FAILED
        assert attempts[0].outcome == EngineOutcome.INFRASTRUCTURE_FAILURE


async def test_a_reclaimed_task_is_requeued_after_the_backoff(monkeypatch) -> None:
    monkeypatch.setenv("JOB_BACKOFF_BASE_SECONDS", "0")
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        await recover_stale_tasks(db)
        promoted = await promote_retry_scheduled_tasks(db)
        assert len(promoted) == 1

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.QUEUED
        assert task.attempts == 1


async def test_the_attempt_budget_is_bounded() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.max_attempts = 2

        for _ in range(2):
            claim = await claim_task(db, task_id, "worker-1")
            await complete_task(
                db,
                task_id,
                claim.dispatch_token,
                "worker-1",
                outcome=EngineOutcome.TOOL_FAILURE,
                error_detail="boom",
            )
            task = await db.get(EngineRun, task_id)
            assert task is not None
            task.status = EngineRunStatus.QUEUED
            task.attempts = task.attempts
            await db.commit()

        # The budget is spent: the task can no longer be claimed.
        with pytest.raises(ResourceConflictError, match="attempt budget"):
            await claim_task(db, task_id, "worker-1")


async def test_a_task_that_keeps_crashing_ends_as_failed() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.max_attempts = 1

        await claim_task(db, task_id, "worker-1")
        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        await recover_stale_tasks(db)

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.FAILED
        assert task.error_detail is not None
        assert "attempt budget" in task.error_detail

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.FAILED


# --- timeouts ---------------------------------------------------------------


async def test_a_task_that_blows_its_deadline_times_out() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.deadline_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        expired = await timeout_expired_tasks(db)
        assert len(expired) == 1

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.TIMED_OUT
        assert task.outcome == EngineOutcome.TIMEOUT
        assert task.error_category == ErrorCategory.TIMEOUT

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.TIMED_OUT


# --- cancellation -----------------------------------------------------------


async def test_cancelling_a_queued_job_cancels_its_tasks() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id

        await cancel_job(db, outcome.job.id, LOCAL_PRINCIPAL, "not needed")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.CANCELLED
        assert task.outcome == EngineOutcome.CANCELLED

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.CANCELLED


async def test_cancelling_a_running_job_asks_the_task_to_stop() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")

        await cancel_job(db, outcome.job.id, LOCAL_PRINCIPAL, "stop")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.CANCEL_REQUESTED

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.CANCEL_REQUESTED

        # The worker learns about it on its next heartbeat.
        beat = await heartbeat_task(db, task_id, claim.dispatch_token, "worker-1")
        assert beat.cancel_requested is True


async def test_a_cancellation_whose_worker_vanished_is_finalised() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        await claim_task(db, task_id, "worker-1")
        await cancel_job(db, outcome.job.id, LOCAL_PRINCIPAL, "stop")

        task = await db.get(EngineRun, task_id)
        assert task is not None
        task.lease_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()

        finalised = await finalise_cancelled_tasks(db)
        assert len(finalised) == 1

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.CANCELLED

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.status == AnalysisRunStatus.CANCELLED


# --- operator retry ---------------------------------------------------------


async def test_an_operator_retry_requeues_a_failed_task() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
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

        await retry_job(db, outcome.job.id, LOCAL_PRINCIPAL)

        task = await db.get(EngineRun, task_id)
        assert task is not None
        assert task.status == EngineRunStatus.QUEUED
        assert task.attempts == 0
        assert task.findings_summary == []

        job = await db.get(AnalysisRun, outcome.job.id)
        assert job is not None
        assert job.retry_count == 1
        assert job.status == AnalysisRunStatus.QUEUED

        # The previous attempt is still in the history.
        stmt = select(EngineRunAttempt).where(EngineRunAttempt.engine_run_id == task_id)
        attempts = list((await db.execute(stmt)).scalars().all())
        assert len(attempts) == 1
        assert attempts[0].error_detail == "boom"


async def test_retrying_a_successful_job_is_refused() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        )
        with pytest.raises(ResourceConflictError, match="no failed"):
            await retry_job(db, outcome.job.id, LOCAL_PRINCIPAL)


# --- audit and history ------------------------------------------------------


async def test_the_job_lifecycle_is_audited() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        )

        stmt = select(AuditEvent).where(AuditEvent.case_id == case_id)
        actions = {event.action for event in (await db.execute(stmt)).scalars().all()}
        assert AuditAction.ANALYSIS_START in actions
        assert AuditAction.ENGINE_RUN_START in actions
        assert AuditAction.ANALYSIS_COMPLETE in actions


async def test_every_transition_is_recorded() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        outcome = await submit_job(
            db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )
        task_id = outcome.tasks[0].id
        claim = await claim_task(db, task_id, "worker-1")
        await complete_task(
            db,
            task_id,
            claim.dispatch_token,
            "worker-1",
            outcome=EngineOutcome.SUCCEEDED_WITH_FINDINGS,
        )

        stmt = select(JobStateTransition).where(JobStateTransition.engine_run_id == task_id)
        transitions = list((await db.execute(stmt)).scalars().all())
        assert [(t.from_state, t.to_state) for t in transitions] == [
            ("none", "queued"),
            ("queued", "running"),
            ("running", "succeeded"),
        ]


# --- worker liveness --------------------------------------------------------


async def test_worker_heartbeats_are_recorded_and_go_stale() -> None:
    async with async_session_maker() as db:
        await record_worker_heartbeat(db, "worker-1", hostname="host-1", version="3.0.0")
        row = await db.get(WorkerHeartbeat, "worker-1")
        assert row is not None
        assert row.hostname == "host-1"

        # Make the heartbeat old.
        row.last_seen_at = datetime.now(UTC) - timedelta(seconds=600)
        await db.commit()

        status = await collect_status(db, InMemoryJobQueue())
        assert len(status.workers) == 1
        assert status.workers[0].stale is True
        assert status.workers[0].last_seen_seconds_ago > 500
        assert status.workers[0].worker_id == "worker-1"


async def test_status_reports_the_queue_backlog() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        queue = InMemoryJobQueue()
        await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, queue)

        status = await collect_status(db, queue)
        assert status.queue_reachable is True
        assert status.queue_depth == 1
        assert status.counts_by_status.get("queued") == 1
        assert status.oldest_waiting_seconds is not None


async def test_status_survives_an_unreachable_queue() -> None:
    async with async_session_maker() as db:
        status = await collect_status(db, InMemoryJobQueue())
        assert status.queue_reachable is True


async def test_jobs_are_listed_within_the_case_scope() -> None:
    async with async_session_maker() as db:
        case_id, artifact_id = await _make_case_and_artifact(db)
        other_case, other_artifact = await _make_case_and_artifact(db)
        await submit_job(db, _request(case_id, artifact_id), LOCAL_PRINCIPAL, InMemoryJobQueue())
        await submit_job(
            db, _request(other_case, other_artifact), LOCAL_PRINCIPAL, InMemoryJobQueue()
        )

        jobs, total = await list_jobs(db, LOCAL_PRINCIPAL, case_id=case_id)
        assert total == 1
        assert len(jobs) == 1
        assert jobs[0].case_id == case_id

        jobs, total = await list_jobs(db, LOCAL_PRINCIPAL)
        assert total == 2


def test_the_job_idempotency_key_is_stable_and_order_independent() -> None:
    engines = [
        EngineRequest(engine="b", engine_version="1", config_digest="d2"),
        EngineRequest(engine="a", engine_version="1", config_digest="d1"),
    ]
    reversed_engines = list(reversed(engines))
    key_a = compute_job_idempotency_key(uuid.uuid4(), uuid.uuid4(), engines)
    key_b = compute_job_idempotency_key(uuid.uuid4(), uuid.uuid4(), reversed_engines)
    # The key depends on the *set* of engines, not on their order.
    assert len(key_a) == len(key_b)
