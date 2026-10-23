"""The analysis job service (Phase 03).

This module owns the lifecycle of an analysis job. It is the only place where
a job or a task changes state, and every change goes through the explicit
state machine in :mod:`droidtrace.services.job_state`.

Design in one paragraph
-----------------------
PostgreSQL is the authority. A job and its tasks are rows; a task's row
carries the lease, the attempt counter and the fencing token. Redis is only
the *dispatch* channel: it carries an engine-run id to a free worker and
holds no state, so losing Redis loses no job. The API writes the rows and the
worker updates them through a small, token-protected internal interface, so
the worker needs no database credentials and no object-store credentials.

Delivery semantics
------------------
**At-least-once.** A task is re-delivered when a worker dies mid-execution
(the lease expires and the reconciler re-queues it) and when a worker finishes
but fails to persist its result. Exactly-once is *not* claimed and is not
achievable here. The consequences are handled rather than hidden:

* every attempt is recorded separately, so a retry never erases the evidence
  of the attempt before it;
* a retry replaces the task's result rather than appending to it, so a
  re-delivered task cannot duplicate findings;
* raw output is content-addressed, so the same bytes produced twice are the
  same object.

Idempotency
-----------
A submission carries an idempotency key derived from the logical operation
(case, artifact, engine set, engine/ruleset/config versions). A repeated
submission returns the existing job instead of creating a second one. The
key is also what makes the "created but never published to the queue" case
recoverable: the row is written in one transaction, and publishing happens
afterwards, so a queue outage delays dispatch instead of losing the job.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from droidtrace.core.config import Settings, get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    Case,
    EngineOutcome,
    EngineRun,
    EngineRunAttempt,
    EngineRunStatus,
    ErrorCategory,
    JobStateTransition,
    WorkerHeartbeat,
)
from droidtrace.queue.redis_queue import JobQueue
from droidtrace.services.authorization import (
    Action,
    Principal,
    enforce_case_access,
    restrict_to_visible_cases,
    restrict_to_visible_engine_runs,
)
from droidtrace.services.errors import (
    InvalidStateTransition,
    LeaseLostError,
    OperationConflictError,
    ResourceConflictError,
    ResourceNotFoundError,
)
from droidtrace.services.evidence_service import (
    FindingValidationError,
    store_findings,
)
from droidtrace.services.job_state import (
    aggregate_analysis_status,
    assert_analysis_run_transition,
    assert_engine_run_transition,
    assert_operator_analysis_retry_transition,
    assert_operator_retry_transition,
    error_category_for_outcome,
    is_retryable,
    is_terminal_analysis_run,
    is_terminal_engine_run,
    status_for_outcome,
)

logger = get_logger(__name__)

WORKER_ACTOR = "worker"


# --- request/response value objects ----------------------------------------


@dataclass(frozen=True)
class EngineRequest:
    """One engine to run against an artifact."""

    engine: str
    engine_version: str
    ruleset_version: str | None = None
    config_digest: str = ""
    priority: int = 10
    timeout_seconds: int = 300
    resource_limits: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class JobRequest:
    """The logical operation an analyst asked for."""

    case_id: UUID
    artifact_id: UUID
    engines: list[EngineRequest]
    requested_by: str = "local-user"


@dataclass
class SubmitOutcome:
    """The result of a submission."""

    job: AnalysisRun
    tasks: list[EngineRun]
    created: bool


@dataclass
class ClaimOutcome:
    """What a worker needs in order to execute a task."""

    engine_run_id: UUID
    dispatch_token: str
    lease_expires_at: datetime
    attempt_number: int
    engine: str
    engine_version: str
    ruleset_version: str | None
    config_digest: str
    artifact_id: UUID
    artifact_object_id: str
    artifact_sha256: str
    artifact_size_bytes: int
    timeout_seconds: int
    resource_limits: dict[str, int]
    priority: int


@dataclass
class HeartbeatOutcome:
    """The answer to a lease renewal."""

    lease_expires_at: datetime
    cancel_requested: bool
    cancel_reason: str | None = None


# --- helpers ----------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(UTC)


def compute_engine_idempotency_key(
    artifact_id: UUID,
    engine: str,
    engine_version: str,
    ruleset_version: str | None,
    config_digest: str,
) -> str:
    """The idempotency key of a single task (ADR-004).

    The key identifies the *logical* analysis: the same artifact analysed by
    the same engine, with the same rule set and configuration, is the same
    unit of work and must not be executed twice.
    """
    material = "|".join(
        [
            "v1",
            str(artifact_id),
            engine,
            engine_version,
            ruleset_version or "-",
            config_digest,
        ]
    )
    return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_job_idempotency_key(
    case_id: UUID, artifact_id: UUID, engines: list[EngineRequest]
) -> str:
    """The idempotency key of the job that groups the requested tasks."""
    engine_keys = sorted(
        compute_engine_idempotency_key(
            artifact_id,
            engine.engine,
            engine.engine_version,
            engine.ruleset_version,
            engine.config_digest,
        )
        for engine in engines
    )
    material = "|".join(["v1", str(case_id), str(artifact_id), *engine_keys])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _backoff_seconds(attempt: int, base: int, maximum: int) -> int:
    """Exponential backoff, bounded.

    ``base * 2**(attempt-1)`` capped at ``maximum``. The first retry waits
    ``base`` seconds, the second twice as long, and so on.
    """
    if attempt < 1:
        attempt = 1
    delay: int = base * (2 ** (attempt - 1))
    return min(delay, maximum)


def _record_transition(
    db: AsyncSession,
    *,
    entity: str,
    analysis_run_id: UUID | None = None,
    engine_run_id: UUID | None = None,
    from_state: str,
    to_state: str,
    actor: str,
    reason: str | None = None,
    attempt_number: int | None = None,
    details: dict[str, object] | None = None,
) -> None:
    db.add(
        JobStateTransition(
            analysis_run_id=analysis_run_id,
            engine_run_id=engine_run_id,
            from_state=from_state,
            to_state=to_state,
            actor=actor,
            reason=reason,
            attempt_number=attempt_number,
            details=details or {},
        )
    )


def _audit(
    db: AsyncSession,
    *,
    case_id: UUID | None,
    artifact_id: UUID | None,
    action: AuditAction,
    actor: str,
    details: dict[str, object],
) -> None:
    db.add(
        AuditEvent(
            case_id=case_id,
            artifact_id=artifact_id,
            action=action,
            actor=actor,
            details=details,
        )
    )


# --- submission -------------------------------------------------------------


async def submit_job(
    db: AsyncSession,
    request: JobRequest,
    principal: Principal,
    queue: JobQueue | None = None,
) -> SubmitOutcome:
    """Create (or return) an analysis job.

    The job and its tasks are written in a single transaction. Publishing to
    the dispatch queue happens *after* the commit, and a publishing failure
    does not fail the request: the row is durable and the reconciler will
    publish it. That is the difference between "the job was lost" and "the job
    is late".
    """
    settings = get_settings()

    # The case must exist and belong to the caller. The decision is made
    # here, in the service, so that a caller that is not the HTTP route
    # cannot skip it.
    case = await db.get(Case, request.case_id)
    enforce_case_access(principal, case, Action.CREATE)

    if not request.engines:
        raise OperationConflictError("At least one engine must be requested.")

    allowed = set(settings.analysis_engines)
    unknown = sorted({engine.engine for engine in request.engines} - allowed)
    if unknown:
        raise OperationConflictError(
            f"Unknown engine(s): {', '.join(unknown)}. "
            f"Allowed engines: {', '.join(sorted(allowed))}."
        )

    for engine in request.engines:
        if engine.timeout_seconds > settings.JOB_MAX_TIMEOUT_SECONDS:
            raise OperationConflictError(
                f"timeout_seconds for {engine.engine} exceeds the maximum of "
                f"{settings.JOB_MAX_TIMEOUT_SECONDS}."
            )

    case = await db.get(Case, request.case_id)
    if case is None:
        raise ResourceNotFoundError("Case not found.")
    if case.deleted_at is not None:
        raise OperationConflictError("Case is soft-deleted; analysis is not permitted.")

    artifact = await db.get(Artifact, request.artifact_id)
    if artifact is None:
        raise ResourceNotFoundError("Artifact not found.")
    if artifact.case_id != request.case_id:
        raise OperationConflictError("Artifact does not belong to the specified case.")
    if artifact.status != ArtifactStatus.COMMITTED:
        raise OperationConflictError(
            "Only committed artifacts can be analysed; "
            f"artifact status is {artifact.status.value}."
        )

    job_key = compute_job_idempotency_key(request.case_id, request.artifact_id, request.engines)

    existing = await _find_job_by_key(db, job_key)
    if existing is not None:
        existing_tasks = await _tasks_of(db, existing.id)
        logger.info(
            "analysis_job_idempotent_replay",
            analysis_run_id=str(existing.id),
            idempotency_key=job_key,
        )
        return SubmitOutcome(job=existing, tasks=existing_tasks, created=False)

    now = _now()
    job = AnalysisRun(
        case_id=request.case_id,
        artifact_id=request.artifact_id,
        status=AnalysisRunStatus.PENDING,
        idempotency_key=job_key,
        requested_by=principal.user_id,
        engine_versions={engine.engine: engine.engine_version for engine in request.engines},
        ruleset_versions={
            engine.engine: (engine.ruleset_version or "-") for engine in request.engines
        },
        config_digests={engine.engine: engine.config_digest for engine in request.engines},
        coverage={},
    )
    db.add(job)
    await db.flush()

    tasks: list[EngineRun] = []
    for engine in request.engines:
        task = EngineRun(
            analysis_run_id=job.id,
            artifact_id=request.artifact_id,
            engine=engine.engine,
            engine_version=engine.engine_version,
            ruleset_version=engine.ruleset_version,
            config_digest=engine.config_digest or hashlib.sha256(b"default").hexdigest(),
            status=EngineRunStatus.QUEUED,
            priority=engine.priority,
            timeout_seconds=engine.timeout_seconds,
            resource_limits=dict(engine.resource_limits),
            idempotency_key=compute_engine_idempotency_key(
                request.artifact_id,
                engine.engine,
                engine.engine_version,
                engine.ruleset_version,
                engine.config_digest,
            ),
            coverage={},
            errors=[],
            skipped_reasons=[],
            outcome=EngineOutcome.NOT_STARTED,
            error_category=ErrorCategory.NONE,
            attempts=0,
            max_attempts=settings.JOB_MAX_ATTEMPTS,
            deadline_at=now + timedelta(seconds=engine.timeout_seconds),
        )
        db.add(task)
        tasks.append(task)

    await db.flush()

    _record_transition(
        db,
        entity="analysis_run",
        analysis_run_id=job.id,
        from_state="none",
        to_state=AnalysisRunStatus.PENDING.value,
        actor=principal.user_id,
        reason="job submitted",
    )
    for task in tasks:
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=job.id,
            engine_run_id=task.id,
            from_state="none",
            to_state=EngineRunStatus.QUEUED.value,
            actor=principal.user_id,
            reason="task queued",
        )

    _audit(
        db,
        case_id=request.case_id,
        artifact_id=request.artifact_id,
        action=AuditAction.ANALYSIS_START,
        actor=principal.user_id,
        details={
            "analysis_run_id": str(job.id),
            "engines": [engine.engine for engine in request.engines],
            "idempotency_key": job_key,
        },
    )

    await db.commit()

    await _refresh_job_status(db, job.id, actor=principal.user_id, reason="job dispatched")
    await db.refresh(job)
    for task in tasks:
        await db.refresh(task)

    if queue is not None:
        await publish_pending_tasks(db, queue)

    return SubmitOutcome(job=job, tasks=tasks, created=True)


async def _find_job_by_key(db: AsyncSession, idempotency_key: str) -> AnalysisRun | None:
    stmt = select(AnalysisRun).where(AnalysisRun.idempotency_key == idempotency_key)
    return (await db.execute(stmt)).scalar_one_or_none()


async def _tasks_of(db: AsyncSession, job_id: UUID) -> list[EngineRun]:
    stmt = select(EngineRun).where(EngineRun.analysis_run_id == job_id).order_by(EngineRun.engine)
    return list((await db.execute(stmt)).scalars().all())


async def _case_id_of_job(db: AsyncSession, job_id: UUID) -> UUID | None:
    """The case a job belongs to, for case-scoped audit records."""
    stmt = select(AnalysisRun.case_id).where(AnalysisRun.id == job_id)
    return (await db.execute(stmt)).scalar_one_or_none()


# --- dispatch (transactional outbox) ---------------------------------------


async def publish_pending_tasks(db: AsyncSession, queue: JobQueue) -> int:
    """Publish queued tasks that have not been handed to the queue yet.

    This is the transactional-outbox half of the design: the task row is the
    outbox, ``queue_published_at`` is the marker. A task that was written but
    never published (Redis was down, the API crashed between the commit and
    the publish) is picked up here and dispatched.
    """
    stmt = (
        select(EngineRun)
        .where(
            EngineRun.status == EngineRunStatus.QUEUED,
            EngineRun.queue_published_at.is_(None),
        )
        .order_by(EngineRun.priority, EngineRun.created_at)
        .limit(200)
    )
    tasks = list((await db.execute(stmt)).scalars().all())
    published = 0
    for task in tasks:
        try:
            await queue.publish(str(task.id), task.priority)
        except Exception as exc:  # noqa: BLE001 - the queue may be down
            logger.warning(
                "queue_publish_failed",
                engine_run_id=str(task.id),
                error=str(exc),
            )
            continue
        task.queue_published_at = _now()
        published += 1
    if published:
        await db.commit()
    return published


# --- claiming ---------------------------------------------------------------


async def claim_task(
    db: AsyncSession,
    engine_run_id: UUID,
    worker_id: str,
    lease_seconds: int | None = None,
) -> ClaimOutcome:
    """Atomically claim a queued task for a worker.

    The row is locked for the duration of the claim, so two workers racing for
    the same task cannot both win: the second one finds the task already
    ``RUNNING`` and is refused.

    The claim also issues a **fencing token**. Every later update from this
    worker must present it. If the worker's lease expires and the task is
    taken over, the token changes and the original worker's late update is
    rejected instead of overwriting the new owner's state.
    """
    settings = get_settings()
    lease = lease_seconds or settings.JOB_LEASE_SECONDS
    now = _now()

    task = await _lock_task(db, engine_run_id)
    if task is None:
        raise ResourceNotFoundError("Engine run not found.")

    if task.status != EngineRunStatus.QUEUED:
        raise ResourceConflictError(
            f"Engine run is not claimable (current status: {task.status.value})."
        )
    if task.attempts >= task.max_attempts:
        raise ResourceConflictError(
            f"Engine run exhausted its attempt budget ({task.attempts}/{task.max_attempts})."
        )

    artifact = await db.get(Artifact, task.artifact_id)
    if artifact is None:
        raise ResourceNotFoundError("Artifact not found.")

    assert_engine_run_transition(task.status, EngineRunStatus.RUNNING)

    token = secrets.token_hex(16)
    task.status = EngineRunStatus.RUNNING
    task.worker_id = worker_id
    task.dispatch_token = token
    task.attempts += 1
    task.started_at = now
    task.completed_at = None
    task.lease_expires_at = now + timedelta(seconds=lease)
    task.last_heartbeat_at = now
    task.next_attempt_at = None
    task.queue_published_at = _now()
    task.outcome = EngineOutcome.NOT_STARTED
    task.error_category = ErrorCategory.NONE
    task.error_detail = None
    task.error = None

    db.add(
        EngineRunAttempt(
            engine_run_id=task.id,
            attempt_number=task.attempts,
            worker_id=worker_id,
            status=EngineRunStatus.RUNNING,
            outcome=EngineOutcome.NOT_STARTED,
            error_category=ErrorCategory.NONE,
            started_at=now,
        )
    )

    _record_transition(
        db,
        entity="engine_run",
        analysis_run_id=task.analysis_run_id,
        engine_run_id=task.id,
        from_state=EngineRunStatus.QUEUED.value,
        to_state=EngineRunStatus.RUNNING.value,
        actor=worker_id,
        reason="claimed by worker",
        attempt_number=task.attempts,
    )
    _audit(
        db,
        case_id=artifact.case_id,
        artifact_id=task.artifact_id,
        action=AuditAction.ENGINE_RUN_START,
        actor=worker_id,
        details={
            "engine_run_id": str(task.id),
            "engine": task.engine,
            "attempt": task.attempts,
        },
    )

    await db.commit()
    await db.refresh(task)

    # The job follows its tasks: a claimed task makes the job RUNNING, so a
    # client polling the job sees the work as in progress rather than queued.
    await _refresh_job_status(db, task.analysis_run_id, actor=worker_id, reason="task claimed")

    return ClaimOutcome(
        engine_run_id=task.id,
        dispatch_token=token,
        lease_expires_at=task.lease_expires_at,  # type: ignore[arg-type]
        attempt_number=task.attempts,
        engine=task.engine,
        engine_version=task.engine_version,
        ruleset_version=task.ruleset_version,
        config_digest=task.config_digest,
        artifact_id=task.artifact_id,
        artifact_object_id=artifact.object_id,
        artifact_sha256=artifact.sha256,
        artifact_size_bytes=artifact.size_bytes,
        timeout_seconds=task.timeout_seconds,
        resource_limits=dict(task.resource_limits or {}),
        priority=task.priority,
    )


async def _lock_task(db: AsyncSession, engine_run_id: UUID) -> EngineRun | None:
    """Load a task with a row lock, so claims and updates serialise."""
    stmt = select(EngineRun).where(EngineRun.id == engine_run_id).with_for_update()
    return (await db.execute(stmt)).scalar_one_or_none()


# --- lease ------------------------------------------------------------------


async def heartbeat_task(
    db: AsyncSession,
    engine_run_id: UUID,
    dispatch_token: str,
    worker_id: str,
    lease_seconds: int | None = None,
) -> HeartbeatOutcome:
    """Renew the lease of a running task.

    The answer carries the cancellation flag, which is how a cancellation
    request reaches work that is already in progress: the worker learns about
    it on its next heartbeat and stops.
    """
    settings = get_settings()
    lease = lease_seconds or settings.JOB_LEASE_SECONDS
    now = _now()

    task = await _lock_task(db, engine_run_id)
    if task is None:
        raise ResourceNotFoundError("Engine run not found.")

    # A task that was asked to stop is still leased and still heartbeatable:
    # the heartbeat is precisely how the worker learns that it should stop.
    if task.dispatch_token != dispatch_token or task.status not in (
        EngineRunStatus.RUNNING,
        EngineRunStatus.CANCEL_REQUESTED,
    ):
        raise LeaseLostError("The lease for this engine run is no longer held by this worker.")
    if task.lease_expires_at is not None and task.lease_expires_at <= now:
        raise LeaseLostError("The lease for this engine run has expired.")

    task.lease_expires_at = now + timedelta(seconds=lease)
    task.last_heartbeat_at = now
    await db.commit()

    return HeartbeatOutcome(
        lease_expires_at=task.lease_expires_at,
        cancel_requested=task.cancel_requested_at is not None
        or task.status == EngineRunStatus.CANCEL_REQUESTED,
        cancel_reason=task.cancel_reason,
    )


# --- completion -------------------------------------------------------------


async def complete_task(
    db: AsyncSession,
    engine_run_id: UUID,
    dispatch_token: str,
    worker_id: str,
    *,
    outcome: EngineOutcome,
    findings_summary: list[dict] | None = None,
    findings: list[dict] | None = None,
    raw_output_object_id: str | None = None,
    raw_output_sha256: str | None = None,
    raw_output_format: str | None = None,
    raw_output_size_bytes: int | None = None,
    error_detail: str | None = None,
    error_category: ErrorCategory | None = None,
    duration_ms: int | None = None,
    exit_code: int | None = None,
    stdout_bytes: int = 0,
    stderr_bytes: int = 0,
    stdout_truncated: bool = False,
    stderr_truncated: bool = False,
    tool_path: str | None = None,
    tool_version: str | None = None,
    tool_digest: str | None = None,
    adapter_version: str | None = None,
    normalizer_version: str | None = None,
    ruleset_version: str | None = None,
    ruleset_digest: str | None = None,
    coverage: dict[str, float] | None = None,
    errors: list[str] | None = None,
    skipped_reasons: list[str] | None = None,
    engine_metadata: dict | None = None,
    execution_config: dict | None = None,
    input_type: str | None = None,
) -> EngineRun:
    """Record the result of a task execution.

    A task that reaches this point has run. The outcome says what happened;
    the coarse status is derived from it so the two can never disagree in a
    way that implies a clean result. A failed engine is ``FAILED`` — never
    "succeeded with no findings".
    """
    now = _now()

    task = await _lock_task(db, engine_run_id)
    if task is None:
        raise ResourceNotFoundError("Engine run not found.")

    # A task that was cancelled while it ran may still be reported: the
    # worker stops and reports what it managed to do (usually "cancelled").
    if task.dispatch_token != dispatch_token or task.status not in (
        EngineRunStatus.RUNNING,
        EngineRunStatus.CANCEL_REQUESTED,
    ):
        raise LeaseLostError("The lease for this engine run is no longer held by this worker.")

    previous_status = task.status
    target_status = status_for_outcome(outcome)
    if target_status == EngineRunStatus.SUCCEEDED and findings_summary:
        # Findings present: refine the outcome so "no findings" is only ever
        # reported when the engine really found nothing.
        outcome = EngineOutcome.SUCCEEDED_WITH_FINDINGS
    elif target_status == EngineRunStatus.SUCCEEDED:
        outcome = EngineOutcome.SUCCEEDED_NO_FINDINGS

    assert_engine_run_transition(task.status, target_status)

    category = error_category or error_category_for_outcome(outcome)

    task.status = target_status
    task.outcome = outcome
    task.error_category = category
    task.error_detail = error_detail
    task.completed_at = now
    task.lease_expires_at = None
    task.dispatch_token = None
    task.findings_summary = list(findings_summary or [])
    task.raw_output_object_id = raw_output_object_id
    task.raw_output_sha256 = raw_output_sha256
    task.raw_output_format = raw_output_format
    task.raw_output_size_bytes = raw_output_size_bytes
    task.tool_version = tool_version
    task.tool_digest = tool_digest
    task.adapter_version = adapter_version
    task.normalizer_version = normalizer_version
    task.ruleset_version = ruleset_version or task.ruleset_version
    task.ruleset_digest = ruleset_digest
    task.input_type = input_type
    task.execution_config = dict(execution_config or {})
    task.engine_metadata = dict(engine_metadata or {})
    task.worker_id = worker_id
    if coverage:
        task.coverage = dict(coverage)
    if errors:
        task.errors = list(errors)
    if skipped_reasons:
        task.skipped_reasons = list(skipped_reasons)

    attempt = await _current_attempt(db, task.id, task.attempts)
    if attempt is not None:
        attempt.status = target_status
        attempt.outcome = outcome
        attempt.error_category = category
        attempt.error_detail = error_detail
        attempt.finished_at = now
        attempt.duration_ms = duration_ms
        attempt.exit_code = exit_code
        attempt.stdout_bytes = stdout_bytes
        attempt.stderr_bytes = stderr_bytes
        attempt.stdout_truncated = stdout_truncated
        attempt.stderr_truncated = stderr_truncated
        attempt.tool_path = tool_path
        attempt.tool_version = tool_version

    _record_transition(
        db,
        entity="engine_run",
        analysis_run_id=task.analysis_run_id,
        engine_run_id=task.id,
        from_state=previous_status.value,
        to_state=target_status.value,
        actor=worker_id,
        reason=error_detail,
        attempt_number=task.attempts,
        details={"outcome": outcome.value, "error_category": category.value},
    )
    _audit(
        db,
        case_id=await _case_id_of_job(db, task.analysis_run_id),
        artifact_id=task.artifact_id,
        action=AuditAction.ENGINE_RUN_COMPLETE,
        actor=worker_id,
        details={
            "engine_run_id": str(task.id),
            "engine": task.engine,
            "status": target_status.value,
            "outcome": outcome.value,
            "error_category": category.value,
            "attempt": task.attempts,
            "findings": len(task.findings_summary),
        },
    )

    await db.commit()
    await db.refresh(task)

    # The normalized findings are stored after the task itself: the task row
    # is the state, the findings are the evidence that belongs to it.
    if findings:
        try:
            await store_findings(
                db,
                task=task,
                payloads=findings,
                normalizer_version=normalizer_version,
            )
        except FindingValidationError as exc:
            logger.warning("findings_rejected", engine_run_id=str(task.id), error=str(exc))
            task.errors = list(task.errors) + [str(exc)[:512]]
            task.outcome = EngineOutcome.INVALID_OUTPUT
            task.status = EngineRunStatus.FAILED
            await db.commit()
            await db.refresh(task)

    await _refresh_job_status(db, task.analysis_run_id, actor=worker_id, reason="task finished")
    await _refresh_job_coverage(db, task.analysis_run_id)
    await db.refresh(task)
    return task


async def _current_attempt(
    db: AsyncSession, engine_run_id: UUID, attempt_number: int
) -> EngineRunAttempt | None:
    stmt = select(EngineRunAttempt).where(
        EngineRunAttempt.engine_run_id == engine_run_id,
        EngineRunAttempt.attempt_number == attempt_number,
    )
    return (await db.execute(stmt)).scalar_one_or_none()


async def _refresh_job_status(
    db: AsyncSession, job_id: UUID, actor: str, reason: str
) -> AnalysisRun | None:
    """Recompute the job state from its tasks and record the transition."""
    job = await db.get(AnalysisRun, job_id)
    if job is None:
        return None

    tasks = await _tasks_of(db, job_id)
    if not tasks:
        return job

    new_status = aggregate_analysis_status([task.status for task in tasks])
    if new_status == job.status:
        return job

    previous = job.status
    try:
        assert_analysis_run_transition(previous, new_status)
    except InvalidStateTransition:
        # The aggregate would move the job backwards (for example a late
        # worker finishing after the job was cancelled). The job state is
        # authoritative in that case and the task's late result is ignored.
        logger.warning(
            "analysis_run_transition_rejected",
            analysis_run_id=str(job.id),
            current=previous.value,
            target=new_status.value,
        )
        await db.commit()
        return job

    job.status = new_status
    if (
        new_status
        in (
            AnalysisRunStatus.RUNNING,
            AnalysisRunStatus.QUEUED,
            AnalysisRunStatus.RETRY_SCHEDULED,
        )
        and job.started_at is None
    ):
        job.started_at = _now()
    if new_status not in (
        AnalysisRunStatus.PENDING,
        AnalysisRunStatus.QUEUED,
        AnalysisRunStatus.RUNNING,
        AnalysisRunStatus.RETRY_SCHEDULED,
        AnalysisRunStatus.CANCEL_REQUESTED,
    ):
        job.completed_at = _now()

    _record_transition(
        db,
        entity="analysis_run",
        analysis_run_id=job.id,
        from_state=previous.value,
        to_state=new_status.value,
        actor=actor,
        reason=reason,
    )
    if new_status in (
        AnalysisRunStatus.SUCCEEDED,
        AnalysisRunStatus.PARTIAL,
        AnalysisRunStatus.FAILED,
        AnalysisRunStatus.SKIPPED,
        AnalysisRunStatus.CANCELLED,
        AnalysisRunStatus.TIMED_OUT,
    ):
        _audit(
            db,
            case_id=job.case_id,
            artifact_id=job.artifact_id,
            action=AuditAction.ANALYSIS_COMPLETE,
            actor=actor,
            details={
                "analysis_run_id": str(job.id),
                "status": new_status.value,
                "reason": reason,
            },
        )
    await db.commit()
    return job


# --- cancellation and retry -------------------------------------------------


async def _refresh_job_coverage(db: AsyncSession, job_id: UUID) -> AnalysisRun | None:
    """Recompute the coverage of a job from the coverage of its tasks.

    A surface that no task could analyse is *absent* from the coverage, not
    zero: a missing engine must never look like an analysed surface.
    """
    job = await db.get(AnalysisRun, job_id)
    if job is None:
        return None
    tasks = await _tasks_of(db, job_id)
    if not tasks:
        return job

    coverage: dict[str, float] = {}
    for task in tasks:
        for surface, fraction in (task.coverage or {}).items():
            previous = coverage.get(surface)
            if previous is None or fraction < previous:
                coverage[surface] = fraction
    job.coverage = coverage
    await db.commit()
    return job


async def cancel_job(
    db: AsyncSession,
    job_id: UUID,
    principal: Principal,
    reason: str = "cancelled by user",
) -> AnalysisRun:
    """Request cancellation of a job.

    A task that has not started is cancelled outright. A task that is running
    is asked to stop (``CANCEL_REQUESTED``); the worker observes the request
    on its next heartbeat, terminates the work and reports the outcome. If
    the worker is gone, the reconciler finalises the cancellation when the
    lease expires — a cancelled job never stays running forever.

    A job that has already finished cannot be cancelled, and the request is
    refused with a conflict rather than silently accepted: a caller that gets
    a success for a cancellation that did not happen would believe that work
    it thought it had stopped is no longer running.
    """
    job = await db.get(AnalysisRun, job_id)
    if job is None:
        raise ResourceNotFoundError("Analysis run not found.")
    case = await db.get(Case, job.case_id)
    enforce_case_access(principal, case, Action.WRITE)

    if is_terminal_analysis_run(job.status):
        raise ResourceConflictError(
            f"This job has already finished (status: {job.status.value}) and cannot be cancelled."
        )

    now = _now()
    tasks = await _tasks_of(db, job_id)
    # Whether anything is actually in flight has to be known *before* the
    # tasks are moved, otherwise the job would be reported as cancelled while
    # a worker is still running the task.
    had_running_task = any(task.status == EngineRunStatus.RUNNING for task in tasks)
    for task in tasks:
        if is_terminal_engine_run(task.status):
            continue
        previous = task.status
        if task.status == EngineRunStatus.RUNNING:
            target = EngineRunStatus.CANCEL_REQUESTED
            task.cancel_requested_at = now
            task.cancel_reason = reason
        else:
            target = EngineRunStatus.CANCELLED
            task.cancel_requested_at = now
            task.cancel_reason = reason
            task.completed_at = now
            task.outcome = EngineOutcome.CANCELLED
            task.error_category = ErrorCategory.CANCELLED
            task.queue_published_at = None
        assert_engine_run_transition(previous, target)
        task.status = target
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=job.id,
            engine_run_id=task.id,
            from_state=previous.value,
            to_state=target.value,
            actor=principal.user_id,
            reason=reason,
            attempt_number=task.attempts,
        )

    job.cancel_requested_at = now
    job.cancel_reason = reason
    if job.status not in (
        AnalysisRunStatus.SUCCEEDED,
        AnalysisRunStatus.PARTIAL,
        AnalysisRunStatus.FAILED,
        AnalysisRunStatus.SKIPPED,
        AnalysisRunStatus.CANCELLED,
        AnalysisRunStatus.TIMED_OUT,
    ):
        previous_job_status = job.status
        job_target: AnalysisRunStatus = (
            AnalysisRunStatus.CANCEL_REQUESTED if had_running_task else AnalysisRunStatus.CANCELLED
        )
        assert_analysis_run_transition(previous_job_status, job_target)
        job.status = job_target
        _record_transition(
            db,
            entity="analysis_run",
            analysis_run_id=job.id,
            from_state=previous_job_status.value,
            to_state=job_target.value,
            actor=principal.user_id,
            reason=reason,
        )

    _audit(
        db,
        case_id=job.case_id,
        artifact_id=job.artifact_id,
        action=AuditAction.ANALYSIS_CANCEL,
        actor=principal.user_id,
        details={"analysis_run_id": str(job.id), "reason": reason},
    )

    await db.commit()
    await db.refresh(job)
    return job


async def retry_job(
    db: AsyncSession,
    job_id: UUID,
    principal: Principal,
    reason: str = "operator retry",
) -> AnalysisRun:
    """Re-queue the failed or timed-out tasks of a job.

    This is an explicit operator action, so it starts a fresh attempt budget
    (the automatic lease-expiry retries keep theirs). The previous attempts
    stay in the history: a retry never erases the evidence of what happened
    before it.
    """
    job = await db.get(AnalysisRun, job_id)
    if job is None:
        raise ResourceNotFoundError("Analysis run not found.")
    # The authorization comes before the state check: a caller who may not
    # act on the job learns nothing about whether it *could* be retried.
    case = await db.get(Case, job.case_id)
    enforce_case_access(principal, case, Action.WRITE)

    tasks = await _tasks_of(db, job_id)
    retryable = [
        task for task in tasks if task.status in (EngineRunStatus.FAILED, EngineRunStatus.TIMED_OUT)
    ]
    if not retryable:
        raise ResourceConflictError("This job has no failed or timed-out task to retry.")

    now = _now()
    for task in retryable:
        previous = task.status
        assert_operator_retry_transition(previous, EngineRunStatus.QUEUED)
        task.status = EngineRunStatus.QUEUED
        task.attempts = 0
        task.completed_at = None
        task.started_at = None
        task.lease_expires_at = None
        task.dispatch_token = None
        task.last_heartbeat_at = None
        task.next_attempt_at = None
        task.queue_published_at = None
        task.outcome = EngineOutcome.NOT_STARTED
        task.error_category = ErrorCategory.NONE
        task.error_detail = None
        task.error = None
        task.findings_summary = []
        task.raw_output_object_id = None
        task.deadline_at = now + timedelta(seconds=task.timeout_seconds)
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=job.id,
            engine_run_id=task.id,
            from_state=previous.value,
            to_state=EngineRunStatus.QUEUED.value,
            actor=principal.user_id,
            reason=reason,
        )

    job.retry_count += 1
    job.completed_at = None
    job.error = None
    previous_job_status = job.status
    assert_operator_analysis_retry_transition(previous_job_status, AnalysisRunStatus.QUEUED)
    _record_transition(
        db,
        entity="analysis_run",
        analysis_run_id=job.id,
        from_state=previous_job_status.value,
        to_state=AnalysisRunStatus.QUEUED.value,
        actor=principal.user_id,
        reason=reason,
    )
    job.status = AnalysisRunStatus.QUEUED

    _audit(
        db,
        case_id=job.case_id,
        artifact_id=job.artifact_id,
        action=AuditAction.ANALYSIS_RETRY,
        actor=principal.user_id,
        details={
            "analysis_run_id": str(job.id),
            "reason": reason,
            "retried_tasks": [str(task.id) for task in retryable],
        },
    )

    await db.commit()
    await db.refresh(job)
    return job


# --- reconciliation ---------------------------------------------------------


async def recover_stale_tasks(db: AsyncSession, now: datetime | None = None) -> list[EngineRun]:
    """Reclaim tasks whose worker stopped renewing its lease.

    A worker that dies leaves its task ``RUNNING`` with a lease that is no
    longer renewed. The task is then either

    * cancelled, if a cancellation was requested (the operator's intent wins
      over the retry policy), or
    * scheduled for another attempt, if the attempt budget allows it, or
    * failed, if the budget is exhausted.

    This is what stops a crashed worker from leaving a job running forever.
    """
    settings = get_settings()
    moment = now or _now()

    stmt = (
        select(EngineRun)
        .where(
            EngineRun.status == EngineRunStatus.RUNNING,
            EngineRun.lease_expires_at.is_not(None),
            EngineRun.lease_expires_at <= moment,
        )
        .with_for_update(skip_locked=True)
    )
    stale = list((await db.execute(stmt)).scalars().all())
    recovered: list[EngineRun] = []

    for task in stale:
        previous = task.status
        task.lease_expires_at = None
        task.dispatch_token = None

        attempt = await _current_attempt(db, task.id, task.attempts)
        if attempt is not None:
            attempt.status = EngineRunStatus.FAILED
            attempt.outcome = EngineOutcome.INFRASTRUCTURE_FAILURE
            attempt.error_category = ErrorCategory.TRANSIENT
            attempt.error_detail = "Worker lease expired before the result was recorded."
            attempt.finished_at = moment

        if task.cancel_requested_at is not None:
            target = EngineRunStatus.CANCELLED
            task.outcome = EngineOutcome.CANCELLED
            task.error_category = ErrorCategory.CANCELLED
            task.error_detail = task.cancel_reason or "cancelled"
            task.completed_at = moment
        elif task.attempts >= task.max_attempts or not is_retryable(ErrorCategory.TRANSIENT):
            # The attempt budget is spent, or the failure is not transient, so
            # another attempt would only reach the same answer.
            target = EngineRunStatus.FAILED
            task.outcome = EngineOutcome.INFRASTRUCTURE_FAILURE
            task.error_category = ErrorCategory.TRANSIENT
            task.error_detail = (
                f"Worker lease expired and the attempt budget "
                f"({task.max_attempts}) is exhausted."
            )
            task.completed_at = moment
        else:
            target = EngineRunStatus.RETRY_SCHEDULED
            delay = _backoff_seconds(
                task.attempts,
                settings.JOB_BACKOFF_BASE_SECONDS,
                settings.JOB_BACKOFF_MAX_SECONDS,
            )
            task.next_attempt_at = moment + timedelta(seconds=delay)
            task.outcome = EngineOutcome.INFRASTRUCTURE_FAILURE
            task.error_category = ErrorCategory.TRANSIENT
            task.error_detail = "Worker lease expired; another attempt is scheduled."

        assert_engine_run_transition(previous, target)
        task.status = target
        task.queue_published_at = None
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=task.analysis_run_id,
            engine_run_id=task.id,
            from_state=previous.value,
            to_state=target.value,
            actor="reconciler",
            reason=task.error_detail,
            attempt_number=task.attempts,
        )
        recovered.append(task)

    if recovered:
        await db.commit()
        for task in recovered:
            await _refresh_job_status(
                db, task.analysis_run_id, actor="reconciler", reason="stale lease reclaimed"
            )
    return recovered


async def promote_retry_scheduled_tasks(
    db: AsyncSession, now: datetime | None = None
) -> list[EngineRun]:
    """Move tasks whose backoff has elapsed back into the queue."""
    moment = now or _now()
    stmt = (
        select(EngineRun)
        .where(
            EngineRun.status == EngineRunStatus.RETRY_SCHEDULED,
            EngineRun.next_attempt_at.is_not(None),
            EngineRun.next_attempt_at <= moment,
        )
        .with_for_update(skip_locked=True)
    )
    promoted = list((await db.execute(stmt)).scalars().all())
    for task in promoted:
        previous = task.status
        assert_engine_run_transition(previous, EngineRunStatus.QUEUED)
        task.status = EngineRunStatus.QUEUED
        task.next_attempt_at = None
        task.queue_published_at = None
        task.deadline_at = moment + timedelta(seconds=task.timeout_seconds)
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=task.analysis_run_id,
            engine_run_id=task.id,
            from_state=previous.value,
            to_state=EngineRunStatus.QUEUED.value,
            actor="reconciler",
            reason="retry backoff elapsed",
            attempt_number=task.attempts,
        )
    if promoted:
        await db.commit()
        for task in promoted:
            await _refresh_job_status(
                db, task.analysis_run_id, actor="reconciler", reason="task re-queued for retry"
            )
    return promoted


async def timeout_expired_tasks(db: AsyncSession, now: datetime | None = None) -> list[EngineRun]:
    """Fail tasks that blew their wall-clock deadline."""
    moment = now or _now()
    stmt = (
        select(EngineRun)
        .where(
            EngineRun.status.in_(
                [EngineRunStatus.RUNNING, EngineRunStatus.QUEUED, EngineRunStatus.RETRY_SCHEDULED]
            ),
            EngineRun.deadline_at.is_not(None),
            EngineRun.deadline_at <= moment,
        )
        .with_for_update(skip_locked=True)
    )
    expired = list((await db.execute(stmt)).scalars().all())
    for task in expired:
        previous = task.status
        target = EngineRunStatus.TIMED_OUT
        assert_engine_run_transition(previous, target)
        task.status = target
        task.outcome = EngineOutcome.TIMEOUT
        task.error_category = ErrorCategory.TIMEOUT
        task.error_detail = f"Task exceeded its deadline of {task.timeout_seconds}s."
        task.completed_at = moment
        task.lease_expires_at = None
        task.dispatch_token = None
        task.queue_published_at = None
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=task.analysis_run_id,
            engine_run_id=task.id,
            from_state=previous.value,
            to_state=target.value,
            actor="reconciler",
            reason=task.error_detail,
            attempt_number=task.attempts,
        )
    if expired:
        await db.commit()
        for task in expired:
            await _refresh_job_status(
                db, task.analysis_run_id, actor="reconciler", reason="task timed out"
            )
    return expired


async def finalise_cancelled_tasks(
    db: AsyncSession, now: datetime | None = None
) -> list[EngineRun]:
    """Cancel tasks whose worker vanished after a cancellation was requested."""
    moment = now or _now()
    stmt = (
        select(EngineRun)
        .where(
            EngineRun.status == EngineRunStatus.CANCEL_REQUESTED,
            EngineRun.cancel_requested_at.is_not(None),
            EngineRun.lease_expires_at.is_not(None),
            EngineRun.lease_expires_at <= moment,
        )
        .with_for_update(skip_locked=True)
    )
    orphaned = list((await db.execute(stmt)).scalars().all())
    for task in orphaned:
        previous = task.status
        assert_engine_run_transition(previous, EngineRunStatus.CANCELLED)
        task.status = EngineRunStatus.CANCELLED
        task.outcome = EngineOutcome.CANCELLED
        task.error_category = ErrorCategory.CANCELLED
        task.error_detail = task.cancel_reason or "cancelled while the worker was unreachable"
        task.completed_at = moment
        task.lease_expires_at = None
        task.dispatch_token = None
        _record_transition(
            db,
            entity="engine_run",
            analysis_run_id=task.analysis_run_id,
            engine_run_id=task.id,
            from_state=previous.value,
            to_state=EngineRunStatus.CANCELLED.value,
            actor="reconciler",
            reason=task.error_detail,
            attempt_number=task.attempts,
        )
    if orphaned:
        await db.commit()
        for task in orphaned:
            await _refresh_job_status(
                db, task.analysis_run_id, actor="reconciler", reason="cancellation finalised"
            )
    return orphaned


# --- status -----------------------------------------------------------------


@dataclass(frozen=True)
class WorkerStatusInfo:
    """The liveness of one worker."""

    worker_id: str
    hostname: str | None
    version: str | None
    started_at: datetime
    last_seen_at: datetime
    last_seen_seconds_ago: float
    stale: bool
    current_engine_run_id: str | None
    jobs_completed: int
    jobs_failed: int
    concurrency: int
    draining: bool = False


@dataclass
class QueueStatus:
    """Operational status of the queue and of the workers."""

    queue_reachable: bool
    queue_depth: int
    depth_by_band: dict[str, int]
    oldest_waiting_seconds: float | None
    counts_by_status: dict[str, int]
    active_jobs: int
    failed_jobs: int
    timed_out_jobs: int
    stale_tasks: int
    workers: list[WorkerStatusInfo]


async def collect_status(
    db: AsyncSession,
    queue: JobQueue | None,
    settings: Settings | None = None,
    principal: Principal | None = None,
) -> QueueStatus:
    """Collect the operational status shown to operators.

    Everything here is bounded and aggregated: no case names, no artifact
    filenames, no job identifiers.

    When a principal is given, the counts are **the caller's**: the
    deployment's volume is the volume of other principals' work, and
    publishing it to every caller is a disclosure even though no name is
    in it. The queue's own depth is a property of the deployment and is
    reported as it is.
    """
    conf = settings or get_settings()
    now = _now()

    queue_reachable = False
    depth_by_band: dict[str, int] = {}
    if queue is not None:
        try:
            queue_reachable = await queue.ping()
            for band in conf.analysis_queue_bands:
                depth_by_band[str(band)] = await queue.depth(band)
        except Exception as exc:  # noqa: BLE001 - the queue may be down
            logger.warning("queue_status_failed", error=str(exc))

    # The counts are the caller's when a principal is given: the
    # deployment's volume is other principals' work.
    scope = (
        restrict_to_visible_engine_runs(principal, select(EngineRun.id)).subquery()
        if principal is not None
        else None
    )
    job_scope = (
        restrict_to_visible_cases(principal, select(AnalysisRun.id), AnalysisRun).subquery()
        if principal is not None
        else None
    )

    counts_stmt = select(EngineRun.status, func.count()).group_by(EngineRun.status)
    if scope is not None:
        counts_stmt = counts_stmt.where(EngineRun.id.in_(select(scope.c.id)))
    counts_by_status = {
        status.value: int(count) for status, count in (await db.execute(counts_stmt)).all()
    }

    job_counts_stmt = select(AnalysisRun.status, func.count()).group_by(AnalysisRun.status)
    if job_scope is not None:
        job_counts_stmt = job_counts_stmt.where(AnalysisRun.id.in_(select(job_scope.c.id)))
    job_counts = {
        status.value: int(count) for status, count in (await db.execute(job_counts_stmt)).all()
    }

    oldest_stmt = select(func.min(EngineRun.created_at)).where(
        EngineRun.status == EngineRunStatus.QUEUED
    )
    if scope is not None:
        oldest_stmt = oldest_stmt.where(EngineRun.id.in_(select(scope.c.id)))
    oldest = (await db.execute(oldest_stmt)).scalar_one_or_none()
    oldest_age = (now - oldest).total_seconds() if oldest else None

    stale_stmt = (
        select(func.count())
        .select_from(EngineRun)
        .where(
            EngineRun.status == EngineRunStatus.RUNNING,
            EngineRun.lease_expires_at.is_not(None),
            EngineRun.lease_expires_at <= now,
        )
    )
    if scope is not None:
        stale_stmt = stale_stmt.where(EngineRun.id.in_(select(scope.c.id)))
    stale = int((await db.execute(stale_stmt)).scalar_one())

    workers = await list_workers(db, conf.WORKER_STALE_AFTER_SECONDS)

    return QueueStatus(
        queue_reachable=queue_reachable,
        queue_depth=sum(depth_by_band.values()),
        depth_by_band=depth_by_band,
        oldest_waiting_seconds=oldest_age,
        counts_by_status=counts_by_status,
        active_jobs=job_counts.get(AnalysisRunStatus.RUNNING.value, 0)
        + job_counts.get(AnalysisRunStatus.QUEUED.value, 0),
        failed_jobs=job_counts.get(AnalysisRunStatus.FAILED.value, 0),
        timed_out_jobs=job_counts.get(AnalysisRunStatus.TIMED_OUT.value, 0),
        stale_tasks=stale,
        workers=workers,
    )


async def list_workers(db: AsyncSession, stale_after_seconds: int) -> list[WorkerStatusInfo]:
    """The workers and how long ago each was heard from."""
    now = _now()
    stmt = select(WorkerHeartbeat).order_by(WorkerHeartbeat.worker_id)
    rows = list((await db.execute(stmt)).scalars().all())
    workers: list[WorkerStatusInfo] = []
    for row in rows:
        age = (now - row.last_seen_at).total_seconds()
        workers.append(
            WorkerStatusInfo(
                worker_id=row.worker_id,
                hostname=row.hostname,
                version=row.version,
                started_at=row.started_at,
                last_seen_at=row.last_seen_at,
                last_seen_seconds_ago=round(age, 3),
                stale=age > stale_after_seconds,
                current_engine_run_id=str(row.current_engine_run_id)
                if row.current_engine_run_id
                else None,
                jobs_completed=row.jobs_completed,
                jobs_failed=row.jobs_failed,
                concurrency=row.concurrency,
                draining=bool((row.details or {}).get("draining")),
            )
        )
    return workers


async def record_worker_heartbeat(
    db: AsyncSession,
    worker_id: str,
    *,
    hostname: str | None = None,
    version: str | None = None,
    current_engine_run_id: UUID | None = None,
    concurrency: int = 1,
    jobs_completed: int | None = None,
    jobs_failed: int | None = None,
    details: dict[str, object] | None = None,
) -> WorkerHeartbeat:
    """Record that a worker is alive.

    The row is the evidence used to report worker health. A worker that stops
    heart-beating is reported as stale rather than healthy.
    """
    now = _now()
    stmt = select(WorkerHeartbeat).where(WorkerHeartbeat.worker_id == worker_id).with_for_update()
    row = (await db.execute(stmt)).scalar_one_or_none()
    if row is None:
        row = WorkerHeartbeat(worker_id=worker_id, started_at=now)
        db.add(row)
    row.last_seen_at = now
    row.hostname = hostname or row.hostname
    row.version = version or row.version
    row.current_engine_run_id = current_engine_run_id
    row.concurrency = concurrency
    if jobs_completed is not None:
        row.jobs_completed = jobs_completed
    if jobs_failed is not None:
        row.jobs_failed = jobs_failed
    if details is not None:
        row.details = {**(row.details or {}), **details}
    await db.commit()
    await db.refresh(row)
    return row


async def authorize_job_access(
    db: AsyncSession,
    job_id: UUID,
    principal: Principal,
    action: Action = Action.READ,
) -> AnalysisRun:
    """The job, when the caller may act on it.

    The decision is made in the service layer: the route supplies the
    principal, and the service decides. A route that forgets to call this
    would be a hole, which is why the check is one call rather than a
    condition repeated in every handler.
    """
    job = await db.get(AnalysisRun, job_id)
    if job is None:
        raise ResourceNotFoundError("Analysis run not found.")
    case = await db.get(Case, job.case_id)
    enforce_case_access(principal, case, action)
    return job


async def get_job(db: AsyncSession, job_id: UUID) -> AnalysisRun:
    job = await db.get(AnalysisRun, job_id)
    if job is None:
        raise ResourceNotFoundError("Analysis run not found.")
    return job


async def get_job_with_tasks(db: AsyncSession, job_id: UUID) -> tuple[AnalysisRun, list[EngineRun]]:
    job = await get_job(db, job_id)
    tasks = await _tasks_of(db, job_id)
    return job, tasks


async def list_jobs(
    db: AsyncSession,
    principal: Principal,
    *,
    case_id: UUID | None = None,
    status: AnalysisRunStatus | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[AnalysisRun], int]:
    """List the jobs inside the caller's case scope, newest first.

    The caller's scope is applied **in the query**, before the pagination,
    so the total is the caller's total and a page cannot reveal the
    existence of another principal's jobs.
    """
    filters = []
    if case_id is not None:
        filters.append(AnalysisRun.case_id == case_id)
    if status is not None:
        filters.append(AnalysisRun.status == status)

    count_stmt = select(func.count()).select_from(AnalysisRun)
    list_stmt = select(AnalysisRun)
    if filters:
        count_stmt = count_stmt.where(*filters)
        list_stmt = list_stmt.where(*filters)
    count_stmt = restrict_to_visible_cases(principal, count_stmt, AnalysisRun)
    list_stmt = restrict_to_visible_cases(principal, list_stmt, AnalysisRun)

    total = int((await db.execute(count_stmt)).scalar_one())
    stmt = (
        list_stmt.order_by(AnalysisRun.created_at.desc(), AnalysisRun.id.desc())
        .options(selectinload(AnalysisRun.engine_runs))
        .limit(limit)
        .offset(offset)
    )
    jobs = list((await db.execute(stmt)).scalars().unique().all())
    return jobs, total


async def job_history(
    db: AsyncSession, job_id: UUID
) -> tuple[list[EngineRunAttempt], list[JobStateTransition]]:
    """The execution history of a job: every attempt and every transition."""
    job = await get_job(db, job_id)
    attempts_stmt = (
        select(EngineRunAttempt)
        .join(EngineRun, EngineRun.id == EngineRunAttempt.engine_run_id)
        .where(EngineRun.analysis_run_id == job.id)
        .order_by(EngineRunAttempt.started_at)
    )
    attempts = list((await db.execute(attempts_stmt)).scalars().all())
    transitions_stmt = (
        select(JobStateTransition)
        .where(JobStateTransition.analysis_run_id == job.id)
        .order_by(JobStateTransition.occurred_at)
    )
    transitions = list((await db.execute(transitions_stmt)).scalars().all())
    return attempts, transitions


__all__ = [
    "ClaimOutcome",
    "EngineRequest",
    "HeartbeatOutcome",
    "JobRequest",
    "QueueStatus",
    "WorkerStatusInfo",
    "SubmitOutcome",
    "cancel_job",
    "claim_task",
    "collect_status",
    "complete_task",
    "compute_engine_idempotency_key",
    "compute_job_idempotency_key",
    "finalise_cancelled_tasks",
    "get_job",
    "get_job_with_tasks",
    "heartbeat_task",
    "job_history",
    "list_jobs",
    "list_workers",
    "promote_retry_scheduled_tasks",
    "publish_pending_tasks",
    "recover_stale_tasks",
    "record_worker_heartbeat",
    "retry_job",
    "submit_job",
    "timeout_expired_tasks",
]
