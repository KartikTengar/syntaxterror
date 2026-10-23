"""Analysis job API (Phase 03).

The public surface for submitting and watching analysis work. Status updates
are **polled**: the endpoints return the current state, and the frontend (a
later phase) polls them. Server-sent events were deliberately not added —
nothing in the current phase scope needs a push channel, and a half-implemented
one would be a liability rather than a feature.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from droidtrace_evidence.version import EVIDENCE_CONTRACT_VERSION, NORMALIZER_VERSION
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    AuditAction,
    AuditEvent,
    EngineRun,
    Finding,
)
from droidtrace.db.session import get_db
from droidtrace.queue.redis_queue import InMemoryJobQueue, JobQueue
from droidtrace.services.analysis_service import (
    EngineRequest,
    JobRequest,
    authorize_job_access,
    cancel_job,
    collect_status,
    get_job_with_tasks,
    job_history,
    list_jobs,
    retry_job,
    submit_job,
)
from droidtrace.services.authorization import Action, CurrentPrincipal, ReadPrincipal, Role
from droidtrace.services.disposition_service import (
    DispositionError,
    disposition_history,
    record_disposition,
)
from droidtrace.services.evidence_service import (
    FindingValidationError,
    list_findings,
    list_groups,
    renormalize_report,
)
from droidtrace.services.job_state import INCOMPLETE_OUTCOMES
from droidtrace.services.rate_limit import AnalysisRateLimit

router = APIRouter(
    prefix="/analysis",
    tags=["analysis"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)


#: The dispatch queue the API publishes to. Installed at start-up.
_default_queue: JobQueue | None = None


def get_queue() -> JobQueue:
    """The dispatch queue.

    Installed at application start-up with the real Redis-backed queue. When
    no queue has been installed (a unit test that does not care about
    dispatch, or the OpenAPI schema generation) an in-process queue is used,
    so the API is always usable.
    """
    global _default_queue
    if _default_queue is None:
        _default_queue = InMemoryJobQueue()
    return _default_queue


def set_queue(queue: JobQueue) -> None:
    """Install the dispatch queue used by the API."""
    global _default_queue
    _default_queue = queue


class EngineRequestModel(BaseModel):
    """One engine to run."""

    model_config = ConfigDict(extra="forbid")

    engine: str = Field(..., min_length=1, max_length=50)
    engine_version: str = Field(..., min_length=1, max_length=50)
    ruleset_version: str | None = Field(default=None, max_length=50)
    config_digest: str = Field(default="", max_length=64)
    priority: int = Field(default=10, ge=1, le=100)
    timeout_seconds: int = Field(default=300, ge=1, le=3600)
    resource_limits: dict[str, int] = Field(default_factory=dict)


class JobCreateRequest(BaseModel):
    """The request to schedule an analysis."""

    model_config = ConfigDict(extra="forbid")

    case_id: UUID
    artifact_id: UUID
    engines: list[EngineRequestModel] = Field(..., min_length=1, max_length=16)


class TaskResponse(BaseModel):
    """The state and outcome of one task."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    engine: str
    engine_version: str
    ruleset_version: str | None
    config_digest: str
    status: str
    outcome: str
    error_category: str
    error_detail: str | None
    attempts: int
    max_attempts: int
    priority: int
    timeout_seconds: int
    worker_id: str | None
    started_at: datetime | None
    completed_at: datetime | None
    lease_expires_at: datetime | None
    last_heartbeat_at: datetime | None
    cancel_requested_at: datetime | None
    findings_count: int
    raw_output_object_id: str | None
    raw_output_sha256: str | None = None
    raw_output_format: str | None = None
    tool_version: str | None = None
    tool_digest: str | None = None
    adapter_version: str | None = None
    normalizer_version: str | None = None
    input_type: str | None = None
    coverage: dict[str, float]
    errors: list[str]
    skipped_reasons: list[str]
    # False unless the engine actually completed the analysis. A task that
    # failed must never be presented as "nothing was found".
    analysis_completed: bool


class JobResponse(BaseModel):
    """The state of a job and of its tasks."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    artifact_id: UUID
    status: str
    started_at: datetime | None
    completed_at: datetime | None
    requested_by: str | None
    idempotency_key: str | None
    retry_count: int
    cancel_requested_at: datetime | None
    cancel_reason: str | None
    engine_versions: dict[str, str]
    ruleset_versions: dict[str, str]
    config_digests: dict[str, str]
    coverage: dict[str, float]
    tasks: list[TaskResponse] = Field(default_factory=list)
    # True only when every task completed its analysis.
    analysis_completed: bool


class JobListResponse(BaseModel):
    """A page of jobs."""

    total: int
    limit: int
    offset: int
    items: list[JobResponse]


class AttemptResponse(BaseModel):
    """One execution attempt."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    engine_run_id: UUID
    attempt_number: int
    worker_id: str | None
    status: str
    outcome: str
    error_category: str
    error_detail: str | None
    started_at: datetime
    finished_at: datetime | None
    duration_ms: int | None
    exit_code: int | None
    stdout_bytes: int
    stderr_bytes: int
    stdout_truncated: bool
    stderr_truncated: bool
    tool_version: str | None


class TransitionResponse(BaseModel):
    """One recorded state transition.

    A job has two levels of transitions: those of the job itself and those of
    its tasks. ``entity`` says which level a transition belongs to, and
    ``engine_run_id`` identifies the task when there is one.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    entity: str
    engine_run_id: UUID | None
    from_state: str
    to_state: str
    actor: str
    reason: str | None
    attempt_number: int | None
    occurred_at: datetime


class HistoryResponse(BaseModel):
    """The execution history of a job."""

    job_id: UUID
    attempts: list[AttemptResponse]
    transitions: list[TransitionResponse]


class CancelRequest(BaseModel):
    """A cancellation request."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="cancelled by user", max_length=512)


class EvidenceRefResponse(BaseModel):
    """One piece of evidence that supports a finding."""

    model_config = ConfigDict(from_attributes=True)

    type: str
    identifier: str
    description: str | None = None
    location: dict | None = None
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = None
    data: dict = Field(default_factory=dict)


class FindingResponse(BaseModel):
    """One normalized finding.

    The response carries the normalized values *and* the engine's own
    severity and score, separately, so that a consumer never has to guess
    which is which.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    finding_id: str
    contract_version: str
    normalizer_version: str
    engine: str
    engine_version: str
    ruleset_version: str | None = None
    rule_id: str
    rule_version: str | None = None
    rule_title: str | None = None
    title: str
    description: str | None = None
    remediation: str | None = None
    category: str
    severity: str
    native_severity: str | None = None
    native_score: float | None = None
    confidence: float | None = None
    evidence_strength: str
    evidence_classification: str
    source_artifact_sha256: str
    source_location: dict | None = None
    evidence: list[EvidenceRefResponse] = Field(default_factory=list)
    issue_key: str
    observed_at: datetime
    provenance: dict = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    triage_status: str
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = None


class FindingListResponse(BaseModel):
    """The findings of a job.

    The envelope is the same as every other list: ``total`` is the number
    of matching findings, ``limit`` and ``offset`` are the page that was
    asked for, and ``items`` is the page itself.
    """

    job_id: UUID
    contract_version: str
    normalizer_version: str
    total: int
    limit: int
    offset: int
    items: list[FindingResponse]


class FindingGroupMemberResponse(BaseModel):
    """One observation inside a group."""

    model_config = ConfigDict(from_attributes=True)

    finding_id: str
    engine: str
    relation: str
    independently_conclusive: bool


class FindingGroupResponse(BaseModel):
    """A group of observations that describe the same issue."""

    model_config = ConfigDict(from_attributes=True)

    group_id: str
    kind: str
    issue_key: str
    primary_finding_id: str
    distinct_engines: list[str] = Field(default_factory=list)
    member_count: int
    #: Always false. Cross-engine agreement is corroboration, not proof.
    constitutes_confirmation: bool = False
    members: list[FindingGroupMemberResponse] = Field(default_factory=list)


class FindingGroupListResponse(BaseModel):
    """The groups of a job."""

    job_id: UUID
    total: int
    items: list[FindingGroupResponse]


class RenormalizeRequest(BaseModel):
    """A request to normalize a preserved raw report again."""

    model_config = ConfigDict(extra="forbid")

    normalizer_version: str = Field(..., min_length=1, max_length=32)


class RenormalizeResponse(BaseModel):
    """The result of a re-normalization."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    engine_run_id: UUID
    raw_output_object_id: str
    raw_output_sha256: str
    raw_output_format: str
    normalizer_version: str
    contract_version: str
    status: str
    error_detail: str | None = None
    findings_created: int
    created_at: datetime


class WorkerStatus(BaseModel):
    """One worker's liveness."""

    model_config = ConfigDict(from_attributes=True)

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


class QueueStatusResponse(BaseModel):
    """Operational status of the queue and the workers."""

    queue_reachable: bool
    queue_depth: int
    depth_by_band: dict[str, int]
    oldest_waiting_seconds: float | None
    counts_by_status: dict[str, int]
    active_jobs: int
    failed_jobs: int
    timed_out_jobs: int
    stale_tasks: int
    workers: list[WorkerStatus]


def _finding_to_response(finding: Finding) -> FindingResponse:
    """One finding, in the shape the API publishes."""
    return FindingResponse(
        id=finding.id,
        finding_id=finding.finding_id,
        contract_version=finding.contract_version,
        normalizer_version=finding.normalizer_version,
        engine=finding.engine,
        engine_version=finding.engine_version,
        ruleset_version=finding.ruleset_version,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        rule_title=finding.rule_title,
        title=finding.title,
        description=finding.description,
        remediation=finding.remediation,
        category=finding.category,
        severity=finding.severity,
        native_severity=finding.native_severity,
        native_score=finding.native_score,
        confidence=finding.confidence,
        evidence_strength=finding.evidence_strength,
        evidence_classification=finding.evidence_classification,
        source_artifact_sha256=finding.source_artifact_sha256,
        source_location=finding.source_location,
        evidence=[EvidenceRefResponse(**item) for item in (finding.evidence or [])],
        issue_key=finding.issue_key,
        observed_at=finding.observed_at,
        provenance=finding.provenance or {},
        tags=list(finding.tags or []),
        mitre_attack=list(finding.mitre_attack or []),
        triage_status=finding.triage_status,
        raw_output_object_id=finding.raw_output_object_id,
        raw_output_sha256=finding.raw_output_sha256,
    )


def _task_to_response(task: EngineRun) -> TaskResponse:
    outcome = task.outcome.value
    response = TaskResponse(
        id=task.id,
        engine=task.engine,
        engine_version=task.engine_version,
        ruleset_version=task.ruleset_version,
        config_digest=task.config_digest,
        status=task.status.value,
        outcome=outcome,
        error_category=task.error_category.value,
        error_detail=task.error_detail,
        attempts=task.attempts,
        max_attempts=task.max_attempts,
        priority=task.priority,
        timeout_seconds=task.timeout_seconds,
        worker_id=task.worker_id,
        started_at=task.started_at,
        completed_at=task.completed_at,
        lease_expires_at=task.lease_expires_at,
        last_heartbeat_at=task.last_heartbeat_at,
        cancel_requested_at=task.cancel_requested_at,
        findings_count=len(task.findings_summary or []),
        raw_output_object_id=task.raw_output_object_id,
        raw_output_sha256=task.raw_output_sha256,
        raw_output_format=task.raw_output_format,
        tool_version=task.tool_version,
        tool_digest=task.tool_digest,
        adapter_version=task.adapter_version,
        normalizer_version=task.normalizer_version,
        input_type=task.input_type,
        coverage=dict(task.coverage or {}),
        errors=list(task.errors or []),
        skipped_reasons=list(task.skipped_reasons or []),
        analysis_completed=False,
    )
    response.analysis_completed = outcome not in {o.value for o in INCOMPLETE_OUTCOMES}
    return response


def _job_to_response(job: AnalysisRun, tasks: list[EngineRun]) -> JobResponse:
    task_responses = [_task_to_response(task) for task in tasks]
    completed = bool(task_responses) and all(task.analysis_completed for task in task_responses)
    return JobResponse(
        id=job.id,
        case_id=job.case_id,
        artifact_id=job.artifact_id,
        status=job.status.value,
        started_at=job.started_at,
        completed_at=job.completed_at,
        requested_by=job.requested_by,
        idempotency_key=job.idempotency_key,
        retry_count=job.retry_count,
        cancel_requested_at=job.cancel_requested_at,
        cancel_reason=job.cancel_reason,
        engine_versions=dict(job.engine_versions or {}),
        ruleset_versions=dict(job.ruleset_versions or {}),
        config_digests=dict(job.config_digests or {}),
        coverage=dict(job.coverage or {}),
        tasks=task_responses,
        analysis_completed=completed,
    )


@router.post("/jobs", response_model=JobResponse, status_code=status.HTTP_201_CREATED)
async def create_analysis_job(
    body: JobCreateRequest,
    principal: CurrentPrincipal,
    _limit: AnalysisRateLimit,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Schedule an analysis job.

    The submission is idempotent: repeating it with the same case, artifact
    and engine set returns the existing job instead of creating a second one.
    A replay is reported with ``200`` and the ``Idempotent-Replay`` header;
    a genuinely new job is reported with ``201``.
    """
    request = JobRequest(
        case_id=body.case_id,
        artifact_id=body.artifact_id,
        engines=[
            EngineRequest(
                engine=engine.engine,
                engine_version=engine.engine_version,
                ruleset_version=engine.ruleset_version,
                config_digest=engine.config_digest,
                priority=engine.priority,
                timeout_seconds=engine.timeout_seconds,
                resource_limits=engine.resource_limits,
            )
            for engine in body.engines
        ],
        requested_by=principal.user_id,
    )
    outcome = await submit_job(db, request, principal, get_queue())
    response = _job_to_response(outcome.job, outcome.tasks)
    if not outcome.created:
        response.status = outcome.job.status.value
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            headers={"Idempotent-Replay": "true"},
            content=response.model_dump(mode="json"),
        )
    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content=response.model_dump(mode="json"),
    )


@router.get("/jobs", response_model=JobListResponse)
async def list_analysis_jobs(
    principal: ReadPrincipal,
    case_id: UUID | None = Query(default=None, description="Restrict to one case"),
    job_status: AnalysisRunStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> JobListResponse:
    """The jobs of the caller's cases."""
    jobs, total = await list_jobs(
        db,
        principal,
        case_id=case_id,
        status=job_status,
        limit=limit,
        offset=offset,
    )
    items = [_job_to_response(job, list(job.engine_runs)) for job in jobs]
    return JobListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get("/jobs/{job_id}", response_model=JobResponse)
async def get_analysis_job(
    job_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> JobResponse:
    """The state of a job and of its tasks."""
    await authorize_job_access(db, job_id, principal)
    job, tasks = await get_job_with_tasks(db, job_id)
    return _job_to_response(job, tasks)


@router.get("/jobs/{job_id}/history", response_model=HistoryResponse)
async def get_analysis_job_history(
    job_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> HistoryResponse:
    """Every attempt and every state transition of a job."""
    await authorize_job_access(db, job_id, principal)
    attempts, transitions = await job_history(db, job_id)
    return HistoryResponse(
        job_id=job_id,
        attempts=[
            AttemptResponse(
                id=attempt.id,
                engine_run_id=attempt.engine_run_id,
                attempt_number=attempt.attempt_number,
                worker_id=attempt.worker_id,
                status=attempt.status.value,
                outcome=attempt.outcome.value,
                error_category=attempt.error_category.value,
                error_detail=attempt.error_detail,
                started_at=attempt.started_at,
                finished_at=attempt.finished_at,
                duration_ms=attempt.duration_ms,
                exit_code=attempt.exit_code,
                stdout_bytes=attempt.stdout_bytes,
                stderr_bytes=attempt.stderr_bytes,
                stdout_truncated=attempt.stdout_truncated,
                stderr_truncated=attempt.stderr_truncated,
                tool_version=attempt.tool_version,
            )
            for attempt in attempts
        ],
        transitions=[
            TransitionResponse(
                id=transition.id,
                entity="engine_run" if transition.engine_run_id else "analysis_run",
                engine_run_id=transition.engine_run_id,
                from_state=transition.from_state,
                to_state=transition.to_state,
                actor=transition.actor,
                reason=transition.reason,
                attempt_number=transition.attempt_number,
                occurred_at=transition.occurred_at,
            )
            for transition in transitions
        ],
    )


@router.post("/jobs/{job_id}/cancel", response_model=JobResponse)
async def cancel_analysis_job(
    job_id: UUID,
    principal: CurrentPrincipal,
    body: CancelRequest | None = None,
    db: AsyncSession = Depends(get_db),
) -> JobResponse:
    """Request cancellation of a job.

    A running task is asked to stop and the worker learns about it on its next
    heartbeat; a task that has not started is cancelled outright. A job that
    has already finished is refused with ``409``: a cancellation that did not
    happen must not be reported as one that did.
    """
    reason = body.reason if body else "cancelled by user"
    await cancel_job(db, job_id, principal, reason)
    job, tasks = await get_job_with_tasks(db, job_id)
    return _job_to_response(job, tasks)


@router.post("/jobs/{job_id}/retry", response_model=JobResponse)
async def retry_analysis_job(
    job_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> JobResponse:
    """Re-queue the failed or timed-out tasks of a job."""
    await retry_job(db, job_id, principal)
    job, tasks = await get_job_with_tasks(db, job_id)
    return _job_to_response(job, tasks)


@router.get("/jobs/{job_id}/findings", response_model=FindingListResponse)
async def list_analysis_findings(
    job_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
    engine: str | None = Query(default=None, max_length=50),
    severity: str | None = Query(default=None, max_length=16),
    normalizer_version: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=500, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
) -> FindingListResponse:
    """The normalized findings of a job the caller may read.

    Every finding points at the artifact it was observed in, at the engine
    run that produced it and at the raw report it was derived from.
    """
    await authorize_job_access(db, job_id, principal)
    rows, total = await list_findings(
        db,
        analysis_run_id=job_id,
        engine=engine,
        severity=severity,
        normalizer_version=normalizer_version,
        limit=limit,
        offset=offset,
    )
    return FindingListResponse(
        job_id=job_id,
        contract_version=EVIDENCE_CONTRACT_VERSION,
        normalizer_version=normalizer_version or NORMALIZER_VERSION,
        total=total,
        limit=limit,
        offset=offset,
        items=[_finding_to_response(row) for row in rows],
    )


class DispositionRequest(BaseModel):
    """The analyst's conclusion about one finding."""

    status: str = Field(
        ...,
        description=(
            "confirmed, rejected, accepted_risk or reopened. A rejection and an "
            "acceptance have to be justified."
        ),
    )
    note: str | None = Field(default=None, max_length=4000)
    reason: str | None = Field(default=None, max_length=2000)


class DispositionResponse(BaseModel):
    """One recorded disposition."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    finding_id: str
    status: str
    previous_status: str | None
    note: str | None
    reason: str | None
    actor: str
    created_at: datetime


@router.post(
    "/jobs/{job_id}/findings/{finding_id}/disposition",
    response_model=DispositionResponse,
    responses={404: {"description": "Job or finding not found"}},
)
async def dispose_finding(
    job_id: UUID,
    finding_id: str,
    body: DispositionRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> DispositionResponse:
    """Record the analyst's conclusion about one finding.

    The finding is not modified: the engine's observation stays exactly as
    it was, and the decision is a record beside it. A decision that
    replaces an earlier one names it, and the sequence reconstructs how
    the analyst's view evolved.
    """
    job = await authorize_job_access(db, job_id, principal, action=Action.WRITE)
    try:
        disposition = await record_disposition(
            db,
            analysis_run_id=job.id,
            case_id=job.case_id,
            finding_id=finding_id,
            status=body.status,
            actor=principal.user_id,
            note=body.note,
            reason=body.reason,
        )
    except DispositionError as exc:
        # A refusal is part of the record: somebody tried to decide
        # something the policy would not accept, and the trail has to say
        # so.
        db.add(
            AuditEvent(
                case_id=job.case_id,
                action=AuditAction.FINDING_DISPOSITION,
                actor=principal.user_id,
                details={"finding_id": finding_id, "refused": True, "reason": str(exc)},
            )
        )
        await db.commit()
        raise HTTPException(status_code=400, detail=str(exc)) from None
    await db.commit()
    await db.refresh(disposition)
    return DispositionResponse.model_validate(disposition)


@router.get(
    "/jobs/{job_id}/dispositions",
    response_model=list[DispositionResponse],
    responses={404: {"description": "Job not found"}},
)
async def list_dispositions(
    job_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> list[DispositionResponse]:
    """Every disposition of a job, oldest first."""
    await authorize_job_access(db, job_id, principal)
    return [
        DispositionResponse.model_validate(item)
        for item in await disposition_history(db, analysis_run_id=job_id)
    ]


@router.get("/jobs/{job_id}/finding-groups", response_model=FindingGroupListResponse)
async def list_analysis_finding_groups(
    job_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> FindingGroupListResponse:
    """The duplicate and corroboration groups of a job the caller may read.

    A group never replaces its members: every observation keeps its own
    row, its own evidence and its own engine.
    """
    await authorize_job_access(db, job_id, principal)
    groups = await list_groups(db, analysis_run_id=job_id)
    return FindingGroupListResponse(
        job_id=job_id,
        total=len(groups),
        items=[
            FindingGroupResponse(
                group_id=group.group_id,
                kind=group.kind,
                issue_key=group.issue_key,
                primary_finding_id=group.primary_finding_id,
                distinct_engines=list(group.distinct_engines or []),
                member_count=group.member_count,
                constitutes_confirmation=group.constitutes_confirmation,
                members=[
                    FindingGroupMemberResponse(
                        finding_id=member.finding_id,
                        engine=member.engine,
                        relation=member.relation,
                        independently_conclusive=member.independently_conclusive,
                    )
                    for member in members
                ],
            )
            for group, members in groups
        ],
    )


@router.post("/engine-runs/{engine_run_id}/renormalize", response_model=RenormalizeResponse)
async def renormalize_engine_run(
    engine_run_id: UUID,
    body: RenormalizeRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> RenormalizeResponse:
    """Normalize a preserved raw report again, with another version.

    The artifact is **not** scanned again: the raw report that was preserved
    when the engine ran is read, normalized and stored as a new
    representation. The previous representation and the raw report are left
    untouched, and a failure changes nothing.

    The renormalization writes findings into a job, so it is a write on that
    job's case. Without the check, any caller could plant findings in
    somebody else's analysis.
    """
    engine_run = await db.get(EngineRun, engine_run_id)
    if engine_run is None:
        raise HTTPException(status_code=404, detail="Engine run not found")
    analysis_run = await db.get(AnalysisRun, engine_run.analysis_run_id)
    if analysis_run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await authorize_job_access(db, analysis_run.id, principal, action=Action.WRITE)

    try:
        record, _findings = await renormalize_report(
            db,
            engine_run_id=engine_run_id,
            normalizer_version=body.normalizer_version,
            actor=principal.user_id,
        )
    except FindingValidationError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    return RenormalizeResponse(
        id=record.id,
        engine_run_id=record.engine_run_id,
        raw_output_object_id=record.raw_output_object_id,
        raw_output_sha256=record.raw_output_sha256,
        raw_output_format=record.raw_output_format,
        normalizer_version=record.normalizer_version,
        contract_version=record.contract_version,
        status=record.status,
        error_detail=record.error_detail,
        findings_created=record.findings_created,
        created_at=record.created_at,
    )


@router.get("/queue", response_model=QueueStatusResponse)
async def get_queue_status(
    principal: ReadPrincipal,
    db: AsyncSession = Depends(get_db),
) -> QueueStatusResponse:
    """Operational status: backlog, oldest waiting job, worker liveness.

    The counts are the caller's: the deployment's volume is other
    principals' work, and publishing it to every caller is a disclosure
    even though no name is in it.
    """
    status_snapshot = await collect_status(db, get_queue(), principal=principal)
    return QueueStatusResponse(
        queue_reachable=status_snapshot.queue_reachable,
        queue_depth=status_snapshot.queue_depth,
        depth_by_band=status_snapshot.depth_by_band,
        oldest_waiting_seconds=status_snapshot.oldest_waiting_seconds,
        counts_by_status=status_snapshot.counts_by_status,
        active_jobs=status_snapshot.active_jobs,
        failed_jobs=status_snapshot.failed_jobs,
        timed_out_jobs=status_snapshot.timed_out_jobs,
        stale_tasks=status_snapshot.stale_tasks,
        workers=[WorkerStatus.model_validate(worker) for worker in status_snapshot.workers],
    )


@router.get("/workers", response_model=list[WorkerStatus])
async def list_analysis_workers(
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> list[WorkerStatus]:
    """The workers and when each was last heard from.

    The workers are a property of the *deployment*: their hostnames and
    their versions are not the caller's business, so the route is for
    administrators.
    """
    if not principal.has_role(Role.ADMIN):
        raise HTTPException(status_code=403, detail="Only an administrator may list the workers.")
    status_snapshot = await collect_status(db, get_queue(), principal=principal)
    return [WorkerStatus.model_validate(worker) for worker in status_snapshot.workers]
