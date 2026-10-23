"""Provenance tracking API endpoints for analysis runs and engine runs."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AnalysisRun,
    AnalysisRunStatus,
    Artifact,
    EngineRun,
    EngineRunStatus,
)
from droidtrace.db.session import get_db
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    require_object_access,
)

router = APIRouter(
    prefix="/provenance",
    tags=["provenance"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)


# Request/Response models
class AnalysisRunCreate(BaseModel):
    case_id: UUID
    artifact_id: UUID
    engine_versions: dict[str, str] = Field(default_factory=dict)
    ruleset_versions: dict[str, str] = Field(default_factory=dict)
    config_digests: dict[str, str] = Field(default_factory=dict)


class AnalysisRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    artifact_id: UUID
    status: str
    started_at: datetime | None
    completed_at: datetime | None
    error: str | None
    engine_versions: dict[str, str]
    ruleset_versions: dict[str, str]
    config_digests: dict[str, str]
    score: float | None
    opacity: float | None
    coverage: dict[str, float]


class EngineRunCreate(BaseModel):
    analysis_run_id: UUID
    artifact_id: UUID
    engine: str = Field(..., min_length=1, max_length=50)
    engine_version: str = Field(..., min_length=1, max_length=50)
    ruleset_version: str | None = None
    config_digest: str = Field(..., min_length=64, max_length=64)
    priority: int = Field(default=10, ge=1, le=100)
    timeout_seconds: int = Field(default=300, ge=1)
    resource_limits: dict = Field(default_factory=dict)
    idempotency_key: str = Field(..., min_length=1)


class EngineRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_run_id: UUID
    artifact_id: UUID
    engine: str
    engine_version: str
    ruleset_version: str | None
    config_digest: str
    status: str
    priority: int
    timeout_seconds: int
    resource_limits: dict
    idempotency_key: str
    started_at: datetime | None
    completed_at: datetime | None
    error: str | None
    findings_summary: list[dict]
    raw_output_object_id: str | None
    coverage: dict[str, float]
    errors: list[str]
    skipped_reasons: list[str]
    worker_id: str | None


class EngineRunComplete(BaseModel):
    status: str = Field(..., pattern="^(?i:succeeded|partial|failed|skipped)$")
    findings_summary: list[dict] = Field(default_factory=list)
    raw_output_object_id: str | None = None
    error: str | None = None
    coverage: dict[str, float] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    skipped_reasons: list[str] = Field(default_factory=list)
    worker_id: str | None = None


@router.post(
    "/analysis-runs",
    response_model=AnalysisRunResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_analysis_run(
    run_in: AnalysisRunCreate,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> AnalysisRunResponse:
    """Create a new analysis run for an artifact."""
    # The case must exist and belong to the caller.
    await require_object_access(
        db, case_id=run_in.case_id, principal=principal, action=Action.CREATE
    )

    # Verify artifact exists and belongs to case
    artifact = await db.get(Artifact, run_in.artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    if artifact.case_id != run_in.case_id:
        raise HTTPException(
            status_code=400, detail="Artifact does not belong to the specified case"
        )

    analysis_run = AnalysisRun(
        case_id=run_in.case_id,
        artifact_id=run_in.artifact_id,
        status="pending",
        engine_versions=run_in.engine_versions,
        ruleset_versions=run_in.ruleset_versions,
        config_digests=run_in.config_digests,
        coverage={},
    )

    db.add(analysis_run)
    await db.commit()
    await db.refresh(analysis_run)

    logger.info(
        "analysis_run_created",
        analysis_run_id=str(analysis_run.id),
        case_id=str(run_in.case_id),
        artifact_id=str(run_in.artifact_id),
    )

    return AnalysisRunResponse.model_validate(analysis_run)


@router.get("/analysis-runs/{run_id}", response_model=AnalysisRunResponse)
async def get_analysis_run(
    run_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> AnalysisRunResponse:
    """Get analysis run by ID."""
    run = await db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(db, case_id=run.case_id, principal=principal, action=Action.WRITE)
    return AnalysisRunResponse.model_validate(run)


@router.post(
    "/analysis-runs/{run_id}/start",
    response_model=AnalysisRunResponse,
)
async def start_analysis_run(
    run_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> AnalysisRunResponse:
    """Mark an analysis run as started."""
    run = await db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(db, case_id=run.case_id, principal=principal, action=Action.WRITE)

    if run.status != AnalysisRunStatus.PENDING:
        raise HTTPException(
            status_code=400, detail=f"Analysis run is not in pending state (current: {run.status})"
        )

    run.status = AnalysisRunStatus.RUNNING
    run.started_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(run)

    logger.info("analysis_run_started", analysis_run_id=str(run_id))

    return AnalysisRunResponse.model_validate(run)


class AnalysisRunComplete(BaseModel):
    status: str = Field(..., pattern="^(?i:succeeded|partial|failed|skipped)$")
    score: float | None = None
    opacity: float | None = None
    coverage: dict[str, float] = Field(default_factory=dict)
    error: str | None = None


@router.post(
    "/analysis-runs/{run_id}/complete",
    response_model=AnalysisRunResponse,
)
async def complete_analysis_run(
    run_id: UUID,
    complete_in: AnalysisRunComplete,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> AnalysisRunResponse:
    """Mark an analysis run as complete with final results."""
    run = await db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(db, case_id=run.case_id, principal=principal, action=Action.WRITE)

    if run.status not in (AnalysisRunStatus.RUNNING, AnalysisRunStatus.PENDING):
        raise HTTPException(
            status_code=400, detail=f"Analysis run is not in running state (current: {run.status})"
        )

    try:
        run.status = AnalysisRunStatus(complete_in.status.lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid status") from None
    run.completed_at = datetime.now(UTC)
    if complete_in.score is not None:
        run.score = complete_in.score
    if complete_in.opacity is not None:
        run.opacity = complete_in.opacity
    if complete_in.coverage:
        run.coverage = complete_in.coverage
    if complete_in.error is not None:
        run.error = complete_in.error

    await db.commit()
    await db.refresh(run)

    logger.info(
        "analysis_run_completed",
        analysis_run_id=str(run_id),
        status=complete_in.status,
        score=complete_in.score,
    )

    return AnalysisRunResponse.model_validate(run)


@router.post(
    "/engine-runs",
    response_model=EngineRunResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_engine_run(
    run_in: EngineRunCreate,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> EngineRunResponse:
    """Create a new engine run (idempotent via idempotency_key)."""
    # Verify analysis run exists
    analysis_run = await db.get(AnalysisRun, run_in.analysis_run_id)
    if not analysis_run:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(
        db, case_id=analysis_run.case_id, principal=principal, action=Action.CREATE
    )

    # The artifact has to be the case's own. An engine run bound to another
    # case's artifact would send the worker to analyse that artifact and
    # store the findings under this run.
    artifact = await db.get(Artifact, run_in.artifact_id)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    if artifact.case_id != analysis_run.case_id:
        raise HTTPException(status_code=404, detail="Artifact not found in this case")

    # Verify artifact exists
    artifact = await db.get(Artifact, run_in.artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")

    # Check idempotency key
    stmt = select(EngineRun).where(
        EngineRun.analysis_run_id == run_in.analysis_run_id,
        EngineRun.idempotency_key == run_in.idempotency_key,
    )
    result = await db.execute(stmt)
    existing = result.scalar_one_or_none()
    if existing:
        logger.info(
            "engine_run_idempotent",
            existing_id=str(existing.id),
            idempotency_key=run_in.idempotency_key,
        )
        return EngineRunResponse.model_validate(existing)

    # A second run of the same engine under the same analysis run is a
    # conflict, not a crash: the database says so, and the caller is
    # better served by a refusal than by a stack trace.
    same_engine = (
        (
            await db.execute(
                select(EngineRun).where(
                    EngineRun.analysis_run_id == run_in.analysis_run_id,
                    EngineRun.engine == run_in.engine,
                )
            )
        )
        .scalars()
        .first()
    )
    if same_engine is not None:
        raise HTTPException(
            status_code=409,
            detail=(f"Engine '{run_in.engine}' already has a run under this " "analysis run."),
        )

    engine_run = EngineRun(
        analysis_run_id=run_in.analysis_run_id,
        artifact_id=run_in.artifact_id,
        engine=run_in.engine,
        engine_version=run_in.engine_version,
        ruleset_version=run_in.ruleset_version,
        config_digest=run_in.config_digest,
        status=EngineRunStatus.QUEUED,
        priority=run_in.priority,
        timeout_seconds=run_in.timeout_seconds,
        resource_limits=run_in.resource_limits,
        idempotency_key=run_in.idempotency_key,
        coverage={},
        errors=[],
        skipped_reasons=[],
    )

    db.add(engine_run)
    await db.commit()
    await db.refresh(engine_run)

    logger.info(
        "engine_run_created",
        engine_run_id=str(engine_run.id),
        analysis_run_id=str(run_in.analysis_run_id),
        engine=run_in.engine,
    )

    return EngineRunResponse.model_validate(engine_run)


@router.get("/engine-runs/{run_id}", response_model=EngineRunResponse)
async def get_engine_run(
    run_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> EngineRunResponse:
    """Get engine run by ID."""
    run = await db.get(EngineRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Engine run not found")
    # The analysis run is fetched explicitly: the relationship is loaded
    # lazily, and a lazy load outside the async context is an error
    # rather than a value.
    analysis_run = await db.get(AnalysisRun, run.analysis_run_id)
    if analysis_run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(
        db, case_id=analysis_run.case_id, principal=principal, action=Action.WRITE
    )
    return EngineRunResponse.model_validate(run)


@router.post(
    "/engine-runs/{run_id}/start",
    response_model=EngineRunResponse,
)
async def start_engine_run(
    run_id: UUID,
    principal: CurrentPrincipal,
    worker_id: str,
    db: AsyncSession = Depends(get_db),
) -> EngineRunResponse:
    """Mark an engine run as started by a worker."""
    run = await db.get(EngineRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Engine run not found")
    # The analysis run is fetched explicitly: the relationship is loaded
    # lazily, and a lazy load outside the async context is an error
    # rather than a value.
    analysis_run = await db.get(AnalysisRun, run.analysis_run_id)
    if analysis_run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(
        db, case_id=analysis_run.case_id, principal=principal, action=Action.WRITE
    )

    if run.status != EngineRunStatus.QUEUED:
        raise HTTPException(
            status_code=400, detail=f"Engine run is not in queued state (current: {run.status})"
        )

    run.status = EngineRunStatus.RUNNING
    run.started_at = datetime.now(UTC)
    run.worker_id = worker_id
    await db.commit()
    await db.refresh(run)

    logger.info("engine_run_started", engine_run_id=str(run_id), worker_id=worker_id)

    return EngineRunResponse.model_validate(run)


@router.post(
    "/engine-runs/{run_id}/complete",
    response_model=EngineRunResponse,
)
async def complete_engine_run(
    run_id: UUID,
    complete_in: EngineRunComplete,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> EngineRunResponse:
    """Mark an engine run as complete with findings."""
    run = await db.get(EngineRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Engine run not found")
    # The analysis run is fetched explicitly: the relationship is loaded
    # lazily, and a lazy load outside the async context is an error
    # rather than a value.
    analysis_run = await db.get(AnalysisRun, run.analysis_run_id)
    if analysis_run is None:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    await require_object_access(
        db, case_id=analysis_run.case_id, principal=principal, action=Action.WRITE
    )

    if run.status != EngineRunStatus.RUNNING:
        raise HTTPException(
            status_code=400, detail=f"Engine run is not in running state (current: {run.status})"
        )

    try:
        run.status = EngineRunStatus(complete_in.status.lower())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid status") from None
    run.completed_at = datetime.now(UTC)
    run.findings_summary = complete_in.findings_summary
    run.raw_output_object_id = complete_in.raw_output_object_id
    run.error = complete_in.error
    run.coverage = complete_in.coverage
    run.errors = complete_in.errors
    run.skipped_reasons = complete_in.skipped_reasons
    if complete_in.worker_id:
        run.worker_id = complete_in.worker_id

    await db.commit()
    await db.refresh(run)

    logger.info(
        "engine_run_completed",
        engine_run_id=str(run_id),
        status=complete_in.status,
        findings_count=len(complete_in.findings_summary),
    )

    return EngineRunResponse.model_validate(run)
