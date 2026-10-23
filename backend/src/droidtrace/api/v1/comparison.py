"""The APK comparison API (Phase 09 Slice F).

A comparison is requested for two artifacts inside one case. It runs against
persisted analysis records and is stored as immutable derived content, so
re-running it under a changed normalizer or configuration produces a *new*
comparison rather than editing a previous conclusion.

Conventions follow the existing API: an offset-paginated list envelope, the
router's own prefix under ``/api/v1``, ``HTTPException`` in routes and
``ServiceError`` in services, and ``CurrentPrincipal`` for the actor.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    ApkComparison,
    Artifact,
    AuditAction,
    AuditEvent,
    Case,
)
from droidtrace.db.session import get_db
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    ReadPrincipal,
    require_object_access,
)
from droidtrace.services.comparison_service import (
    COMPARISON_CONFIGURATION_VERSION,
    COMPARISON_NORMALIZER_VERSION,
    COMPARISON_SCHEMA_VERSION,
    build_and_store_comparison,
)
from droidtrace.services.errors import (
    OperationConflictError,
    ResourceNotFoundError,
    ServiceError,
)
from droidtrace.services.rate_limit import ExpensiveRateLimit

logger = get_logger(__name__)

router = APIRouter(
    prefix="/comparisons",
    tags=["comparisons"],
    responses=ERROR_RESPONSES,
)


class ComparisonRequest(BaseModel):
    """A request to compare two artifacts of one case."""

    left_artifact_id: UUID
    right_artifact_id: UUID
    #: The comparison configuration. It is part of the comparison's identity,
    #: so a changed configuration produces a different comparison.
    configuration: dict[str, object] | None = None


class ComparisonResponse(BaseModel):
    """One comparison: its identity, its content and its honest outcome."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    left_artifact_id: UUID
    right_artifact_id: UUID
    left_artifact_sha256: str
    right_artifact_sha256: str
    left_analysis_run_id: UUID | None = None
    right_analysis_run_id: UUID | None = None
    comparison_schema_version: str
    configuration_digest: str
    outcome: str
    missing_sources: list[str]
    comparison_result: dict[str, object]
    created_at: str | None = None


class ComparisonListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ComparisonResponse]


def _to_response(row: ApkComparison) -> ComparisonResponse:
    return ComparisonResponse(
        id=row.id,
        case_id=row.case_id,
        left_artifact_id=row.left_artifact_id,
        right_artifact_id=row.right_artifact_id,
        left_artifact_sha256=row.left_artifact_sha256,
        right_artifact_sha256=row.right_artifact_sha256,
        left_analysis_run_id=row.left_analysis_run_id,
        right_analysis_run_id=row.right_analysis_run_id,
        comparison_schema_version=row.comparison_schema_version,
        configuration_digest=row.configuration_digest,
        outcome=row.outcome,
        missing_sources=list(row.missing_sources or []),
        comparison_result=row.comparison_result or {},
        created_at=row.created_at.isoformat() if row.created_at else None,
    )


async def _case_or_404(db: AsyncSession, case_id: UUID) -> Case:
    case = await db.get(Case, case_id)
    if case is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Case not found")
    return case


async def _artifact_in_case_or_404(
    db: AsyncSession, *, case_id: UUID, artifact_id: UUID
) -> Artifact:
    """An artifact that exists *and* belongs to this case.

    This is the cross-case boundary: an artifact in another case is not found
    here, rather than leaked.
    """
    artifact = await db.get(Artifact, artifact_id)
    if artifact is None or artifact.case_id != case_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Artifact not found in this case")
    return artifact


@router.post(
    "/",
    response_model=ComparisonResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"description": "Invalid comparison request"},
        404: {"description": "Case or artifact not found"},
        409: {"description": "The comparison could not be produced"},
    },
)
async def create_comparison(
    request: ComparisonRequest,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    case_id: UUID = Query(..., description="The case both artifacts belong to"),
    db: AsyncSession = Depends(get_db),
) -> ComparisonResponse:
    """Compare two artifacts of one case and store the result.

    The comparison is idempotent per (pair, schema version, configuration
    digest): the same request returns the stored comparison rather than
    rewriting it.
    """
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.CREATE)
    if request.left_artifact_id == request.right_artifact_id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="A comparison needs two different artifacts",
        )
    await _artifact_in_case_or_404(db, case_id=case_id, artifact_id=request.left_artifact_id)
    await _artifact_in_case_or_404(db, case_id=case_id, artifact_id=request.right_artifact_id)

    try:
        row, result, created = await build_and_store_comparison(
            db,
            case_id=case_id,
            left_artifact_id=request.left_artifact_id,
            right_artifact_id=request.right_artifact_id,
            created_by=principal.user_id,
            configuration=request.configuration or {},
        )
        db.add(
            AuditEvent(
                case_id=case_id,
                action=AuditAction.COMPARISON_CREATE,
                actor=principal.user_id,
                details={
                    "comparison_id": str(row.id),
                    "left_artifact_id": str(request.left_artifact_id),
                    "right_artifact_id": str(request.right_artifact_id),
                    "configuration_digest": row.configuration_digest,
                    "outcome": row.outcome,
                    "newly_created": created,
                    "missing_sources": list(row.missing_sources or []),
                },
            )
        )
        await db.commit()
    except ValueError as exc:
        # An unusable configuration is a client error, not a failure of the
        # comparison.
        await db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc)) from None
    except (OperationConflictError, ResourceNotFoundError, ServiceError) as exc:
        await db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    await db.refresh(row)
    return _to_response(row)


@router.get(
    "/{comparison_id}",
    response_model=ComparisonResponse,
    responses={404: {"description": "Comparison not found"}},
)
async def get_comparison(
    comparison_id: UUID,
    principal: CurrentPrincipal,
    case_id: UUID = Query(..., description="The case the comparison must belong to"),
    db: AsyncSession = Depends(get_db),
) -> ComparisonResponse:
    """One stored comparison, with the full delta model.

    The caller must name the case. A comparison id on its own is not an
    authority: comparisons record what two artifacts of one case look like
    side by side, and a lookup that trusted the id alone would expose another
    case's deltas.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    row = await db.get(ApkComparison, comparison_id)
    if row is None or row.case_id != case_id:
        # Reported as "not found" so the response does not confirm that the
        # id exists somewhere else in the deployment.
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Comparison not found")
    return _to_response(row)


@router.get(
    "/",
    response_model=ComparisonListResponse,
    responses={404: {"description": "Case not found"}},
)
async def list_comparisons(
    principal: ReadPrincipal,
    case_id: UUID = Query(..., description="The case whose comparisons to list"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> ComparisonListResponse:
    """The comparisons of a case, newest first, in a stable order."""
    await require_object_access(db, case_id=case_id, principal=principal)
    stmt = (
        select(ApkComparison)
        .where(ApkComparison.case_id == case_id)
        .order_by(ApkComparison.created_at.desc(), ApkComparison.id.desc())
    )
    total = await _count(db, stmt)
    result = await db.execute(stmt.offset(offset).limit(limit))
    rows = list(result.scalars().all())
    return ComparisonListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[_to_response(row) for row in rows],
    )


@router.get(
    "/cases/{case_id}",
    response_model=ComparisonListResponse,
    responses={404: {"description": "Case not found"}},
)
async def list_case_comparisons(
    case_id: UUID,
    principal: CurrentPrincipal,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> ComparisonListResponse:
    """The comparisons of a case, newest first."""
    return await list_comparisons(principal, case_id=case_id, limit=limit, offset=offset, db=db)


async def _count(db: AsyncSession, stmt: Select[Any]) -> int:
    from sqlalchemy import func

    count_stmt = select(func.count()).select_from(stmt.subquery())
    result = await db.execute(count_stmt)
    return int(result.scalar() or 0)


__all__ = [
    "COMPARISON_CONFIGURATION_VERSION",
    "COMPARISON_NORMALIZER_VERSION",
    "COMPARISON_SCHEMA_VERSION",
    "ComparisonListResponse",
    "ComparisonRequest",
    "ComparisonResponse",
]
