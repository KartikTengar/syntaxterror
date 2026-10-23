"""The cases API (Phase 11).

The case is the unit of ownership: a case belongs to the principal that
created it, and every record under it inherits that boundary. The routes
here are the ones that establish the boundary, so they are the ones that
carry the authorization decisions.

What the routes guarantee:

* **A case records its owner.** The owner is the principal that created
  it, and the owner may read and change it.
* **Another principal's case is not found, not forbidden.** The two are
  deliberately indistinguishable, so the API cannot be used to discover
  which case ids exist.
* **Listing shows the caller's cases.** The list is filtered by ownership
  before it is paginated, so the total is the caller's total.
* **A soft-deleted case loses its place in the listing, not its
  existence.** The column carries two meanings — an archive and a
  retention hold — and both keep the evidence readable by the people who
  may read it: the retention workflow has to see what it is holding, and
  the archive has to be reversible. A soft-deleted case is therefore
  still reachable by its owner and by an admin, and it can be restored
  from either.
* **The destructive operations stay closed.** A permanent deletion still
  requires the deployment to enable it *and* an authenticated admin, and
  the decision is made in the service layer rather than here.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.audit_context import attribution_columns
from droidtrace.core.logging import get_logger
from droidtrace.db.models import AuditAction, AuditEvent, Case
from droidtrace.db.session import get_db
from droidtrace.services.authorization import (
    Action,
    CaseAccess,
    CurrentPrincipal,
    Principal,
    ReadPrincipal,
    Role,
    authorize_case,
)

router = APIRouter(
    prefix="/cases",
    tags=["cases"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)


class CaseCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = None
    retention_policy: str | None = None
    legal_hold: bool = False
    tags: list[str] = Field(default_factory=list)


class CaseUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = None
    retention_policy: str | None = None
    legal_hold: bool | None = None
    tags: list[str] | None = None


class CaseResponse(BaseModel):
    """The public view of a case.

    It is an explicit DTO rather than the ORM row: the row carries
    internal columns that are not part of the API contract, and a response
    model that is bound to the row would publish them the moment the row
    grows a column.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None
    retention_policy: str | None
    legal_hold: bool
    tags: list[str]
    created_at: datetime
    updated_at: datetime
    deleted_at: datetime | None
    #: The principal that owns the case.
    created_by: str


class CaseListResponse(BaseModel):
    """A page of cases, with the pagination contract."""

    total: int
    limit: int
    offset: int
    items: list[CaseResponse]


class OwnershipTransfer(BaseModel):
    """The request to hand a case to another principal."""

    user_id: str = Field(..., min_length=1, max_length=255)
    reason: str = Field(..., min_length=8, max_length=1024)


class CaseActivityResponse(BaseModel):
    """One recorded event in a case's history."""

    id: UUID
    action: str
    actor: str
    at: datetime
    details: dict[str, object]


def _to_response(case: Case) -> CaseResponse:
    return CaseResponse(
        id=case.id,
        name=case.name,
        description=case.description,
        retention_policy=case.retention_policy,
        legal_hold=case.legal_hold,
        tags=list(case.tags or []),
        created_at=case.created_at,
        updated_at=case.updated_at,
        deleted_at=case.deleted_at,
        created_by=case.created_by,
    )


def _visible_cases(principal: Principal, statement: Select[Any]) -> Select[Any]:
    """The statement, restricted to the cases the caller may see.

    The restriction is applied **in the query**, before the pagination, so
    the total is the caller's total and the pages cannot leak the
    existence of another principal's cases.
    """
    if principal.has_role(Role.ADMIN):
        return statement
    return statement.where(Case.created_by == principal.user_id)


@router.post("", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def create_case(
    case_in: CaseCreate,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> CaseResponse:
    """Create a case and record its owner.

    The principal needs the create permission: a read-only key may not
    create a case and own it, and a key whose roles are empty may do
    nothing at all.
    """
    if not principal.may(Action.CREATE):
        raise HTTPException(status_code=403, detail="Your role does not permit creating a case.")
    logger.info("create_case_requested", name=case_in.name)
    case = Case(
        name=case_in.name,
        description=case_in.description,
        retention_policy=case_in.retention_policy,
        legal_hold=case_in.legal_hold,
        tags=case_in.tags,
        created_by=principal.user_id,
    )
    db.add(case)
    await db.flush()
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_CREATE,
            actor=principal.user_id,
            **attribution_columns(),
            details={"name": case.name},
        )
    )
    await db.commit()
    await db.refresh(case)

    logger.info("case_created", case_id=str(case.id), name=case.name)
    return _to_response(case)


@router.get("", response_model=CaseListResponse)
async def list_cases(
    principal: ReadPrincipal,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    include_deleted: bool = False,
    db: AsyncSession = Depends(get_db),
) -> CaseListResponse:
    """The caller's cases, in a stable order.

    The order is by creation time and then by id, so two pages never show
    the same case twice and a case created between two pages does not
    shift the rest of the list.
    """
    logger.info("list_cases_requested", limit=limit, offset=offset)
    statement = select(Case)
    if not include_deleted:
        statement = statement.where(Case.deleted_at.is_(None))
    statement = _visible_cases(principal, statement)

    count_statement = select(func.count()).select_from(Case)
    if not include_deleted:
        count_statement = count_statement.where(Case.deleted_at.is_(None))
    total = await db.scalar(_visible_cases(principal, count_statement))
    result = await db.execute(
        statement.order_by(Case.created_at.desc(), Case.id.desc()).offset(offset).limit(limit)
    )
    cases = result.scalars().all()

    return CaseListResponse(
        total=int(total or 0),
        limit=limit,
        offset=offset,
        items=[_to_response(case) for case in cases],
    )


@router.get("/{case_id}", response_model=CaseResponse)
async def get_case(case: CaseAccess) -> CaseResponse:
    """One case the caller may read."""
    return _to_response(case)


@router.patch("/{case_id}", response_model=CaseResponse)
async def update_case(
    case_id: UUID,
    case_in: CaseUpdate,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> CaseResponse:
    """Change the metadata of a case the caller may change."""
    logger.info("update_case_requested", case_id=str(case_id))
    case = await db.get(Case, case_id)
    # The write policy: the owner, or an admin, and a role that permits
    # the change.
    case = authorize_case(principal, case, Action.WRITE)

    update_data = case_in.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(case, field, value)

    case.updated_at = datetime.now(UTC)
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_UPDATE,
            actor=principal.user_id,
            **attribution_columns(),
            details={"fields": sorted(update_data.keys())},
        )
    )
    await db.commit()
    await db.refresh(case)

    logger.info("case_updated", case_id=str(case.id))
    return _to_response(case)


# ``response_model=None`` is explicit on purpose: with
# ``from __future__ import annotations`` the return annotation ``-> None``
# is evaluated to ``NoneType``, and FastAPI would then treat the 204 as
# having a response body and refuse to register the route.
@router.delete("/{case_id}", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
async def delete_case(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Archive a case.

    This is a *soft* deletion: the case and its evidence stay, the case
    stops being visible, and an admin can restore it. The permanent
    deletion of the evidence is a separate, separately protected path.
    """
    logger.info("delete_case_requested", case_id=str(case_id))
    case = await db.get(Case, case_id)
    case = authorize_case(principal, case, Action.ARCHIVE)

    case.deleted_at = datetime.now(UTC)
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_SOFT_DELETE,
            actor=principal.user_id,
            **attribution_columns(),
            details={"name": case.name},
        )
    )
    await db.commit()

    logger.info("case_soft_deleted", case_id=str(case.id))
    return


@router.post("/{case_id}/restore", response_model=CaseResponse)
async def restore_case(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> CaseResponse:
    """Restore an archived case."""
    logger.info("restore_case_requested", case_id=str(case_id))
    case = await db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    # An archived case is not a live one, so the read policy refuses it;
    # the restore is an admin action, and it is the only way to reach an
    # archived case at all.
    if not principal.has_role(Role.ADMIN) and case.created_by != principal.user_id:
        raise HTTPException(status_code=404, detail="Case not found")
    if not principal.may(Action.WRITE):
        raise HTTPException(status_code=403, detail="Your role does not permit restoring a case.")

    if case.deleted_at is None:
        raise HTTPException(status_code=400, detail="Case not deleted")

    case.deleted_at = None
    case.updated_at = datetime.now(UTC)
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_UPDATE,
            actor=principal.user_id,
            **attribution_columns(),
            details={"action": "restore"},
        )
    )
    await db.commit()
    await db.refresh(case)

    logger.info("case_restored", case_id=str(case.id))
    return _to_response(case)


@router.post("/{case_id}/ownership", response_model=CaseResponse)
async def transfer_ownership(
    case_id: UUID,
    transfer: OwnershipTransfer,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> CaseResponse:
    """Hand a case to another principal.

    Only an admin may transfer ownership, and the transfer is recorded
    with its reason: it is the moment at which a case changes hands, and
    it must be reconstructable afterwards.
    """
    case = await db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    if not principal.has_role(Role.ADMIN):
        raise HTTPException(status_code=403, detail="Only an administrator may transfer a case.")

    previous = case.created_by
    case.created_by = transfer.user_id
    case.updated_at = datetime.now(UTC)
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.CASE_OWNERSHIP_TRANSFER,
            actor=principal.user_id,
            **attribution_columns(),
            details={
                "from": previous,
                "to": transfer.user_id,
                "reason": transfer.reason,
            },
        )
    )
    await db.commit()
    await db.refresh(case)
    return _to_response(case)


@router.get("/{case_id}/activity", response_model=list[CaseActivityResponse])
async def get_case_activity(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> list[CaseActivityResponse]:
    """The recorded history of a case the caller may read.

    The history is the audit trail, and it is readable only by the people
    who may read the case it describes.
    """
    case = await db.get(Case, case_id)
    authorize_case(principal, case, Action.READ)

    result = await db.execute(
        select(AuditEvent)
        .where(AuditEvent.case_id == case_id)
        .order_by(AuditEvent.timestamp, AuditEvent.id)
    )
    return [
        CaseActivityResponse(
            id=event.id,
            action=event.action.value,
            actor=event.actor,
            at=event.timestamp,
            details=dict(event.details or {}),
        )
        for event in result.scalars().all()
    ]
