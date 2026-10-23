"""Retention policies, backup, and deletion API endpoints."""

from datetime import datetime
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.audit_context import attribution_columns
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import Artifact, AuditAction, AuditEvent, Case
from droidtrace.db.session import get_db
from droidtrace.services import backup_service, retention_service
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    Role,
    require_destructive_permission,
    require_object_access,
)
from droidtrace.services.errors import DestructiveOperationDenied, ServiceError
from droidtrace.services.rate_limit import ExpensiveRateLimit

router = APIRouter(
    prefix="/retention",
    tags=["retention"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)


class RetentionPolicyCreate(BaseModel):
    case_id: UUID
    retention_days: int = Field(..., ge=1, le=3650)  # 1 day to 10 years
    legal_hold: bool = False


class RetentionPolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    case_id: UUID
    retention_policy: str | None
    retention_days: int | None
    legal_hold: bool
    deleted_at: datetime | None


class BackupInfo(BaseModel):
    case_id: UUID
    case_name: str
    artifact_count: int
    total_size_bytes: int
    created_at: datetime
    manifest_sha256: str


class BackupCreated(BaseModel):
    """Result of creating a backup bundle.

    The bundle lives on the server; only its id is exposed, never an absolute
    filesystem path (Phase 02 guardrail).
    """

    backup_id: str
    case_id: UUID
    artifact_count: int
    total_size_bytes: int
    manifest_sha256: str
    created_at: datetime
    schema_version: str
    record_count: int = 0


class BackupRestored(BaseModel):
    """Result of restoring a backup bundle."""

    backup_id: str
    case_id: UUID
    artifact_count: int
    verified: bool
    record_count: int = 0


class SoftDeleteRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=500)


def _policy_response(case: Case) -> RetentionPolicyResponse:
    """Project a Case onto the retention response, deriving retention_days."""
    retention_days: int | None = None
    policy = case.retention_policy
    if policy and policy.endswith("d"):
        try:
            retention_days = int(policy[:-1])
        except ValueError:
            retention_days = None

    return RetentionPolicyResponse(
        case_id=case.id,
        retention_policy=policy,
        retention_days=retention_days,
        legal_hold=bool(case.legal_hold),
        deleted_at=case.deleted_at,
    )


class HardDeleteRequest(BaseModel):
    confirmation: str = Field(..., pattern="^DELETE CONFIRMED$")
    reason: str = Field(..., min_length=1, max_length=500)


@router.post(
    "/policies",
    response_model=RetentionPolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
async def set_retention_policy(
    policy_in: RetentionPolicyCreate,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> RetentionPolicyResponse:
    """Set retention policy for a case."""
    try:
        case = await retention_service.set_retention_policy(
            db,
            policy_in.case_id,
            policy_in.retention_days,
            policy_in.legal_hold,
            principal,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    logger.info(
        "retention_policy_set",
        case_id=str(case.id),
        retention_days=policy_in.retention_days,
        legal_hold=policy_in.legal_hold,
    )

    return _policy_response(case)


@router.get("/policies/{case_id}", response_model=RetentionPolicyResponse)
async def get_retention_policy(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> RetentionPolicyResponse:
    """The retention policy of a case the caller may read."""
    case = await require_object_access(db, case_id=case_id, principal=principal)
    return _policy_response(case)


@router.post(
    "/cases/{case_id}/soft-delete",
    response_model=RetentionPolicyResponse,
)
async def soft_delete_case(
    case_id: UUID,
    request: SoftDeleteRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> RetentionPolicyResponse:
    """Soft delete a case (marks as deleted, retains data)."""
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.ARCHIVE)
    try:
        case = await retention_service.soft_delete_case(db, case_id, request.reason, principal)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    logger.info("case_soft_deleted", case_id=str(case_id), reason=request.reason)

    return _policy_response(case)


@router.post(
    "/cases/{case_id}/restore",
    response_model=RetentionPolicyResponse,
)
async def restore_case(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> RetentionPolicyResponse:
    """Restore a soft-deleted case."""
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.ARCHIVE)
    try:
        case = await retention_service.restore_case(db, case_id, principal)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    logger.info("case_restored", case_id=str(case_id))

    return _policy_response(case)


@router.delete(
    "/cases/{case_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        403: {"description": "Permanent deletion is disabled or not authorized"},
    },
)
async def hard_delete_case(
    case_id: UUID,
    request: HardDeleteRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Permanently delete a case and all associated data.

    The case is authorized first, and the destructive policy is applied by
    the service: the deployment has to enable permanent deletion *and* the
    caller has to be an authenticated administrator.

    This is a destructive operation. It is refused unless the deployment has
    ``DESTRUCTIVE_OPERATIONS_ENABLED=true`` *and* the request carries a valid
    API key for an admin principal (ADR-006). The policy is enforced in the
    service layer and again here, so the route cannot bypass it.
    """
    from droidtrace.artifact_store.factory import get_artifact_store

    try:
        # The deployment's policy comes first: it says whether a permanent
        # deletion is possible *at all*, and that answer does not depend on
        # whose case it would be. The ownership check follows it, so a
        # caller who may not destroy anything learns nothing about a case
        # that is not theirs.
        require_destructive_permission(principal, "Case permanent deletion")
        await require_object_access(db, case_id=case_id, principal=principal, action=Action.DELETE)
        await retention_service.permanently_delete_case(
            db,
            case_id,
            request.reason,
            principal,
            get_artifact_store(),
        )
    except DestructiveOperationDenied as exc:
        logger.warning(
            "case_permanent_delete_denied",
            case_id=str(case_id),
            reason=exc.reason,
            actor=principal.user_id,
        )
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None


@router.get("/cases/{case_id}/backup-info", response_model=BackupInfo)
async def get_backup_info(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> BackupInfo:
    """The backup information of a case the caller may read."""
    case = await require_object_access(db, case_id=case_id, principal=principal)

    # Count artifacts and total size
    stmt = select(Artifact).where(Artifact.case_id == case_id)
    result = await db.execute(stmt)
    artifacts = result.scalars().all()

    artifact_count = len(artifacts)
    total_size = sum(a.size_bytes for a in artifacts)

    # Generate manifest hash
    import hashlib

    manifest_data = "\n".join(
        f"{a.object_id}:{a.sha256}:{a.size_bytes}"
        for a in sorted(artifacts, key=lambda x: x.object_id)
    )
    manifest_sha256 = hashlib.sha256(manifest_data.encode()).hexdigest()

    return BackupInfo(
        case_id=case.id,
        case_name=case.name,
        artifact_count=artifact_count,
        total_size_bytes=total_size,
        created_at=case.created_at,
        manifest_sha256=manifest_sha256,
    )


@router.post(
    "/cases/{case_id}/backup",
    response_model=BackupCreated,
    status_code=status.HTTP_201_CREATED,
)
async def create_case_backup(
    case_id: UUID,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> BackupCreated:
    """Create a verifiable backup bundle of a case.

    A bundle is a byte-for-byte copy of the case's evidence, so it is an
    export: it requires the export permission on that case, and the case
    has to be the caller's.

    The bundle contains the case, its artifacts, its audit trail and the
    artifact bytes, addressed by digest. Only the bundle id is returned; the
    server-side path is never exposed.
    """
    from droidtrace.artifact_store.factory import get_artifact_store

    # The bundle is a copy of the case's evidence: it may only be made by
    # somebody who may export that case.
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.EXPORT)

    settings = get_settings()
    try:
        manifest = await backup_service.create_backup(
            db,
            case_id,
            Path(settings.BACKUP_PATH),
            get_artifact_store(),
        )
    except backup_service.TombstonedRestoreError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(exc)) from None
    except backup_service.BackupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None

    logger.info(
        "case_backup_created_via_api",
        case_id=str(case_id),
        backup_id=manifest.backup_id,
        actor=principal.user_id,
    )

    # The bundle is a copy of the case's evidence, taken out of the
    # deployment: the trail says who took it and what it contains.
    db.add(
        AuditEvent(
            case_id=case_id,
            action=AuditAction.BACKUP_CREATE,
            actor=principal.user_id,
            **attribution_columns(),
            details={
                "backup_id": manifest.backup_id,
                "artifact_count": manifest.artifact_count,
                "total_size_bytes": manifest.total_size_bytes,
                "manifest_sha256": manifest.manifest_sha256,
            },
        )
    )
    await db.commit()

    return BackupCreated(
        backup_id=manifest.backup_id,
        case_id=UUID(manifest.case_id),
        artifact_count=manifest.artifact_count,
        total_size_bytes=manifest.total_size_bytes,
        manifest_sha256=manifest.manifest_sha256,
        created_at=manifest.created_at,
        schema_version=manifest.schema_version,
        record_count=manifest.record_count,
    )


@router.post("/backups/{backup_id}/restore", response_model=BackupRestored)
async def restore_case_backup(
    backup_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> BackupRestored:
    """Restore a case from a backup bundle.

    Every digest in the bundle is verified before anything is written, and the
    reconstructed artifacts are verified again through the artifact store.
    """
    from droidtrace.artifact_store.factory import get_artifact_store

    settings = get_settings()
    backup_root = Path(settings.BACKUP_PATH)

    try:
        manifest = backup_service.load_manifest(backup_root, backup_id)
    except backup_service.BackupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None

    # The manifest names the case under "case"; the bundle may only be
    # restored by somebody who may export that case. Without this, any
    # caller could restore any bundle — and the restored case would
    # arrive with the *restorer's* ownership.
    case_payload = manifest.get("case") or {}
    case_id_value = case_payload.get("id")
    if not case_id_value:
        raise HTTPException(status_code=404, detail="Backup manifest does not name a case")
    case_id = UUID(str(case_id_value))
    case = await db.get(Case, case_id)
    if case is None:
        # The case is gone: the bundle is the only remaining record of
        # who owns it, and the owner is the one who may bring it back.
        # Somebody else is refused, and refused as "not found" — the
        # bundle does not disclose who the case belonged to.
        owner = case_payload.get("created_by")
        if not principal.has_role(Role.ADMIN) and owner != principal.user_id:
            raise HTTPException(status_code=404, detail="Case not found")
    else:
        await require_object_access(db, case_id=case_id, principal=principal, action=Action.EXPORT)

    try:
        verification = backup_service.verify_backup(backup_root, backup_id)
        if not verification.verified:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Backup failed verification: {', '.join(verification.failures)}",
            )
        case = await backup_service.restore_backup(
            db,
            backup_root,
            backup_id,
            get_artifact_store(),
        )
    except backup_service.TombstonedRestoreError as exc:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(exc)) from None
    except backup_service.BackupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None

    logger.info(
        "case_backup_restored_via_api",
        backup_id=backup_id,
        case_id=str(case.id),
        actor=principal.user_id,
    )

    # The restore is recorded: it puts evidence back into the
    # deployment, and the trail says who did it and from which bundle.
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.BACKUP_RESTORE,
            actor=principal.user_id,
            **attribution_columns(),
            details={"backup_id": backup_id, "artifact_count": verification.artifact_count},
        )
    )
    await db.commit()

    return BackupRestored(
        backup_id=backup_id,
        case_id=case.id,
        artifact_count=verification.artifact_count,
        verified=True,
        record_count=verification.record_count,
    )
