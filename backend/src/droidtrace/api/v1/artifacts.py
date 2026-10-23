"""Artifact upload and management API endpoints."""

from collections.abc import Iterator
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES, ApiFailure, ErrorCode
from droidtrace.api.v1.upload import ValidationError, process_upload
from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.core.audit_context import attribution_columns
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import Artifact, AuditAction, AuditEvent
from droidtrace.db.session import get_db
from droidtrace.services import artifact_service
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    ReadPrincipal,
    require_object_access,
    restrict_to_visible_cases,
)
from droidtrace.services.errors import DestructiveOperationDenied, ServiceError
from droidtrace.services.rate_limit import UploadRateLimit

router = APIRouter(
    prefix="/artifacts",
    tags=["artifacts"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)


class ArtifactResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    object_id: str
    sha256: str
    size_bytes: int
    mime_type: str | None
    original_filename: str
    source: str
    status: str
    acquired_at: datetime
    acquired_by: str
    parent_object_id: str | None
    transform: str | None
    validation_warnings: list[str]
    storage_backend: str


class ArtifactManifestResponse(BaseModel):
    artifacts: list[ArtifactResponse]
    total: int


class ArtifactListResponse(BaseModel):
    """A page of artifacts, with the pagination contract."""

    total: int
    limit: int
    offset: int
    items: list[ArtifactResponse]


@router.post(
    "/upload",
    response_model=ArtifactResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"description": "Invalid file format or validation failed"},
        413: {"description": "File size exceeds limit"},
        404: {"description": "Case not found"},
    },
)
async def upload_artifact(
    case_id: UUID,
    file: Annotated[UploadFile, File(description="APK/ZIP file to upload")],
    principal: CurrentPrincipal,
    _limit: UploadRateLimit,
    db: AsyncSession = Depends(get_db),
) -> ArtifactResponse:
    """Upload an artifact (APK/ZIP) to a case.

    Streams the file to disk, validates ZIP/APK structure,
    computes SHA-256, and stores in the artifact store.
    """
    settings = get_settings()
    artifact_store = get_artifact_store()

    # The case must exist *and* belong to the caller. A case of another
    # principal is reported as not found, not as forbidden.
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.CREATE)

    try:
        result = await process_upload(
            file=file,
            artifact_store=artifact_store,
            max_size=settings.MAX_UPLOAD_SIZE,
            acquired_by="api",
        )
    except HTTPException:
        raise
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    except Exception as e:
        logger.error("upload_failed", error=str(e), exc_info=True)
        raise HTTPException(status_code=500, detail="Upload processing failed") from None

    # Re-uploading identical bytes to the same case is idempotent: return the
    # original record and discard the redundant store object.
    existing_stmt = select(Artifact).where(
        Artifact.case_id == case_id,
        Artifact.sha256 == result.sha256,
    )
    existing = (await db.execute(existing_stmt)).scalars().first()
    if existing is not None:
        try:
            artifact_store.delete(result.object_id, force=True)
        except Exception as exc:  # noqa: BLE001 - store cleanup must not mask the response
            logger.warning(
                "duplicate_store_object_cleanup_failed",
                object_id=result.object_id,
                error=str(exc),
            )
        logger.info(
            "artifact_upload_deduplicated",
            case_id=str(case_id),
            artifact_id=str(existing.id),
            sha256=result.sha256,
        )
        return ArtifactResponse.model_validate(existing)

    # Create Artifact record in database
    artifact = Artifact(
        case_id=case_id,
        object_id=result.object_id,
        sha256=result.sha256,
        size_bytes=result.size_bytes,
        mime_type=result.mime_type,
        original_filename=result.original_filename,
        source="upload",
        status="committed",
        acquired_by="api",
        validation_warnings=result.validation_warnings,
        storage_backend=settings.ARTIFACT_STORE_TYPE,
    )

    db.add(artifact)
    await db.commit()
    await db.refresh(artifact)

    logger.info(
        "artifact_uploaded",
        case_id=str(case_id),
        artifact_id=str(artifact.id),
        sha256=result.sha256,
    )

    # The upload is recorded: the trail says what was taken in, by whom,
    # and with which digest. A duplicate upload is not recorded twice —
    # nothing was added.
    db.add(
        AuditEvent(
            case_id=case_id,
            artifact_id=artifact.id,
            action=AuditAction.ARTIFACT_UPLOAD,
            actor=principal.user_id,
            **attribution_columns(),
            details={
                "sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "mime_type": artifact.mime_type,
            },
        )
    )
    await db.commit()

    return ArtifactResponse.model_validate(artifact)


@router.get("", response_model=ArtifactListResponse)
async def list_artifacts(
    principal: ReadPrincipal,
    case_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> ArtifactListResponse:
    """The artifacts of the caller's cases, in a stable order.

    The order is by acquisition time and then by id, so two pages never
    show the same artifact twice.
    """
    stmt = select(Artifact)
    if case_id:
        # A named case is authorized first: a case of another principal is
        # not found, and the listing never reaches another principal's rows.
        await require_object_access(db, case_id=case_id, principal=principal)
        stmt = stmt.where(Artifact.case_id == case_id)
    stmt = restrict_to_visible_cases(principal, stmt, Artifact)

    count_statement = select(func.count()).select_from(Artifact)
    if case_id:
        count_statement = count_statement.where(Artifact.case_id == case_id)
    total = await db.scalar(restrict_to_visible_cases(principal, count_statement, Artifact))

    result = await db.execute(
        stmt.order_by(Artifact.acquired_at.desc(), Artifact.id.desc()).offset(offset).limit(limit)
    )
    artifacts = result.scalars().all()

    return ArtifactListResponse(
        total=int(total or 0),
        limit=limit,
        offset=offset,
        items=[ArtifactResponse.model_validate(a) for a in artifacts],
    )


@router.get("/{artifact_id}", response_model=ArtifactResponse)
async def get_artifact(
    artifact_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> ArtifactResponse:
    """The metadata of an artifact the caller may read."""
    artifact = await db.get(Artifact, artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    await require_object_access(db, case_id=artifact.case_id, principal=principal)
    return ArtifactResponse.model_validate(artifact)


@router.get("/{artifact_id}/download")
async def download_artifact(
    artifact_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    """Download an artifact file from the artifact store.

    The authorization happens *before* the store is opened: an artifact of
    another case must not be able to make the store produce a single byte.
    """
    artifact = await db.get(Artifact, artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    await require_object_access(db, case_id=artifact.case_id, principal=principal)

    artifact_store = get_artifact_store()

    # The download is recorded: it is the export of evidence out of the
    # deployment, and the audit trail has to say who took it.
    db.add(
        AuditEvent(
            case_id=artifact.case_id,
            artifact_id=artifact.id,
            action=AuditAction.ARTIFACT_DOWNLOAD,
            actor=principal.user_id,
            **attribution_columns(),
            details={"sha256": artifact.sha256, "size_bytes": artifact.size_bytes},
        )
    )
    await db.commit()

    try:
        stream = artifact_store.open_read_only(artifact.object_id)
    except Exception as e:
        logger.error("artifact_open_failed", artifact_id=str(artifact_id), error=str(e))
        raise HTTPException(status_code=404, detail="Artifact file not found") from None

    def iter_file() -> Iterator[bytes]:
        try:
            chunk_size = 8192
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            stream.close()

    return StreamingResponse(
        iter_file(),
        media_type=artifact.mime_type or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{artifact.original_filename}"',
            "Content-Length": str(artifact.size_bytes),
        },
    )


@router.get("/{artifact_id}/verify")
async def verify_artifact(
    artifact_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Verify artifact integrity by recomputing SHA-256."""
    artifact = await db.get(Artifact, artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    await require_object_access(db, case_id=artifact.case_id, principal=principal)

    artifact_store = get_artifact_store()

    try:
        is_valid = artifact_store.verify_integrity(artifact.object_id)
    except Exception as e:
        logger.error("artifact_verify_failed", artifact_id=str(artifact_id), error=str(e))
        raise HTTPException(status_code=500, detail="Verification failed") from None

    # The verification is recorded: a digest that no longer matches is a
    # fact about the evidence, and the trail has to carry it.
    db.add(
        AuditEvent(
            case_id=artifact.case_id,
            artifact_id=artifact.id,
            action=AuditAction.ARTIFACT_VERIFY,
            actor=principal.user_id,
            **attribution_columns(),
            details={"sha256": artifact.sha256, "valid": is_valid},
        )
    )
    await db.commit()

    return {
        "artifact_id": str(artifact_id),
        "object_id": artifact.object_id,
        "sha256": artifact.sha256,
        "integrity_verified": is_valid,
    }


@router.get("/case/{case_id}/manifest", response_model=ArtifactManifestResponse)
async def case_manifest(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> ArtifactManifestResponse:
    """The detached manifest of every artifact in a case."""
    await require_object_access(db, case_id=case_id, principal=principal)

    artifact_store = get_artifact_store()

    # Get all artifacts for this case
    stmt = select(Artifact).where(Artifact.case_id == case_id)
    result = await db.execute(stmt)
    artifacts = result.scalars().all()

    # Verify each artifact's integrity
    manifest_artifacts = []
    for artifact in artifacts:
        artifact_store.verify_integrity(artifact.object_id)
        artifact_response = ArtifactResponse.model_validate(artifact)
        manifest_artifacts.append(artifact_response)

    # The manifest is an export of the case's evidence inventory, and the
    # trail says who asked for it.
    db.add(
        AuditEvent(
            case_id=case_id,
            action=AuditAction.MANIFEST_EXPORT,
            actor=principal.user_id,
            **attribution_columns(),
            details={"artifact_count": len(manifest_artifacts)},
        )
    )
    await db.commit()

    return ArtifactManifestResponse(
        artifacts=manifest_artifacts,
        total=len(manifest_artifacts),
    )


@router.delete(
    "/{artifact_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        403: {"description": "Deletion of original evidence is not permitted"},
    },
)
async def delete_artifact(
    artifact_id: UUID,
    principal: CurrentPrincipal,
    force: bool = False,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Delete an artifact and optionally its derived children.

    Deleting an *original* artifact destroys raw evidence, so it requires the
    destructive-operation policy decision (see
    ``droidtrace.services.authorization``). Derived artifacts may be removed
    by an ordinary analyst. Bytes shared with another artifact record are
    always preserved.
    """
    artifact_store = get_artifact_store()
    artifact = await db.get(Artifact, artifact_id)

    try:
        await artifact_service.delete_artifact(
            db,
            artifact_id,
            principal,
            artifact_store,
            force=force,
        )
    except DestructiveOperationDenied as exc:
        logger.warning(
            "artifact_delete_denied",
            artifact_id=str(artifact_id),
            reason=exc.reason,
            actor=principal.user_id,
            **attribution_columns(),
        )
        # A refusal is part of the security record: somebody asked to
        # destroy evidence and was not allowed to.
        db.add(
            AuditEvent(
                case_id=artifact.case_id if artifact is not None else None,
                artifact_id=artifact.id if artifact is not None else None,
                action=AuditAction.DESTRUCTIVE_DENIED,
                actor=principal.user_id,
                **attribution_columns(),
                details={"operation": "artifact_delete", "reason": exc.reason},
            )
        )
        await db.commit()
        raise ApiFailure(
            code=ErrorCode.POLICY_REFUSED,
            message=exc.detail,
            status_code=exc.status_code,
        ) from None
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except Exception as e:
        logger.error("artifact_delete_failed", artifact_id=str(artifact_id), error=str(e))
        raise HTTPException(status_code=500, detail="Deletion failed") from None
