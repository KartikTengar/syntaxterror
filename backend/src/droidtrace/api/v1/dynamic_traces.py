"""The dynamic-trace API surface (Phase 08).

This router exposes the dynamic-evidence pipeline: an analyst uploads a
versioned dynamic trace (JSONL/NDJSON), the API stores it immutably with its
SHA-256, and a replay job deterministically derives findings from the
recorded observations.

The routes deliberately keep the static and dynamic worlds distinct:

* an uploaded trace is stored with ``source="dynamic-trace"`` and
  ``mime_type="application/jsonl"``, never as an APK;
* every response carries ``evidence_source="dynamic"`` so a caller can tell
  a runtime observation apart from a static-analysis finding;
* nothing here executes trace content — the replay is deterministic and
  offline, and an engine that cannot run reports ``unsupported_capability``
  or ``tool_unavailable`` rather than a clean result.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, BinaryIO
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.api.v1.upload import compute_sha256_stream
from droidtrace.artifact_store.factory import get_artifact_store
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import Artifact, ArtifactStatus
from droidtrace.db.session import get_db
from droidtrace.services.analysis_service import JobRequest, submit_job
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    require_object_access,
)
from droidtrace.services.rate_limit import UploadRateLimit

router = APIRouter(
    prefix="/dynamic-traces",
    tags=["dynamic-traces"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)

#: The mime type of a dynamic trace document.
TRACE_MIME_TYPE = "application/jsonl"

#: The artifact source recorded for uploaded traces.
TRACE_SOURCE = "dynamic-trace"

#: The engine that replays an uploaded trace (registered by Phase 08).
DYNAMIC_TRACE_ENGINE = "dynamic-trace"

#: The pipeline version of the dynamic-trace engine.
DYNAMIC_TRACE_ENGINE_VERSION = "1.0"

#: The rule set version of the dynamic-trace replay rules.
DYNAMIC_TRACE_RULESET_VERSION = "dynamic-trace-rules-1.0"

#: Bounds that mirror the worker's trace importer: a line larger than this,
#: or a trace larger than this, is rejected instead of being processed.
MAX_TRACE_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_LINE_BYTES = 1_000_000  # 1 MB per JSONL line

#: The JSON contract carried by every response of this router.
EVIDENCE_SOURCE_DYNAMIC = "dynamic"


# ---------------------------------------------------------------------------
# Bounded JSONL validation
# ---------------------------------------------------------------------------


def validate_jsonl_trace(file_obj: BinaryIO, max_size: int) -> tuple[bool, list[str]]:
    """Validate a dynamic trace structurally, without buffering it all.

    Every non-blank line must be a JSON object. The read is bounded per line
    and in total, so a malformed or oversized trace is refused with a
    diagnostic instead of consuming the process.
    """
    warnings: list[str] = []
    file_obj.seek(0, 2)
    total_size = file_obj.tell()
    file_obj.seek(0)

    if total_size > max_size:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Trace size {total_size} exceeds maximum {max_size} bytes",
        )
    if total_size == 0:
        # An empty trace is valid: zero data lines produce zero events.
        return True, warnings

    records = 0
    line_number = 0
    carry = b""
    while True:
        chunk = file_obj.read(65536)
        if not chunk:
            break
        carry += chunk
        while b"\n" in carry:
            raw_line, carry = carry.split(b"\n", 1)
            line_number += 1
            stripped = raw_line.strip()
            if not stripped:
                continue
            if len(stripped) > MAX_LINE_BYTES:
                warnings.append(
                    f"line {line_number} exceeds {MAX_LINE_BYTES} bytes; "
                    "it will be rejected by the importer"
                )
                continue
            try:
                document = json.loads(stripped)
            except json.JSONDecodeError:
                warnings.append(
                    f"line {line_number} is not valid JSON; " "it will be rejected by the importer"
                )
                continue
            if not isinstance(document, dict):
                warnings.append(
                    f"line {line_number} is not a JSON object; "
                    "it will be rejected by the importer"
                )
                continue
            records += 1
    file_obj.seek(0)
    if records == 0:
        warnings.append("the trace contains no data records; replay will yield no events")
    return True, warnings


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class DynamicTraceResponse(BaseModel):
    """An uploaded dynamic trace with its intake state."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    object_id: str
    sha256: str
    size_bytes: int
    mime_type: str | None
    original_filename: str
    status: str
    acquired_at: datetime
    evidence_source: str = EVIDENCE_SOURCE_DYNAMIC
    storage_backend: str
    validation_warnings: list[str]


class DynamicTraceStatusResponse(BaseModel):
    """The intake and processing state of one trace.

    ``dynamic_trace_runs`` lists the dynamic-trace engine runs recorded
    against the artifact, with their honest status and outcome: a run that
    never completed reports what happened instead of implying "nothing
    found".
    """

    model_config = ConfigDict(from_attributes=True)

    artifact: DynamicTraceResponse
    replay_status: str
    replay_outcome: str | None = None
    replay_error_category: str | None = None
    report_object_id: str | None = None
    report_sha256: str | None = None


class ReplayInitiationResponse(BaseModel):
    """The result of asking for a deterministic replay."""

    job_id: UUID
    artifact_id: UUID
    case_id: UUID
    engine: str
    engine_version: str
    ruleset_version: str | None
    replay_status: str
    evidence_source: str = EVIDENCE_SOURCE_DYNAMIC


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.post(
    "/cases/{case_id}/traces",
    response_model=DynamicTraceResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"description": "Not a valid JSONL trace"},
        404: {"description": "Case not found"},
        413: {"description": "Trace size exceeds limit"},
    },
)
async def upload_dynamic_trace(
    case_id: UUID,
    file: Annotated[UploadFile, File(description="JSONL/NDJSON dynamic trace")],
    principal: CurrentPrincipal,
    _limit: UploadRateLimit,
    db: AsyncSession = Depends(get_db),
) -> DynamicTraceResponse:
    """Upload a versioned dynamic trace to a case.

    The bytes are stored immutably with their SHA-256; the structural checks
    here only refuse what the importer would reject. Re-uploading identical
    bytes to the same case is idempotent.
    """
    settings = get_settings()
    artifact_store = get_artifact_store()

    await require_object_access(db, case_id=case_id, principal=principal, action=Action.CREATE)

    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required")

    try:
        _, validation_warnings = validate_jsonl_trace(file.file, max_size=MAX_TRACE_BYTES)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - intake failure is a client error
        logger.error("dynamic_trace_validation_failed", error=str(exc), exc_info=True)
        raise HTTPException(status_code=400, detail="Trace validation failed") from None

    sha256_hash, actual_size = await compute_sha256_stream(file.file)

    from droidtrace.artifact_store.interface import ArtifactMetadata, generate_object_id

    metadata_hint = ArtifactMetadata(
        object_id=generate_object_id(),
        sha256=sha256_hash,
        size_bytes=actual_size,
        mime_type=file.content_type or TRACE_MIME_TYPE,
        original_filename=file.filename,
        acquired_at=datetime.now(UTC),
        acquired_by=principal.user_id,
        source=TRACE_SOURCE,
    )

    staged = artifact_store.stage(metadata_hint)
    file.file.seek(0)
    while True:
        chunk = file.file.read(65536)
        if not chunk:
            break
        staged.stream.write(chunk)
    staged.stream.close()
    metadata = artifact_store.commit(staged.staging_id, sha256_hash)

    # Per-case deduplication: identical bytes already recorded are returned.
    existing_stmt = select(Artifact).where(
        Artifact.case_id == case_id,
        Artifact.sha256 == sha256_hash,
    )
    existing = (await db.execute(existing_stmt)).scalars().first()
    if existing is not None:
        try:
            artifact_store.delete(metadata.object_id, force=True)
        except Exception as exc:  # noqa: BLE001 - cleanup must not mask the response
            logger.warning(
                "duplicate_trace_store_object_cleanup_failed",
                object_id=metadata.object_id,
                error=str(exc),
            )
        logger.info(
            "dynamic_trace_upload_deduplicated",
            case_id=str(case_id),
            artifact_id=str(existing.id),
            sha256=sha256_hash,
        )
        return DynamicTraceResponse.model_validate(existing)

    artifact = Artifact(
        case_id=case_id,
        object_id=metadata.object_id,
        sha256=sha256_hash,
        size_bytes=actual_size,
        mime_type=TRACE_MIME_TYPE,
        original_filename=file.filename,
        source=TRACE_SOURCE,
        status=ArtifactStatus.COMMITTED,
        acquired_by=principal.user_id,
        validation_warnings=validation_warnings,
        storage_backend=settings.ARTIFACT_STORE_TYPE,
    )

    db.add(artifact)
    await db.commit()
    await db.refresh(artifact)

    logger.info(
        "dynamic_trace_uploaded",
        case_id=str(case_id),
        artifact_id=str(artifact.id),
        sha256=sha256_hash,
        size_bytes=actual_size,
        warnings=len(validation_warnings),
    )

    return DynamicTraceResponse.model_validate(artifact)


@router.get(
    "/artifacts/{artifact_id}",
    response_model=DynamicTraceStatusResponse,
    responses={404: {"description": "Artifact not found"}},
)
async def get_dynamic_trace_status(
    artifact_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> DynamicTraceStatusResponse:
    """The intake and replay state of one dynamic trace.

    The replay status is taken from the engine runs recorded against the
    artifact: an engine that has not run yet is ``queued``, one that could
    not run reports its real outcome, and success reports the stored replay
    report reference. Nothing is inferred.
    """
    artifact = await db.get(Artifact, artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    await require_object_access(db, case_id=artifact.case_id, principal=principal)

    from droidtrace.db.models import EngineRun

    runs_stmt = (
        select(EngineRun)
        .where(
            EngineRun.artifact_id == artifact_id,
            EngineRun.engine == DYNAMIC_TRACE_ENGINE,
        )
        .order_by(EngineRun.created_at.desc())
    )
    runs = list((await db.execute(runs_stmt)).scalars())

    if not runs:
        replay_status = "not_submitted"
        replay_outcome = None
        error_category = None
        report_object_id = None
        report_sha256 = None
    else:
        latest = runs[0]
        replay_status = latest.status.value
        replay_outcome = latest.outcome.value
        error_category = latest.error_category.value if latest.error_category else None
        report_object_id = latest.raw_output_object_id
        report_sha256 = latest.raw_output_sha256

    return DynamicTraceStatusResponse(
        artifact=DynamicTraceResponse.model_validate(artifact),
        replay_status=replay_status,
        replay_outcome=replay_outcome,
        replay_error_category=error_category,
        report_object_id=report_object_id,
        report_sha256=report_sha256,
    )


@router.post(
    "/artifacts/{artifact_id}/replay",
    response_model=ReplayInitiationResponse,
    responses={
        404: {"description": "Artifact not found"},
        409: {"description": "The artifact is not a committed dynamic trace"},
    },
)
async def initiate_replay(
    artifact_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> ReplayInitiationResponse:
    """Ask for a deterministic replay of an uploaded trace.

    The replay runs the dynamic-trace engine over the stored bytes through
    the ordinary analysis job machinery, so the request is idempotent, the
    raw report is preserved, and the findings carry the evidence
    classification of the trace events.
    """
    artifact = await db.get(Artifact, artifact_id)
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    await require_object_access(
        db, case_id=artifact.case_id, principal=principal, action=Action.CREATE
    )
    if artifact.source != TRACE_SOURCE:
        raise HTTPException(
            status_code=409,
            detail="Only dynamic-trace artifacts can be replayed",
        )
    if artifact.status != ArtifactStatus.COMMITTED:
        raise HTTPException(
            status_code=409,
            detail=f"Only committed artifacts can be replayed; status is {artifact.status.value}",
        )

    from droidtrace.services.analysis_service import EngineRequest

    request = JobRequest(
        case_id=artifact.case_id,
        artifact_id=artifact.id,
        engines=[
            EngineRequest(
                engine=DYNAMIC_TRACE_ENGINE,
                engine_version=DYNAMIC_TRACE_ENGINE_VERSION,
                ruleset_version=DYNAMIC_TRACE_RULESET_VERSION,
            )
        ],
        requested_by=principal.user_id,
    )

    outcome = await submit_job(db, request, principal)

    logger.info(
        "dynamic_trace_replay_requested",
        artifact_id=str(artifact_id),
        job_id=str(outcome.job.id),
        created=outcome.created,
    )

    task = outcome.tasks[0]
    return ReplayInitiationResponse(
        job_id=outcome.job.id,
        artifact_id=artifact.id,
        case_id=artifact.case_id,
        engine=task.engine,
        engine_version=task.engine_version,
        ruleset_version=task.ruleset_version,
        replay_status=task.status.value,
    )
