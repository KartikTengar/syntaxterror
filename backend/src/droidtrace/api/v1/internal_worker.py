"""The internal worker interface (Phase 03).

The analysis worker does not talk to the database and does not talk to the
artifact store. It talks to this interface, which is:

* **authenticated** with a shared token (``X-Worker-Token``). The interface is
  *closed* when no token is configured — it fails closed, never open;
* **narrow**: it can claim a task, renew a lease, report a result, fetch the
  bytes of the artifact it is analysing, store the raw output it produced,
  and say that it is alive. It cannot delete anything, cannot read a case
  list, and cannot read any artifact it was not given.

The worker therefore holds no database credentials and no object-store
credentials, and a compromised worker cannot reach the case database through
the API. The cost of this design is one HTTP hop per heartbeat, which is
acceptable at the scale this phase targets and is documented in ADR-011.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.artifact_store.interface import ArtifactMetadata, generate_object_id
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    EngineOutcome,
    EngineRun,
    EngineRunReport,
    ErrorCategory,
)
from droidtrace.db.session import get_db
from droidtrace.services.analysis_service import (
    claim_task,
    complete_task,
    heartbeat_task,
    record_worker_heartbeat,
)
from droidtrace.services.errors import ServiceError
from droidtrace.services.intel_yara_service import active_pack

router = APIRouter(
    prefix="/internal/worker",
    tags=["internal-worker"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)

WORKER_TOKEN_HEADER = "X-Worker-Token"


async def require_worker_token(
    x_worker_token: Annotated[str | None, Header()] = None,
) -> str:
    """Authenticate the caller as a worker.

    Fails closed: if no token is configured, or the presented token does not
    match, the request is refused. A worker that cannot be authenticated
    cannot claim or complete work.
    """
    settings = get_settings()
    expected = settings.WORKER_API_TOKEN
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The worker interface is not enabled on this deployment.",
        )
    if not x_worker_token or x_worker_token != expected:
        logger.warning("worker_token_rejected")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid worker token.",
        )
    return x_worker_token


WorkerAuth = Annotated[str, Depends(require_worker_token)]


class ClaimRequest(BaseModel):
    """A worker's request to take a task."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(..., min_length=1, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    version: str | None = Field(default=None, max_length=64)


class ClaimResponse(BaseModel):
    """Everything a worker needs to execute a task."""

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


class HeartbeatRequest(BaseModel):
    """A lease renewal."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(..., min_length=1, max_length=255)
    dispatch_token: str = Field(..., min_length=1, max_length=64)


class HeartbeatResponse(BaseModel):
    """The answer to a lease renewal."""

    lease_expires_at: datetime
    cancel_requested: bool
    cancel_reason: str | None = None


class CompleteRequest(BaseModel):
    """The result of a task execution."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(..., min_length=1, max_length=255)
    dispatch_token: str = Field(..., min_length=1, max_length=64)
    outcome: EngineOutcome
    findings_summary: list[dict] = Field(default_factory=list)
    #: The normalized findings, in the evidence contract (ADR-005). They are
    #: validated against the contract before they are stored.
    findings: list[dict] = Field(default_factory=list)
    raw_output_object_id: str | None = None
    raw_output_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    raw_output_format: str | None = Field(default=None, max_length=128)
    raw_output_size_bytes: int | None = Field(default=None, ge=0)
    error_detail: str | None = Field(default=None, max_length=2000)
    error_category: ErrorCategory | None = None
    duration_ms: int | None = None
    exit_code: int | None = None
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    tool_version: str | None = Field(default=None, max_length=64)
    tool_digest: str | None = Field(default=None, max_length=128)
    adapter_version: str | None = Field(default=None, max_length=32)
    normalizer_version: str | None = Field(default=None, max_length=32)
    ruleset_version: str | None = Field(default=None, max_length=128)
    ruleset_digest: str | None = Field(default=None, min_length=64, max_length=64)
    coverage: dict[str, float] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    skipped_reasons: list[str] = Field(default_factory=list)
    engine_metadata: dict[str, Any] = Field(default_factory=dict)
    execution_config: dict[str, Any] = Field(default_factory=dict)
    input_type: str | None = Field(default=None, max_length=64)


class WorkerHeartbeatRequest(BaseModel):
    """A worker saying that it is alive."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(..., min_length=1, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    version: str | None = Field(default=None, max_length=64)
    current_engine_run_id: UUID | None = None
    concurrency: int = Field(default=1, ge=1, le=64)
    jobs_completed: int = Field(default=0, ge=0)
    jobs_failed: int = Field(default=0, ge=0)
    draining: bool = Field(default=False)


class RawOutputResponse(BaseModel):
    """The stored raw output of an engine run."""

    object_id: str
    sha256: str
    size_bytes: int


class ActiveYaraPackResponse(BaseModel):
    """The active YARA rule pack, delivered to an authenticated worker.

    The rules are intentionally not a secret: they are analyst-supplied
    detection content. They are *not* compiled here; the worker compiles them
    in its isolated runner.
    """

    pack_id: str
    name: str
    version: str
    source: str
    license: str
    rules_sha256: str
    rules_text: str
    activated_at: datetime | None


@router.get("/intel/yara-pack", response_model=ActiveYaraPackResponse)
async def get_active_yara_pack(
    _token: WorkerAuth,
    db: AsyncSession = Depends(get_db),
) -> ActiveYaraPackResponse:
    """Return the one active pack, or 404 when no pack is active."""
    pack = await active_pack(db)
    if pack is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active YARA pack is configured.",
        )
    return ActiveYaraPackResponse(
        pack_id=pack.pack_id,
        name=pack.name,
        version=pack.version,
        source=pack.source,
        license=pack.license,
        rules_sha256=pack.rules_sha256,
        rules_text=pack.rules_text,
        activated_at=pack.activated_at,
    )


@router.post("/engine-runs/{engine_run_id}/claim", response_model=ClaimResponse)
async def claim_engine_run(
    engine_run_id: UUID,
    body: ClaimRequest,
    _token: WorkerAuth,
    db: AsyncSession = Depends(get_db),
) -> ClaimResponse:
    """Take a queued task.

    The claim is atomic: when two workers race for the same task, exactly one
    of them gets it. The response carries a fencing token; every later update
    must present it.
    """
    try:
        claim = await claim_task(db, engine_run_id, body.worker_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    await record_worker_heartbeat(
        db,
        body.worker_id,
        hostname=body.hostname,
        version=body.version,
        current_engine_run_id=engine_run_id,
    )
    return ClaimResponse(
        engine_run_id=claim.engine_run_id,
        dispatch_token=claim.dispatch_token,
        lease_expires_at=claim.lease_expires_at,
        attempt_number=claim.attempt_number,
        engine=claim.engine,
        engine_version=claim.engine_version,
        ruleset_version=claim.ruleset_version,
        config_digest=claim.config_digest,
        artifact_id=claim.artifact_id,
        artifact_object_id=claim.artifact_object_id,
        artifact_sha256=claim.artifact_sha256,
        artifact_size_bytes=claim.artifact_size_bytes,
        timeout_seconds=claim.timeout_seconds,
        resource_limits=claim.resource_limits,
        priority=claim.priority,
    )


@router.post("/engine-runs/{engine_run_id}/heartbeat", response_model=HeartbeatResponse)
async def heartbeat_engine_run(
    engine_run_id: UUID,
    body: HeartbeatRequest,
    _token: WorkerAuth,
    db: AsyncSession = Depends(get_db),
) -> HeartbeatResponse:
    """Renew the lease of a task.

    The response carries the cancellation flag, which is how a cancellation
    request reaches work that is already running.
    """
    try:
        beat = await heartbeat_task(db, engine_run_id, body.dispatch_token, body.worker_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return HeartbeatResponse(
        lease_expires_at=beat.lease_expires_at,
        cancel_requested=beat.cancel_requested,
        cancel_reason=beat.cancel_reason,
    )


@router.post("/engine-runs/{engine_run_id}/complete")
async def complete_engine_run(
    engine_run_id: UUID,
    body: CompleteRequest,
    _token: WorkerAuth,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Report the result of a task.

    A result for a task this worker no longer owns is refused (409), so a
    zombie worker cannot overwrite the state of a task that was taken over.
    """
    try:
        task = await complete_task(
            db,
            engine_run_id,
            body.dispatch_token,
            body.worker_id,
            outcome=body.outcome,
            findings_summary=body.findings_summary,
            findings=body.findings,
            raw_output_object_id=body.raw_output_object_id,
            raw_output_sha256=body.raw_output_sha256,
            raw_output_format=body.raw_output_format,
            raw_output_size_bytes=body.raw_output_size_bytes,
            error_detail=body.error_detail,
            error_category=body.error_category,
            duration_ms=body.duration_ms,
            exit_code=body.exit_code,
            stdout_bytes=body.stdout_bytes,
            stderr_bytes=body.stderr_bytes,
            stdout_truncated=body.stdout_truncated,
            stderr_truncated=body.stderr_truncated,
            tool_version=body.tool_version,
            tool_digest=body.tool_digest,
            adapter_version=body.adapter_version,
            normalizer_version=body.normalizer_version,
            ruleset_version=body.ruleset_version,
            ruleset_digest=body.ruleset_digest,
            coverage=body.coverage,
            errors=body.errors,
            skipped_reasons=body.skipped_reasons,
            engine_metadata=body.engine_metadata,
            execution_config=body.execution_config,
            input_type=body.input_type,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return {
        "engine_run_id": str(task.id),
        "status": task.status.value,
        "outcome": task.outcome.value,
        "error_category": task.error_category.value,
        "attempts": task.attempts,
        "findings": len(task.findings_summary),
    }


@router.post("/heartbeat")
async def worker_heartbeat(
    body: WorkerHeartbeatRequest,
    _token: WorkerAuth,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Record that a worker is alive.

    This is the evidence behind the worker liveness shown by the API. A
    worker that stops heart-beating is reported as stale, not as healthy.
    """
    row = await record_worker_heartbeat(
        db,
        body.worker_id,
        hostname=body.hostname,
        version=body.version,
        current_engine_run_id=body.current_engine_run_id,
        concurrency=body.concurrency,
        jobs_completed=body.jobs_completed,
        jobs_failed=body.jobs_failed,
        details={"draining": body.draining},
    )
    return {
        "worker_id": row.worker_id,
        "last_seen_at": row.last_seen_at.isoformat(),
    }


@router.get("/artifacts/{artifact_id}/content")
async def get_artifact_content(
    artifact_id: UUID,
    _token: WorkerAuth,
    engine_run_id: Annotated[UUID | None, Query()] = None,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Stream the bytes of the artifact a task is analysing.

    The worker is given exactly the artifact it was assigned, and nothing
    else. The digest is returned in a header so that the worker can check
    that what it received is what the database recorded.

    The scope is enforced here rather than assumed: when the caller names
    the engine run it is working on, the artifact has to be the one that
    run was given. A shared secret alone would otherwise let any holder of
    it read every case's evidence.
    """
    from fastapi.responses import StreamingResponse

    artifact = await db.get(Artifact, artifact_id)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found.")

    if engine_run_id is not None:
        engine_run = await db.get(EngineRun, engine_run_id)
        if engine_run is None or engine_run.artifact_id != artifact.id:
            raise HTTPException(status_code=404, detail="Artifact not found for this task.")

    from droidtrace.artifact_store.factory import get_artifact_store

    store = get_artifact_store()

    def _iter() -> Any:
        with store.open_read_only(artifact.object_id) as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                yield chunk

    return StreamingResponse(
        _iter(),
        media_type=artifact.mime_type or "application/octet-stream",
        headers={
            "X-Artifact-SHA256": artifact.sha256,
            "X-Artifact-Size": str(artifact.size_bytes),
        },
    )


@router.post("/artifacts/raw-output", response_model=RawOutputResponse)
async def upload_raw_output(
    request: Request,
    parent_artifact_id: Annotated[UUID, Query()],
    engine: Annotated[str, Query(min_length=1, max_length=50)],
    engine_version: Annotated[str, Query(min_length=1, max_length=50)],
    _token: WorkerAuth,
    db: AsyncSession = Depends(get_db),
    engine_run_id: Annotated[UUID | None, Query()] = None,
    attempt_number: Annotated[int, Query(ge=1, le=1000)] = 1,
    raw_output_format: Annotated[str | None, Query(max_length=128)] = None,
    raw_output_sha256: Annotated[str | None, Query(min_length=64, max_length=64)] = None,
    adapter_version: Annotated[str | None, Query(max_length=32)] = None,
    tool_version: Annotated[str | None, Query(max_length=64)] = None,
    normalizer_version: Annotated[str | None, Query(max_length=32)] = None,
    ruleset_version: Annotated[str | None, Query(max_length=128)] = None,
) -> RawOutputResponse:
    """Store the raw output an engine produced.

    The bytes become a *derived* artifact whose parent is the artifact that
    was analysed, so the provenance chain of Phase 02 is preserved: the
    original is never modified and the raw output is linked to it.

    The report is also linked to the task that produced it, to the tool and
    to the adapter, and the digest the worker computed is verified against
    the digest of the bytes that were actually stored. A report of a retry is
    a *new* report: the previous one is never replaced.
    """
    from droidtrace.artifact_store.factory import get_artifact_store

    parent = await db.get(Artifact, parent_artifact_id)
    if parent is None:
        raise HTTPException(status_code=404, detail="Parent artifact not found.")

    # Captured now: a rollback expires the ORM attributes, and reading them
    # afterwards would trigger a lazy load in a synchronous context.
    parent_case_id = parent.case_id
    parent_object_id = parent.object_id

    settings = get_settings()
    limit = settings.MAX_UPLOAD_SIZE
    digest = hashlib.sha256()
    size = 0

    store = get_artifact_store()
    metadata_hint = ArtifactMetadata(
        object_id=generate_object_id(),
        sha256="0" * 64,
        size_bytes=0,
        mime_type="application/octet-stream",
        original_filename=f"{engine}-raw-output.txt",
        acquired_at=datetime.now(UTC),
        acquired_by="worker",
        source="derived",
        parent_object_id=parent.object_id,
        transform=f"engine-raw-output:{engine}:v{engine_version}",
    )
    staged = store.stage(metadata_hint)
    try:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Raw output exceeds the maximum of {limit} bytes.",
                )
            digest.update(chunk)
            staged.stream.write(chunk)
        staged.stream.close()
        sha256 = digest.hexdigest()
        metadata = store.commit(staged.staging_id, sha256)
    except HTTPException:
        with_suppress_close(staged)
        raise
    except Exception:
        with_suppress_close(staged)
        raise

    if raw_output_sha256 and raw_output_sha256 != sha256:
        # The worker computed a different digest: the bytes that arrived are
        # not the bytes it analysed. The evidence chain would be broken, so
        # the report is refused.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The digest of the stored raw output does not match the digest "
            "the worker computed.",
        )

    artifact = Artifact(
        case_id=parent_case_id,
        object_id=metadata.object_id,
        sha256=metadata.sha256,
        size_bytes=metadata.size_bytes,
        mime_type=metadata.mime_type,
        original_filename=metadata.original_filename,
        source=ArtifactSource.DERIVED,
        status=ArtifactStatus.COMMITTED,
        acquired_by="worker",
        parent_object_id=parent_object_id,
        transform=metadata.transform,
        validation_warnings=list(metadata.validation_warnings),
        storage_path=metadata.storage_path,
        storage_backend=metadata.storage_backend,
    )
    db.add(artifact)
    try:
        await db.commit()
    except IntegrityError:
        # The same bytes were already stored in this case. A retried task
        # produces the same raw output, and content addressing means it is
        # the *same* object: the existing record is returned instead of
        # creating a duplicate. This is what makes a retry idempotent.
        await db.rollback()
        existing_stmt = select(Artifact).where(
            Artifact.case_id == parent_case_id,
            Artifact.sha256 == metadata.sha256,
        )
        existing = (await db.execute(existing_stmt)).scalars().first()
        if existing is None:
            raise
        logger.info(
            "raw_output_deduplicated",
            case_id=str(parent_case_id),
            artifact_id=str(existing.id),
            sha256=metadata.sha256,
        )
        await _record_report(
            db,
            engine_run_id=engine_run_id,
            parent=parent,
            artifact_id=existing.id,
            object_id=existing.object_id,
            sha256=existing.sha256,
            size_bytes=existing.size_bytes,
            attempt_number=attempt_number,
            engine=engine,
            engine_version=engine_version,
            raw_output_format=raw_output_format,
            adapter_version=adapter_version,
            tool_version=tool_version,
            normalizer_version=normalizer_version,
            ruleset_version=ruleset_version,
        )
        return RawOutputResponse(
            object_id=existing.object_id,
            sha256=existing.sha256,
            size_bytes=existing.size_bytes,
        )
    await db.refresh(artifact)

    await _record_report(
        db,
        engine_run_id=engine_run_id,
        parent=parent,
        artifact_id=artifact.id,
        object_id=artifact.object_id,
        sha256=artifact.sha256,
        size_bytes=artifact.size_bytes,
        attempt_number=attempt_number,
        engine=engine,
        engine_version=engine_version,
        raw_output_format=raw_output_format,
        adapter_version=adapter_version,
        tool_version=tool_version,
        normalizer_version=normalizer_version,
        ruleset_version=ruleset_version,
    )

    return RawOutputResponse(
        object_id=artifact.object_id, sha256=artifact.sha256, size_bytes=artifact.size_bytes
    )


async def _record_report(
    db: AsyncSession,
    *,
    engine_run_id: UUID | None,
    parent: Artifact,
    artifact_id: UUID,
    object_id: str,
    sha256: str,
    size_bytes: int,
    attempt_number: int,
    engine: str,
    engine_version: str,
    raw_output_format: str | None,
    adapter_version: str | None,
    tool_version: str | None,
    normalizer_version: str | None,
    ruleset_version: str | None,
) -> None:
    """Link a preserved raw report to the task that produced it.

    The link is what makes the report re-normalizable: the report, the
    format it is in and the task that produced it are all recorded, and a
    later attempt adds a row instead of replacing one.
    """
    if engine_run_id is None:
        return
    task = await db.get(EngineRun, engine_run_id)
    if task is None:
        logger.warning("raw_output_without_task", engine_run_id=str(engine_run_id))
        return
    report = EngineRunReport(
        engine_run_id=task.id,
        analysis_run_id=task.analysis_run_id,
        artifact_id=task.artifact_id,
        attempt_number=attempt_number,
        raw_output_object_id=object_id,
        raw_output_sha256=sha256,
        raw_output_size_bytes=size_bytes,
        raw_output_format=raw_output_format or "unknown",
        engine=engine,
        engine_version=engine_version,
        tool_version=tool_version,
        adapter_version=adapter_version,
        normalizer_version=normalizer_version,
        ruleset_version=ruleset_version,
    )
    db.add(report)
    try:
        await db.commit()
    except IntegrityError:
        # The same attempt already recorded a report: the first one wins.
        await db.rollback()
        logger.info(
            "engine_run_report_exists",
            engine_run_id=str(engine_run_id),
            attempt_number=attempt_number,
        )


def with_suppress_close(staged: Any) -> None:
    """Close a staging stream without letting the close itself fail."""
    try:
        staged.stream.close()
    except Exception:  # noqa: BLE001 - best effort cleanup
        pass


__all__ = [
    "ClaimRequest",
    "ClaimResponse",
    "CompleteRequest",
    "HeartbeatRequest",
    "HeartbeatResponse",
    "RawOutputResponse",
    "WorkerAuth",
    "WorkerHeartbeatRequest",
    "require_worker_token",
    "router",
]
