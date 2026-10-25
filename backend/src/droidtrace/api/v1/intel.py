"""Threat-intelligence, YARA-pack and lifecycle API (Phase 14).

The HTTP layer is intentionally thin: every policy decision lives in
:mod:`droidtrace.services.intel_service`,
:mod:`droidtrace.services.intel_yara_service` or
:mod:`droidtrace.services.retention_service`. The routes validate shapes,
map service errors to HTTP and return explicit DTOs.

Offline intelligence does not require external calls or a provider key. A
provider lookup is a separate, consented operation and is reported with the
full state vocabulary (``hit``, ``miss``, ``disabled``, ``stale``,
``rate_limited``, ``error``), never as a clean result.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.config import get_settings
from droidtrace.core.logging import get_logger
from droidtrace.db.models import IntelProviderConfig, IntelSnapshot
from droidtrace.db.session import get_db
from droidtrace.services import intel_service, intel_yara_service
from droidtrace.services.authorization import CurrentPrincipal
from droidtrace.services.errors import ServiceError
from droidtrace.services.retention_service import RetentionPreview

router = APIRouter(
    tags=["intelligence"],
    responses=ERROR_RESPONSES,
)
logger = get_logger(__name__)


class SnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    snapshot_id: str
    name: str
    source: str
    source_version: str
    license: str
    redistribution_notes: str
    schema_version: str
    bundle_sha256: str
    signature_status: str
    object_count: int
    indicator_count: int
    skipped_count: int
    warnings: list[str]
    active: bool
    valid_from: datetime | None
    valid_until: datetime | None
    imported_at: datetime
    imported_by: str
    activated_at: datetime | None


class SnapshotImportResponse(BaseModel):
    snapshot: SnapshotResponse
    created: bool


class SnapshotListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[SnapshotResponse]


class IndicatorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    stix_id: str
    indicator_type: str
    indicator_subtype: str | None
    value: str
    value_digest: str
    pattern: str
    name: str | None
    description: str | None
    confidence: int | None
    labels: list[str]
    valid_from: datetime | None
    valid_until: datetime | None
    revoked: bool
    external_references: list[dict]


class IndicatorListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[IndicatorResponse]


class ProviderResponse(BaseModel):
    provider: str
    enabled: bool
    available: bool
    credential_configured: bool
    terms_url: str
    terms_version: str
    license: str
    supported_query_types: list[str]
    config_digest: str
    updated_at: datetime
    updated_by: str


class ProviderListResponse(BaseModel):
    items: list[ProviderResponse]


class ProviderUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    terms_accepted: bool = False


class LookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = Field(..., min_length=1, max_length=64)
    query_type: str = Field(..., pattern="^(sha256|url|domain|ipv4|ipv6)$")
    value: str = Field(..., min_length=1, max_length=2048)
    consent: bool = False
    consent_reference: str | None = Field(default=None, max_length=255)


class LookupResponse(BaseModel):
    provider: str
    query_type: str
    status: str
    summary: dict
    cache_hit: bool
    stale: bool
    expires_at: datetime | None
    detail: str | None
    provider_version: str


class QueryHistoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    provider: str
    query_type: str
    query_value_digest: str
    status: str
    http_status: int | None
    duration_ms: int | None
    response_sha256: str | None
    cache_hit: bool
    stale: bool
    consent_recorded: bool
    error_detail: str | None
    provider_version: str
    searched_at: datetime
    expires_at: datetime | None


class QueryHistoryListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[QueryHistoryResponse]


class CachePurgeRequest(BaseModel):
    reason: str = Field(..., min_length=8, max_length=500)


class CachePurgeResponse(BaseModel):
    purged: int


class YaraPackCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=255)
    version: str = Field(..., min_length=1, max_length=64)
    source: str = Field(..., min_length=1, max_length=512)
    license: str = Field(..., min_length=1, max_length=512)
    rules_text: str = Field(..., min_length=1)


class YaraPackResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    pack_id: str
    name: str
    version: str
    source: str
    license: str
    rules_sha256: str
    status: str
    created_at: datetime
    created_by: str
    activated_at: datetime | None


class YaraPackDetailResponse(YaraPackResponse):
    rules_text: str


class YaraPackListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[YaraPackResponse]


class YaraPackCreateResponse(BaseModel):
    pack: YaraPackResponse
    created: bool


class RetentionCandidateResponse(BaseModel):
    case_id: UUID
    name: str
    retention_policy: str
    deleted_at: datetime
    expires_at: datetime
    artifact_count: int
    total_size_bytes: int


class RetentionPreviewResponse(BaseModel):
    evaluated_cases: int
    skipped_legal_hold: int
    skipped_missing_window: int
    total_bytes: int
    candidates: list[RetentionCandidateResponse]


class RetentionRunResponse(RetentionPreviewResponse):
    deleted_case_ids: list[UUID]
    failures: list[dict[str, str]]


def _snapshot_response(snapshot: IntelSnapshot) -> SnapshotResponse:
    return SnapshotResponse.model_validate(snapshot)


def _provider_response(config: IntelProviderConfig) -> ProviderResponse:
    settings = get_settings()
    credential = (
        settings.INTEL_MALWAREBAZAAR_API_KEY
        if config.provider == "malwarebazaar"
        else settings.INTEL_URLHAUS_API_KEY
    )
    return ProviderResponse(
        provider=config.provider,
        enabled=config.enabled,
        available=bool(
            config.enabled
            and settings.EXTERNAL_CALLS_ENABLED
            and settings.THREAT_INTEL_ENABLED
            and settings.INTEL_CACHE_ENCRYPTION_KEY
            and credential
        ),
        credential_configured=bool(credential),
        terms_url=config.terms_url,
        terms_version=config.terms_version,
        license=config.license,
        supported_query_types=list(config.supported_query_types),
        config_digest=config.config_digest,
        updated_at=config.updated_at,
        updated_by=config.updated_by,
    )


@router.post(
    "/intel/snapshots/import",
    response_model=SnapshotImportResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_snapshot(
    principal: CurrentPrincipal,
    file: Annotated[UploadFile, File(description="STIX 2.1 JSON bundle")],
    name: Annotated[str, Form(min_length=1, max_length=255)],
    source: Annotated[str, Form(min_length=1, max_length=512)],
    source_version: Annotated[str, Form(min_length=1, max_length=128)],
    license: Annotated[str, Form(min_length=1, max_length=512)],
    redistribution_notes: Annotated[str, Form(min_length=1, max_length=2000)],
    expected_sha256: Annotated[str | None, Form(pattern="^[0-9a-fA-F]{64}$")] = None,
    activate: Annotated[bool, Form()] = False,
    valid_from: Annotated[datetime | None, Form()] = None,
    valid_until: Annotated[datetime | None, Form()] = None,
    db: AsyncSession = Depends(get_db),
) -> SnapshotImportResponse:
    settings = get_settings()
    raw = await file.read(settings.INTEL_SNAPSHOT_MAX_BYTES + 1)
    if len(raw) > settings.INTEL_SNAPSHOT_MAX_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"The STIX bundle exceeds the {settings.INTEL_SNAPSHOT_MAX_BYTES} byte limit.",
        )
    try:
        result = await intel_service.import_snapshot(
            db,
            principal,
            name=name,
            source=source,
            source_version=source_version,
            license=license,
            redistribution_notes=redistribution_notes,
            raw=raw,
            expected_sha256=expected_sha256,
            valid_from=valid_from,
            valid_until=valid_until,
            activate=activate,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return SnapshotImportResponse(
        snapshot=_snapshot_response(result.snapshot),
        created=result.created,
    )


@router.get("/intel/snapshots", response_model=SnapshotListResponse)
async def list_snapshots(
    principal: CurrentPrincipal,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> SnapshotListResponse:
    total, items = await intel_service.list_snapshots(db, limit=limit, offset=offset)
    return SnapshotListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[_snapshot_response(item) for item in items],
    )


@router.get("/intel/snapshots/active", response_model=SnapshotResponse | None)
async def active_snapshot(
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> SnapshotResponse | None:
    snapshot = await intel_service.active_snapshot(db)
    return _snapshot_response(snapshot) if snapshot is not None else None


@router.post("/intel/snapshots/{snapshot_id}/activate", response_model=SnapshotResponse)
async def activate_snapshot(
    snapshot_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> SnapshotResponse:
    try:
        snapshot = await intel_service.activate_snapshot(db, principal, snapshot_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return _snapshot_response(snapshot)


@router.get(
    "/intel/snapshots/{snapshot_id}/indicators",
    response_model=IndicatorListResponse,
)
async def list_indicators(
    snapshot_id: str,
    principal: CurrentPrincipal,
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> IndicatorListResponse:
    try:
        total, items = await intel_service.snapshot_indicators(
            db, snapshot_id, limit=limit, offset=offset
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return IndicatorListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[IndicatorResponse.model_validate(item) for item in items],
    )


@router.get(
    "/intel/snapshots/{snapshot_id}/export.stix",
    responses={
        200: {
            "content": {"application/stix+json": {}},
            "description": "A deterministic STIX 2.1 bundle of the imported indicator subset.",
        }
    },
)
async def export_snapshot_stix(
    snapshot_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export a complete snapshot. Administrator-only because it redistributes it."""
    try:
        result = await intel_service.export_snapshot_stix(db, principal, snapshot_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return Response(
        content=result.content,
        media_type="application/stix+json",
        headers={
            "Content-Disposition": f'attachment; filename="snapshot-{snapshot_id}.stix.json"',
            "Content-Length": str(len(result.content)),
            "Cache-Control": "no-store",
            "ETag": f'"{result.digest}"',
        },
    )


@router.get("/intel/providers", response_model=ProviderListResponse)
async def list_providers(
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> ProviderListResponse:
    configs = await intel_service.list_providers(db)
    return ProviderListResponse(items=[_provider_response(config) for config in configs])


@router.patch("/intel/providers/{provider}", response_model=ProviderResponse)
async def update_provider(
    provider: str,
    body: ProviderUpdateRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    try:
        config = await intel_service.configure_provider(
            db,
            principal,
            provider,
            enabled=body.enabled,
            terms_accepted=body.terms_accepted,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return _provider_response(config)


@router.post("/cases/{case_id}/intel/lookup", response_model=LookupResponse)
async def lookup_indicator(
    case_id: UUID,
    body: LookupRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> LookupResponse:
    try:
        result = await intel_service.lookup(
            db,
            principal,
            case_id,
            provider=body.provider,
            query_type=body.query_type,
            value=body.value,
            consent=body.consent,
            consent_reference=body.consent_reference,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return LookupResponse(**result.as_dict())


@router.get("/cases/{case_id}/intel/matches")
async def case_matches(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> dict:
    try:
        return await intel_service.match_case(db, principal, case_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None


@router.get(
    "/cases/{case_id}/intel/queries",
    response_model=QueryHistoryListResponse,
)
async def lookup_history(
    case_id: UUID,
    principal: CurrentPrincipal,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> QueryHistoryListResponse:
    try:
        total, items = await intel_service.lookup_history(
            db, principal, case_id, limit=limit, offset=offset
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return QueryHistoryListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[QueryHistoryResponse.model_validate(item) for item in items],
    )


@router.post(
    "/cases/{case_id}/intel/cache/purge",
    response_model=CachePurgeResponse,
)
async def purge_cache(
    case_id: UUID,
    body: CachePurgeRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> CachePurgeResponse:
    try:
        purged = await intel_service.purge_cache(db, principal, case_id, body.reason)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return CachePurgeResponse(purged=purged)


@router.get("/cases/{case_id}/intel/export")
async def export_intel(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> dict:
    try:
        return await intel_service.build_export(db, principal, case_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None


@router.get(
    "/cases/{case_id}/intel/export.stix",
    responses={
        200: {
            "content": {"application/stix+json": {}},
            "description": (
                "A STIX 2.1 bundle of advisory indicator matches and YARA rule "
                "observations. YARA matches are custom heuristic objects, not indicators."
            ),
        }
    },
)
async def export_case_intel_stix(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export one case's intelligence context without turning matches into evidence."""
    try:
        result = await intel_service.export_case_stix(db, principal, case_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return Response(
        content=result.content,
        media_type="application/stix+json",
        headers={
            "Content-Disposition": f'attachment; filename="case-{case_id}-intel.stix.json"',
            "Content-Length": str(len(result.content)),
            "Cache-Control": "no-store",
            "ETag": f'"{result.digest}"',
        },
    )


@router.post(
    "/intel/yara/packs",
    response_model=YaraPackCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_yara_pack(
    body: YaraPackCreateRequest,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> YaraPackCreateResponse:
    try:
        result = await intel_yara_service.create_pack(
            db,
            principal,
            name=body.name,
            version=body.version,
            source=body.source,
            license=body.license,
            rules_text=body.rules_text,
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return YaraPackCreateResponse(
        pack=YaraPackResponse.model_validate(result.pack),
        created=result.created,
    )


@router.get("/intel/yara/packs", response_model=YaraPackListResponse)
async def list_yara_packs(
    principal: CurrentPrincipal,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> YaraPackListResponse:
    total, items = await intel_yara_service.list_packs(db, limit=limit, offset=offset)
    return YaraPackListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[YaraPackResponse.model_validate(item) for item in items],
    )


@router.get("/intel/yara/packs/{pack_id}", response_model=YaraPackDetailResponse)
async def get_yara_pack(
    pack_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> YaraPackDetailResponse:
    try:
        pack = await intel_yara_service.get_pack(db, pack_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return YaraPackDetailResponse(
        **YaraPackResponse.model_validate(pack).model_dump(),
        rules_text=pack.rules_text,
    )


@router.post("/intel/yara/packs/{pack_id}/activate", response_model=YaraPackResponse)
async def activate_yara_pack(
    pack_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> YaraPackResponse:
    try:
        pack = await intel_yara_service.activate_pack(db, principal, pack_id)
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return YaraPackResponse.model_validate(pack)


def _retention_response(preview: RetentionPreview) -> RetentionPreviewResponse:
    return RetentionPreviewResponse(
        evaluated_cases=preview.evaluated_cases,
        skipped_legal_hold=preview.skipped_legal_hold,
        skipped_missing_window=preview.skipped_missing_window,
        total_bytes=preview.total_bytes,
        candidates=[
            RetentionCandidateResponse(
                case_id=candidate.case_id,
                name=candidate.name,
                retention_policy=candidate.retention_policy,
                deleted_at=candidate.deleted_at,
                expires_at=candidate.expires_at,
                artifact_count=candidate.artifact_count,
                total_size_bytes=candidate.total_size_bytes,
            )
            for candidate in preview.candidates
        ],
    )


@router.get("/retention/preview", response_model=RetentionPreviewResponse)
async def preview_retention(
    principal: CurrentPrincipal,
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> RetentionPreviewResponse:
    from droidtrace.services import retention_service

    preview = await retention_service.preview_retention(db, principal, limit=limit)
    return _retention_response(preview)


@router.post("/retention/run", response_model=RetentionRunResponse)
async def run_retention(
    principal: CurrentPrincipal,
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> RetentionRunResponse:
    from droidtrace.artifact_store.factory import get_artifact_store
    from droidtrace.services import retention_service

    try:
        result = await retention_service.run_retention(
            db, principal, get_artifact_store(), limit=limit
        )
    except ServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    preview = _retention_response(result.preview)
    return RetentionRunResponse(
        **preview.model_dump(),
        deleted_case_ids=list(result.deleted_case_ids),
        failures=list(result.failures),
    )


__all__ = ["router"]
