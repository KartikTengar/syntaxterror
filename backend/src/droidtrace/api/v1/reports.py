"""Reports, portable evidence packages and AI briefs (Phase 13).

Every route is scoped to a case that the caller may read. A report, package
or brief id never carries its own authority: the path names both the case
and the record, and the service checks that the record really belongs to
that case before it returns anything.

The three outputs are deliberately different things and are never merged
in a response:

* a **report** is the saved, digest-addressed narrative of one analysis run,
* an **evidence package** is a verifiable ZIP of that report plus the
  case's committed artifact bytes,
* an **AI brief** is advisory model output stored beside the evidence, with
  every claim checked against the report's finding ids.

An export is an event. Downloading a PDF or a package is recorded in the
audit trail, and verifying a package records the verification result.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES, ApiFailure, service_failure
from droidtrace.core.audit_context import attribution_columns
from droidtrace.core.logging import get_logger
from droidtrace.db.models import AuditAction, AuditEvent
from droidtrace.db.session import get_db
from droidtrace.services.authorization import CurrentPrincipal, require_object_access
from droidtrace.services.brief_schema import Brief
from droidtrace.services.brief_service import (
    ai_capability_status,
    generate_brief,
    get_brief,
    list_briefs_for_report,
)
from droidtrace.services.errors import ServiceError
from droidtrace.services.rate_limit import ExpensiveRateLimit
from droidtrace.services.report_export_service import (
    PackageVerification,
    export_evidence_package,
    export_report_pdf,
    read_stored_package,
    verify_stored_package,
)
from droidtrace.services.report_schema import Report
from droidtrace.services.report_service import (
    build_report,
    get_report_row_for_case,
    list_report_rows_for_case,
    rehydrate_report,
)

logger = get_logger(__name__)

router = APIRouter(prefix="/reports", tags=["reports"], responses=ERROR_RESPONSES)


class GenerateReportRequest(BaseModel):
    """The run whose saved evidence the report describes."""

    analysis_run_id: UUID


class ReportSummary(BaseModel):
    """One saved report, without loading its full payload."""

    model_config = ConfigDict(from_attributes=True)

    report_id: str
    digest: str
    schema_version: str
    analysis_run_id: UUID
    created_at: datetime
    created_by: str
    export_id: str | None = None
    export_at: datetime | None = None
    has_pdf: bool
    has_package: bool
    pdf_digest: str | None = None
    package_digest: str | None = None


class ReportListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ReportSummary]


class PackageResponse(BaseModel):
    """The identity of a freshly built evidence package."""

    package_id: str
    package_digest: str
    manifest_digest: str
    export_id: str
    export_at: str
    size_bytes: int
    artifact_count: int
    file_count: int
    download_url: str


class PackageVerificationResponse(BaseModel):
    """The result of verifying the stored package, including its failures."""

    verified: bool
    signed: bool
    signature_verified: bool
    integrity_scope: str
    package_digest: str
    manifest_digest: str | None = None
    report_digest: str | None = None
    export_id: str | None = None
    artifact_count: int
    file_count: int
    failures: list[str]


class BriefGenerateRequest(BaseModel):
    """Parameters for one brief. Consent is per operation, never sticky."""

    provider: str | None = None
    consent: bool = False
    consent_reference: str | None = Field(default=None, max_length=255)


class BriefListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[Brief]


class AIStatusResponse(BaseModel):
    enabled: bool
    reason: str | None = None
    provider: str
    model: str
    local_only: bool
    external_provider_enabled: bool
    prompt_template_version: str
    brief_schema_version: str
    limitations: list[str]


def _summary(row: Any) -> ReportSummary:
    return ReportSummary(
        report_id=row.report_id,
        digest=row.digest,
        schema_version=row.schema_version,
        analysis_run_id=row.analysis_run_id,
        created_at=row.created_at,
        created_by=row.created_by,
        export_id=row.export_id,
        export_at=row.export_at,
        has_pdf=bool(row.pdf_object_id),
        has_package=bool(row.package_id),
        pdf_digest=row.pdf_digest,
        package_digest=row.package_digest,
    )


def _http_error(exc: ServiceError) -> ApiFailure:
    """A service failure as an API failure.

    The envelope keeps this API's own ``code`` and, when the failure came
    from an external dependency that has its own vocabulary (an AI
    provider), that dependency's ``provider_code`` beside it.
    """
    return service_failure(exc)


# ── AI capability ─────────────────────────────────────────────────────


@router.get("/ai/status", response_model=AIStatusResponse)
async def ai_status(_principal: CurrentPrincipal) -> AIStatusResponse:
    """Whether this deployment can generate a brief, and under what limits.

    ``enabled`` is false when the feature is off or no provider is
    configured. The route never contacts the provider.
    """
    return AIStatusResponse(**ai_capability_status())


# ── Reports ───────────────────────────────────────────────────────────


@router.post("/cases/{case_id}/generate", response_model=Report)
async def generate_report(
    case_id: UUID,
    request: GenerateReportRequest,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> Report:
    """Build a saved report from one analysis run's persisted evidence.

    Regenerating over an unchanged evidence snapshot returns the existing
    report and digest; changed evidence produces a new report, and the old
    report remains readable under its own digest.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    try:
        report, _row = await build_report(
            db,
            case_id=case_id,
            analysis_run_id=request.analysis_run_id,
            principal=principal,
            created_by=principal.user_id,
        )
    except ServiceError as exc:
        await db.rollback()
        raise _http_error(exc) from None
    return report


@router.get("/cases/{case_id}", response_model=ReportListResponse)
async def list_reports(
    case_id: UUID,
    principal: CurrentPrincipal,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> ReportListResponse:
    """The saved reports of one case, newest first."""
    rows, total = await list_report_rows_for_case(
        db, case_id=case_id, principal=principal, limit=limit, offset=offset
    )
    return ReportListResponse(
        total=total, limit=limit, offset=offset, items=[_summary(row) for row in rows]
    )


@router.get("/cases/{case_id}/{report_id}", response_model=Report)
async def read_report(
    case_id: UUID,
    report_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> Report:
    """One saved report, rehydrated from its stored payload."""
    row = await get_report_row_for_case(
        db, report_id=report_id, case_id=case_id, principal=principal
    )
    try:
        return await rehydrate_report(row)
    except ServiceError as exc:
        raise _http_error(exc) from None


@router.get("/cases/{case_id}/{report_id}/pdf")
async def download_report_pdf(
    case_id: UUID,
    report_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Render (once) and return the report PDF.

    The PDF is built from the saved payload, never from current evidence.
    A previously stored PDF is re-verified before reuse. The export is
    recorded in the audit trail.
    """
    row = await get_report_row_for_case(
        db, report_id=report_id, case_id=case_id, principal=principal
    )
    try:
        data, row = await export_report_pdf(db, row, actor=principal.user_id)
    except ServiceError as exc:
        await db.rollback()
        raise _http_error(exc) from None
    db.add(
        AuditEvent(
            case_id=row.case_id,
            action=AuditAction.REPORT_EXPORT,
            actor=principal.user_id,
            **attribution_columns(),
            details={
                "report_id": row.report_id,
                "format": "pdf_download",
                "digest": row.pdf_digest,
                "size_bytes": len(data),
                "report_digest": row.digest,
            },
        )
    )
    await db.commit()
    return Response(
        content=data,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="report-{row.report_id}.pdf"',
            "Content-Length": str(len(data)),
        },
    )


# ── Evidence packages ─────────────────────────────────────────────────


@router.post(
    "/cases/{case_id}/{report_id}/package",
    response_model=PackageResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_evidence_package(
    case_id: UUID,
    report_id: str,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> PackageResponse:
    """Build and store a portable, verifiable evidence package.

    The package contains the saved report JSON, its PDF, every committed
    artifact of the case and a manifest with the digest of each file.
    Nothing is extracted from the package during verification.
    """
    row = await get_report_row_for_case(
        db, report_id=report_id, case_id=case_id, principal=principal
    )
    try:
        _data, result, _row = await export_evidence_package(db, row, actor=principal.user_id)
    except ServiceError as exc:
        await db.rollback()
        raise _http_error(exc) from None
    return PackageResponse(
        package_id=result.package_id,
        package_digest=result.package_digest,
        manifest_digest=result.manifest_digest,
        export_id=result.export_id,
        export_at=result.export_at,
        size_bytes=result.size_bytes,
        artifact_count=result.artifact_count,
        file_count=result.file_count,
        download_url=f"/api/v1/reports/cases/{case_id}/{report_id}/package/download",
    )


@router.get("/cases/{case_id}/{report_id}/package/download")
async def download_evidence_package(
    case_id: UUID,
    report_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Download the stored package exactly as it was built.

    The bytes are not rebuilt. They are served only if they still match the
    recorded package digest; a changed object is refused, not returned under
    a digest it no longer has.
    """
    row = await get_report_row_for_case(
        db, report_id=report_id, case_id=case_id, principal=principal
    )
    try:
        data = read_stored_package(row)
    except ServiceError as exc:
        raise _http_error(exc) from None
    db.add(
        AuditEvent(
            case_id=row.case_id,
            action=AuditAction.PACKAGE_EXPORT,
            actor=principal.user_id,
            **attribution_columns(),
            details={
                "report_id": row.report_id,
                "export_id": row.export_id,
                "package_digest": row.package_digest,
                "format": "package_download",
                "size_bytes": len(data),
            },
        )
    )
    await db.commit()
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="report-{row.report_id}.zip"',
            "Content-Length": str(len(data)),
        },
    )


@router.post(
    "/cases/{case_id}/{report_id}/package/verify",
    response_model=PackageVerificationResponse,
)
async def verify_evidence_package(
    case_id: UUID,
    report_id: str,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> PackageVerificationResponse:
    """Verify the stored package and record the result.

    A verification failure is a successful check: the response is 200 with
    ``verified: false`` and the failures named. It is never reported as an
    error the client should retry, and never as a clean result.
    """
    row = await get_report_row_for_case(
        db, report_id=report_id, case_id=case_id, principal=principal
    )
    try:
        result: PackageVerification = await verify_stored_package(db, row, actor=principal.user_id)
    except ServiceError as exc:
        raise _http_error(exc) from None
    return PackageVerificationResponse(
        verified=result.verified,
        signed=result.signed,
        signature_verified=result.signature_verified,
        integrity_scope=result.integrity_scope,
        package_digest=result.package_digest,
        manifest_digest=result.manifest_digest,
        report_digest=result.report_digest,
        export_id=result.export_id,
        artifact_count=result.artifact_count,
        file_count=result.file_count,
        failures=list(result.failures),
    )


# ── AI briefs ─────────────────────────────────────────────────────────


@router.post(
    "/cases/{case_id}/{report_id}/briefs",
    response_model=Brief,
    status_code=status.HTTP_201_CREATED,
)
async def create_brief(
    case_id: UUID,
    report_id: str,
    request: BriefGenerateRequest,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> Brief:
    """Generate one evidence-grounded brief for a saved report.

    The brief is advisory. It cannot change a finding, score, coverage,
    opacity, graph or artifact, and every claim it keeps cites a finding id
    that is present in the saved report.
    """
    await get_report_row_for_case(db, report_id=report_id, case_id=case_id, principal=principal)
    try:
        return await generate_brief(
            db,
            report_id=report_id,
            principal=principal,
            actor=principal.user_id,
            requested_provider=request.provider,
            consent=request.consent,
            consent_reference=request.consent_reference,
        )
    except ServiceError as exc:
        await db.rollback()
        raise _http_error(exc) from None


@router.get("/cases/{case_id}/{report_id}/briefs", response_model=BriefListResponse)
async def list_briefs(
    case_id: UUID,
    report_id: str,
    principal: CurrentPrincipal,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> BriefListResponse:
    """The briefs generated for one saved report, newest first."""
    await get_report_row_for_case(db, report_id=report_id, case_id=case_id, principal=principal)
    briefs, total = await list_briefs_for_report(
        db, report_id=report_id, principal=principal, limit=limit, offset=offset
    )
    return BriefListResponse(total=total, limit=limit, offset=offset, items=briefs)


@router.get("/cases/{case_id}/{report_id}/briefs/{brief_id}", response_model=Brief)
async def read_brief(
    case_id: UUID,
    report_id: str,
    brief_id: str,
    principal: CurrentPrincipal,
    disclose_withheld: bool = Query(
        default=False,
        description=(
            "Include the text of claims and sections that failed the citation "
            "check. They are returned only as rejected items, with their reason."
        ),
    ),
    db: AsyncSession = Depends(get_db),
) -> Brief:
    """One saved brief, only when it belongs to the named report and case.

    Rejected items are metadata by default: their text is withheld because a
    refused sentence must not read as a weaker claim. Disclosure is explicit.
    """
    await get_report_row_for_case(db, report_id=report_id, case_id=case_id, principal=principal)
    brief = await get_brief(
        db,
        brief_id=brief_id,
        principal=principal,
        disclose_withheld=disclose_withheld,
    )
    if brief.report_id != report_id or brief.case_id != str(case_id):
        raise HTTPException(status_code=404, detail="Brief not found")
    return brief


__all__ = ["router"]
