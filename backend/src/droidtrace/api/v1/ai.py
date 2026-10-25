"""The AI Analyst surface: capability, one explicit probe, one assessment.

These routes are the whole of the AI-facing API. They are deliberately
narrow:

* ``GET /ai/status`` says what this deployment can do. It resolves
  configuration and returns capability — it **never contacts a provider**,
  so a page load cannot become a network call or a bill.
* ``POST /ai/health`` is the only route that reaches out. It is a bounded,
  case-free probe that requires the same external-call authorization as
  generation for a non-local endpoint, and its result distinguishes
  configuration, connectivity, model availability and generation success
  instead of collapsing them into one "connected" boolean.
* ``/cases/{case_id}/ai/assessment…`` generate and read case-scoped
  assessments. Every route names the case, the caller must be able to read
  it, and an assessment id never carries its own authority.

Nothing here writes to findings, scores, graph data or artifacts, and no
route offers provider administration: provider configuration is environment
configuration (ADR-023), not a screen.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES, service_failure
from droidtrace.core.config import get_settings
from droidtrace.db.session import get_db
from droidtrace.services.ai.factory import probe_provider_health
from droidtrace.services.ai_assessment_schema import (
    ASSESSMENT_PROMPT_TEMPLATE_VERSION,
    ASSESSMENT_SCHEMA_VERSION,
    Assessment,
)
from droidtrace.services.ai_assessment_service import (
    generate_assessment,
    get_assessment,
    list_assessments_for_case,
)
from droidtrace.services.authorization import CurrentPrincipal
from droidtrace.services.brief_service import ai_capability_status
from droidtrace.services.errors import ServiceError
from droidtrace.services.rate_limit import ExpensiveRateLimit

router = APIRouter(tags=["ai"], responses=ERROR_RESPONSES)


class AIAnalystStatusResponse(BaseModel):
    """What this deployment can do, stated without pretending.

    ``connectivity`` is always ``not_checked``: this route makes no network
    call. Reaching out is a separate, explicit, consent-gated operation.
    """

    enabled: bool
    reason: str | None = None
    provider: str
    model: str
    local_only: bool
    external_provider_enabled: bool
    mode: str
    base_url_host: str | None = None
    #: Always "not_checked" here. A probe is what changes it.
    connectivity: str = "not_checked"
    configuration_error: str | None = None
    prompt_template_version: str
    brief_schema_version: str
    assessment_schema_version: str
    assessment_prompt_template_version: str
    #: The canonical provider names this build understands. Equal peers:
    #: no name here is a fallback for another.
    providers: list[str]
    limits: dict[str, int]
    limitations: list[str]


class AIHealthRequest(BaseModel):
    """One probe. Consent is per operation, never sticky."""

    consent: bool = False
    consent_reference: str | None = Field(default=None, max_length=255)
    #: Reuse a cached result unless this is true. The probe is authorized
    #: before the cache is read, so consent cannot be skipped by caching.
    force: bool = False


class AIHealthResponse(BaseModel):
    """The probe result. The four states are reported separately."""

    # ``model_available`` is the endpoint's own field name; it only looks
    # like a pydantic ``model_`` attribute, so the namespace guard is off.
    model_config = ConfigDict(extra="allow", protected_namespaces=())

    provider: str
    model: str
    host: str
    local_only: bool
    profile: str
    status: str
    #: Endpoint answered within the deadline.
    connectivity_ok: bool
    #: The configured model produced text.
    generation_ok: bool
    #: The endpoint reported the configured model.
    model_available: bool
    #: Whether the endpoint exposes a model listing at all. A provider that
    #: does not is not penalised: generation is the stronger evidence.
    models_listing_supported: bool
    models: list[str] = Field(default_factory=list)
    latency_ms: float | None = None
    error_code: str | None = None
    message: str | None = None
    checked_at: str | None = None
    cached: bool = False


class AssessmentGenerateRequest(BaseModel):
    """Parameters for one assessment. Consent is per operation."""

    #: The saved report to read. When absent, the case's newest report.
    report_id: str | None = Field(default=None, max_length=64)
    provider: str | None = None
    consent: bool = False
    consent_reference: str | None = Field(default=None, max_length=255)


class AssessmentListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[Assessment]


def _status_payload() -> AIAnalystStatusResponse:
    from droidtrace.services.ai.provider import PROVIDERS

    settings = get_settings()
    payload = ai_capability_status()
    return AIAnalystStatusResponse(
        enabled=payload["enabled"],
        reason=payload["reason"],
        provider=payload["provider"],
        model=payload["model"],
        local_only=payload["local_only"],
        external_provider_enabled=payload["external_provider_enabled"],
        mode=payload["mode"],
        base_url_host=payload["base_url_host"],
        connectivity=payload["connectivity"],
        configuration_error=payload["configuration_error"],
        prompt_template_version=payload["prompt_template_version"],
        brief_schema_version=payload["brief_schema_version"],
        assessment_schema_version=ASSESSMENT_SCHEMA_VERSION,
        assessment_prompt_template_version=ASSESSMENT_PROMPT_TEMPLATE_VERSION,
        providers=list(PROVIDERS),
        limits={
            "brief_max_findings": settings.AI_BRIEF_MAX_FINDINGS,
            "brief_max_claims": settings.AI_BRIEF_MAX_CLAIMS,
            "assessment_max_findings": settings.AI_ASSESSMENT_MAX_FINDINGS,
            "assessment_max_statements": settings.AI_ASSESSMENT_MAX_STATEMENTS,
            "assessment_max_context_bytes": settings.AI_ASSESSMENT_MAX_CONTEXT_BYTES,
        },
        limitations=payload["limitations"],
    )


@router.get("/ai/status", response_model=AIAnalystStatusResponse)
async def ai_status(_principal: CurrentPrincipal) -> AIAnalystStatusResponse:
    """Whether this deployment can generate AI output, and under what limits.

    This route never contacts a provider. ``enabled`` is false when the
    feature is off, no provider is configured, or the configured provider
    cannot be used safely — in which case ``reason`` says why.
    """
    return _status_payload()


@router.post("/ai/health", response_model=AIHealthResponse)
async def ai_health(
    request: AIHealthRequest,
    principal: CurrentPrincipal,  # noqa: ARG001 - the probe requires a caller
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> AIHealthResponse:
    """Probe the configured provider. One bounded, case-free request.

    A non-local endpoint requires the deployment's external-call switches
    *and* this request's consent with a reference; a local endpoint needs
    neither. The probe sends no case data: only "reply with exactly: OK".
    """
    try:
        result: dict[str, Any] = await probe_provider_health(
            consent=request.consent,
            consent_reference=request.consent_reference,
            force=request.force,
        )
    except ServiceError as exc:
        await db.rollback()
        raise service_failure(exc) from None
    return AIHealthResponse(**result)


@router.post(
    "/cases/{case_id}/ai/assessments",
    response_model=Assessment,
    status_code=status.HTTP_201_CREATED,
)
async def create_assessment(
    case_id: UUID,
    request: AssessmentGenerateRequest,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> Assessment:
    """Generate one provenance-labelled assessment for a case.

    The assessment is advisory. It cannot change a finding, score, coverage,
    opacity, graph or artifact, every statement it keeps cites a finding id
    present in the report it read, and every statement it refuses is kept as
    a refusal record rather than as an assertion.
    """
    try:
        return await generate_assessment(
            db,
            case_id=case_id,
            report_id=request.report_id,
            principal=principal,
            actor=principal.user_id,
            requested_provider=request.provider,
            consent=request.consent,
            consent_reference=request.consent_reference,
        )
    except ServiceError as exc:
        await db.rollback()
        raise service_failure(exc) from None


@router.get(
    "/cases/{case_id}/ai/assessments",
    response_model=AssessmentListResponse,
)
async def list_assessments(
    case_id: UUID,
    principal: CurrentPrincipal,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> AssessmentListResponse:
    """The assessments of one case, newest first.

    Withheld items appear as metadata only here: a refused statement is not
    disclosed by a list.
    """
    try:
        items, total = await list_assessments_for_case(
            db, case_id=case_id, principal=principal, limit=limit, offset=offset
        )
    except ServiceError as exc:
        await db.rollback()
        raise service_failure(exc) from None
    return AssessmentListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get(
    "/cases/{case_id}/ai/assessments/{assessment_id}",
    response_model=Assessment,
)
async def read_assessment(
    case_id: UUID,
    assessment_id: str,
    principal: CurrentPrincipal,
    disclose_withheld: bool = Query(
        default=False,
        description=(
            "Include the text of statements that failed validation. They are "
            "returned as refusals with their reason, never as statements."
        ),
    ),
    db: AsyncSession = Depends(get_db),
) -> Assessment:
    """One saved assessment, only when it belongs to the named case."""
    try:
        return await get_assessment(
            db,
            assessment_id=assessment_id,
            principal=principal,
            case_id=case_id,
            disclose_withheld=disclose_withheld,
        )
    except ServiceError as exc:
        await db.rollback()
        raise service_failure(exc) from None


__all__ = [
    "router",
    "AIAnalystStatusResponse",
    "AIHealthRequest",
    "AIHealthResponse",
    "AssessmentGenerateRequest",
    "AssessmentListResponse",
]
