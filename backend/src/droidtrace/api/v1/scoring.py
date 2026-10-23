"""The triage-score, opacity and coverage API (Phase 10 Slice H).

This router is the analyst's view of the three outputs of this phase. It
returns them **together** and **separately labelled**, because the whole
point of keeping them apart is that they answer different questions and a
reader must be able to tell them apart:

* the **triage priority** is a bounded operational ranking of the supported
  evidence, with the contributions that produced it,
* the **analysis opacity** is the extent to which the artifact's behaviour
  could not be observed, with the two reasons it could not be (the artifact
  concealed it, or the analysis could not look),
* the **analysis coverage** is the matrix of intended modules against what
  each of them actually did.

None of them is a probability of malware, and the responses carry the
interpretation and the limitations of the value they present, so a client
cannot render a number without the sentence that says what it means.

Conventions this router follows, from the existing API:

* ``APIRouter`` with its own prefix, registered in ``main.py`` under
  ``/api/v1``,
* ``HTTPException`` in the route and service-level ``ServiceError`` in the
  service, both rendering ``{"detail": ...}``,
* ``CurrentPrincipal`` for the actor.

Authorization: every route is scoped to one case, and a caller must name
the case a record is expected to live in. An id alone is not an authority.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.logging import get_logger
from droidtrace.db.models import AnalysisRun
from droidtrace.db.session import get_db
from droidtrace.services.authorization import (
    CurrentPrincipal,
    require_object_access,
)
from droidtrace.services.errors import ResourceNotFoundError, ServiceError
from droidtrace.services.rate_limit import ExpensiveRateLimit
from droidtrace.services.scoring_service import (
    compute_analysis_surface,
    default_policy,
    get_latest_coverage,
    get_latest_opacity,
    get_latest_triage_score,
    list_score_contributions,
)

logger = get_logger(__name__)

router = APIRouter(
    prefix="/scoring",
    tags=["scoring"],
    responses=ERROR_RESPONSES,
)


# ── The response models ────────────────────────────────────────────────────


class ScoreContributionResponse(BaseModel):
    """One grouped finding's contribution, and everything that decided it."""

    model_config = ConfigDict(from_attributes=True)

    contribution_id: str
    group_id: str | None = None
    issue_key: str
    rule_id: str
    category: str
    engines: list[str]
    supporting_finding_ids: list[str]
    contribution_count: int

    severity: str
    severity_source: str
    evidence_strength: str
    evidence_strength_source: str
    classification: str
    classification_source: str
    confidence: float | None = None
    confidence_source: str
    confidence_was_fallback: bool

    severity_weight: float
    strength_factor: float
    confidence_factor: float
    classification_factor: float
    corroboration_factor: float
    corroboration_source: str
    suppression_factor: float
    suppression_source: str

    raw_amount: float
    applied_cap: float | None = None
    amount: float
    state: str
    exclusion_reason: str | None = None
    explanation: str
    evidence_references: list[str]
    native_scores: list[dict[str, Any]]


class TriageScoreResponse(BaseModel):
    """The triage priority and the identity of the policy that gave it meaning."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    analysis_run_id: UUID
    artifact_id: UUID
    policy_name: str
    policy_version: str
    policy_digest: str
    policy_schema_version: str
    service_version: str
    evidence_schema_version: str
    normalizer_version: str
    input_digest: str
    score: float
    band: str
    band_meaning: str
    interpretation: str
    limitations: str
    contribution_count: int
    included_count: int
    capped_count: int
    suppressed_count: int
    not_scored_count: int
    truncated_group_count: int
    applied_fallbacks: list[str]
    warnings: list[str]
    created_at: str
    created_by: str


class OpacityResponse(BaseModel):
    """The analysis opacity, with its two components kept apart."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    analysis_run_id: UUID
    artifact_id: UUID
    opacity_schema_version: str
    input_digest: str
    score: float
    concealment_score: float
    limit_score: float
    dimension_scores: dict[str, float]
    state: str
    signals: list[dict[str, Any]]
    contributing_finding_ids: list[str]
    contributing_engine_run_ids: list[str]
    interpretation: str
    limitations: str
    warnings: list[str]
    created_at: str
    created_by: str


class CoverageModuleResponse(BaseModel):
    """One row of the coverage matrix."""

    module: str
    state: str
    outcome: str
    engine_version: str | None = None
    ruleset_version: str | None = None
    config_digest: str | None = None
    coverage: dict[str, float]
    errors: list[str]
    skipped_reasons: list[str]
    findings_count: int
    duration_ms: int | None = None
    engine_run_id: str | None = None
    explanation: str


class CoverageResponse(BaseModel):
    """The coverage matrix of one analysis run."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    analysis_run_id: UUID
    artifact_id: UUID
    coverage_schema_version: str
    input_digest: str
    modules: list[CoverageModuleResponse]
    intended_module_count: int
    succeeded_count: int
    partial_count: int
    failed_count: int
    skipped_count: int
    not_applicable_count: int
    not_started_count: int
    completed_module_percent: float
    covered_regions: dict[str, float]
    gaps: list[dict[str, Any]]
    not_integrated_engines: list[str]
    state: str
    interpretation: str
    limitations: str
    warnings: list[str]
    created_at: str
    created_by: str


class AnalysisSurfaceResponse(BaseModel):
    """The three outputs of this phase, side by side and separately named.

    A client that renders this response shows an analyst three numbers.
    The three are not comparable with each other and are not summed: the
    score ranks evidence, the opacity measures what could not be seen, and
    the coverage measures what was inspected.
    """

    case_id: UUID
    #: The triage priority, when one has been computed for this case.
    triage_score: TriageScoreResponse | None = None
    #: The analysis opacity, when one has been computed for this case.
    opacity: OpacityResponse | None = None
    #: The analysis coverage, when one has been computed for this case.
    coverage: CoverageResponse | None = None
    #: The version of the API payload itself.
    payload_version: str = "1.0"


class ComputeSurfaceRequest(BaseModel):
    """The request to compute the analysis surface of one analysis run."""

    model_config = ConfigDict(extra="forbid")

    analysis_run_id: UUID


# ── Helpers ────────────────────────────────────────────────────────────────


def _score_response(row: Any) -> TriageScoreResponse:
    return TriageScoreResponse(
        id=row.id,
        case_id=row.case_id,
        analysis_run_id=row.analysis_run_id,
        artifact_id=row.artifact_id,
        policy_name=row.policy_name,
        policy_version=row.policy_version,
        policy_digest=row.policy_digest,
        policy_schema_version=row.policy_schema_version,
        service_version=row.service_version,
        evidence_schema_version=row.evidence_schema_version,
        normalizer_version=row.normalizer_version,
        input_digest=row.input_digest,
        score=row.score,
        band=row.band,
        band_meaning=row.band_meaning,
        interpretation=row.interpretation,
        limitations=row.limitations,
        contribution_count=row.contribution_count,
        included_count=row.included_count,
        capped_count=row.capped_count,
        suppressed_count=row.suppressed_count,
        not_scored_count=row.not_scored_count,
        truncated_group_count=row.truncated_group_count,
        applied_fallbacks=list(row.applied_fallbacks or []),
        warnings=list(row.warnings or []),
        created_at=row.created_at.isoformat() if row.created_at else "",
        created_by=row.created_by,
    )


def _opacity_response(row: Any) -> OpacityResponse:
    return OpacityResponse(
        id=row.id,
        case_id=row.case_id,
        analysis_run_id=row.analysis_run_id,
        artifact_id=row.artifact_id,
        opacity_schema_version=row.opacity_schema_version,
        input_digest=row.input_digest,
        score=row.score,
        concealment_score=row.concealment_score,
        limit_score=row.limit_score,
        dimension_scores=dict(row.dimension_scores or {}),
        state=row.state,
        signals=list(row.signals or []),
        contributing_finding_ids=list(row.contributing_finding_ids or []),
        contributing_engine_run_ids=list(row.contributing_engine_run_ids or []),
        interpretation=row.interpretation,
        limitations=row.limitations,
        warnings=list(row.warnings or []),
        created_at=row.created_at.isoformat() if row.created_at else "",
        created_by=row.created_by,
    )


def _coverage_response(row: Any) -> CoverageResponse:
    return CoverageResponse(
        id=row.id,
        case_id=row.case_id,
        analysis_run_id=row.analysis_run_id,
        artifact_id=row.artifact_id,
        coverage_schema_version=row.coverage_schema_version,
        input_digest=row.input_digest,
        modules=[CoverageModuleResponse(**module) for module in (row.modules or [])],
        intended_module_count=row.intended_module_count,
        succeeded_count=row.succeeded_count,
        partial_count=row.partial_count,
        failed_count=row.failed_count,
        skipped_count=row.skipped_count,
        not_applicable_count=row.not_applicable_count,
        not_started_count=row.not_started_count,
        completed_module_percent=row.completed_module_percent,
        covered_regions=dict(row.covered_regions or {}),
        gaps=list(row.gaps or []),
        not_integrated_engines=list(row.not_integrated_engines or []),
        state=row.state,
        interpretation=row.interpretation,
        limitations=row.limitations,
        warnings=list(row.warnings or []),
        created_at=row.created_at.isoformat() if row.created_at else "",
        created_by=row.created_by,
    )


# ── The routes ─────────────────────────────────────────────────────────────


@router.get(
    "/cases/{case_id}",
    response_model=AnalysisSurfaceResponse,
    responses={404: {"description": "Case not found"}},
)
async def get_analysis_surface(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> AnalysisSurfaceResponse:
    """The latest triage priority, opacity and coverage of a case.

    A case whose analysis surface has never been computed has none of the
    three. That is reported as three empty values rather than as three
    zeroes, because "not computed" and "computed as zero" are different
    statements and a client must be able to tell them apart.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    score = await get_latest_triage_score(db, case_id=case_id)
    opacity = await get_latest_opacity(db, case_id=case_id)
    coverage = await get_latest_coverage(db, case_id=case_id)
    return AnalysisSurfaceResponse(
        case_id=case_id,
        triage_score=_score_response(score) if score is not None else None,
        opacity=_opacity_response(opacity) if opacity is not None else None,
        coverage=_coverage_response(coverage) if coverage is not None else None,
    )


@router.post(
    "/cases/{case_id}/compute",
    response_model=AnalysisSurfaceResponse,
    responses={
        404: {"description": "Case or analysis run not found"},
        409: {"description": "The analysis surface could not be produced"},
    },
)
async def compute_surface(
    case_id: UUID,
    request: ComputeSurfaceRequest,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> AnalysisSurfaceResponse:
    """Compute the analysis surface of one analysis run and store it.

    The computation is idempotent: the same run under the same policy
    returns the stored result rather than writing a second one. A changed
    policy writes a new result beside the old one, and the old one is
    never rewritten.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    run = await db.get(AnalysisRun, request.analysis_run_id)
    if run is None or run.case_id != case_id:
        # Reported as "not found" so the response does not confirm that the
        # id exists in another case.
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Analysis run not found in this case")

    try:
        score, opacity, coverage = await compute_analysis_surface(
            db,
            analysis_run_id=run.id,
            policy=default_policy(),
            created_by=principal.user_id,
        )
    except (ResourceNotFoundError, ServiceError) as exc:
        await db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    return AnalysisSurfaceResponse(
        case_id=case_id,
        triage_score=_score_response(score),
        opacity=_opacity_response(opacity),
        coverage=_coverage_response(coverage),
    )


class ScoreContributionListResponse(BaseModel):
    """A page of contributions, with the total and whether it is the whole."""

    total: int
    limit: int
    offset: int
    #: True when the page does not hold every contribution of the score.
    truncated: bool
    items: list[ScoreContributionResponse]


@router.get(
    "/cases/{case_id}/scores/{triage_score_id}/contributions",
    response_model=ScoreContributionListResponse,
    responses={404: {"description": "Case or score not found"}},
)
async def list_contributions(
    case_id: UUID,
    triage_score_id: UUID,
    principal: CurrentPrincipal,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> ScoreContributionListResponse:
    """The contributions of one stored score, with their explanations.

    This is the exit-gate requirement "every contribution traces to
    evidence, rule, version and configuration": each contribution names the
    rule it came from, the findings that support it, the weights and
    factors that decided it and the raw reports it traces to.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    from droidtrace.db.models import TriageScore

    score = await db.get(TriageScore, triage_score_id)
    if score is None or score.case_id != case_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Score not found in this case")

    rows = await list_score_contributions(db, triage_score_id=triage_score_id)
    page = [
        ScoreContributionResponse(
            contribution_id=row.contribution_id,
            group_id=row.group_id,
            issue_key=row.issue_key,
            rule_id=row.rule_id,
            category=row.category,
            engines=list(row.engines or []),
            supporting_finding_ids=list(row.supporting_finding_ids or []),
            contribution_count=row.contribution_count,
            severity=row.severity,
            severity_source=row.severity_source,
            evidence_strength=row.evidence_strength,
            evidence_strength_source=row.evidence_strength_source,
            classification=row.classification,
            classification_source=row.classification_source,
            confidence=row.confidence,
            confidence_source=row.confidence_source,
            confidence_was_fallback=row.confidence_was_fallback,
            severity_weight=row.severity_weight,
            strength_factor=row.strength_factor,
            confidence_factor=row.confidence_factor,
            classification_factor=row.classification_factor,
            corroboration_factor=row.corroboration_factor,
            corroboration_source=row.corroboration_source,
            suppression_factor=row.suppression_factor,
            suppression_source=row.suppression_source,
            raw_amount=row.raw_amount,
            applied_cap=row.applied_cap,
            amount=row.amount,
            state=row.state,
            exclusion_reason=row.exclusion_reason,
            explanation=row.explanation,
            evidence_references=list(row.evidence_references or []),
            native_scores=list(row.native_scores or []),
        )
        for row in rows[offset : offset + limit]
    ]
    return ScoreContributionListResponse(
        total=len(rows),
        limit=limit,
        offset=offset,
        truncated=offset + limit < len(rows),
        items=page,
    )


__all__ = [
    "AnalysisSurfaceResponse",
    "ComputeSurfaceRequest",
    "CoverageModuleResponse",
    "CoverageResponse",
    "OpacityResponse",
    "ScoreContributionListResponse",
    "ScoreContributionResponse",
    "TriageScoreResponse",
    "router",
]
