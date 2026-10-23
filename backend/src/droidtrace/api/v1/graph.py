"""The evidence graph API (Phase 09 Slice F).

The graph is read from persisted records: a caller asks for the graph of an
authorized case and receives nodes and edges whose evidence resolves back to
the findings and artifacts that produced them.

Conventions this router follows, from the existing API:

* ``APIRouter`` with its own prefix, registered in ``main.py`` under
  ``/api/v1``,
* whole-list and detail routes with a ``{ total, limit, offset, items }``
  envelope for paginated results,
* ``HTTPException`` in the route and service-level ``ServiceError`` in the
  service, both rendering ``{"detail": ...}``,
* ``CurrentPrincipal`` for the actor, and the ``_audit`` helper for the audit
  trail.

Authorization: every route is scoped to one case. A caller cannot read or
build a graph that crosses a case boundary, and there is no route here that
lists records from more than one case.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.api.errors import ERROR_RESPONSES
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AnalysisRun,
    Artifact,
    AuditAction,
    AuditEvent,
    EngineRun,
)
from droidtrace.db.session import get_db
from droidtrace.services.authorization import (
    CurrentPrincipal,
    require_object_access,
)
from droidtrace.services.errors import (
    OperationConflictError,
    ResourceNotFoundError,
    ServiceError,
)
from droidtrace.services.graph_service import (
    GRAPH_NORMALIZER_VERSION,
    GRAPH_SCHEMA_VERSION,
    build_and_store_case_graph,
    latest_snapshot,
    list_graph_edges,
    list_graph_nodes,
    load_case_findings,
)
from droidtrace.services.rate_limit import ExpensiveRateLimit
from droidtrace.services.timeline_service import (
    TIMELINE_SCHEMA_VERSION,
    build_timeline_from_findings,
    correlate_static_and_runtime,
)

logger = get_logger(__name__)

router = APIRouter(
    prefix="/graph",
    tags=["graph"],
    responses=ERROR_RESPONSES,
)

#: The number of nodes and edges the build route returns in one response.
BUILD_PAGE_LIMIT = 200


#: The response of a graph-node or graph-edge route.
class GraphNodeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    node_type: str
    label: str
    artifact_id: UUID | None = None
    analysis_run_id: UUID | None = None
    engine_run_id: UUID | None = None
    finding_id: str | None = None
    indicator_type: str | None = None
    indicator_digest: str | None = None
    #: The identity the normalization kept: the original value, the canonical
    #: value, the normalization method and the normalizer's version.
    attributes: dict[str, Any] = Field(default_factory=dict)
    #: Where the indicator was observed. Every entry names a record that
    #: exists: a finding, an engine run, an artifact and the evidence item
    #: the value was read from.
    evidence: list[dict[str, Any]] = Field(default_factory=list)


class GraphEdgeResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    edge_type: str
    relationship_class: str
    match_method: str
    normalizer_version: str
    source_node_key: str
    target_node_key: str
    supporting_finding_ids: list[str]
    supporting_artifact_sha256: list[str]
    policy_id: str | None = None
    policy_rationale: str | None = None
    caveats: list[str]


class GraphNodeListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[GraphNodeResponse]


class GraphEdgeListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[GraphEdgeResponse]


class GraphSnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    case_id: UUID
    graph_schema_version: str
    indicator_normalizer_version: str
    policy_digest: str
    input_digest: str
    node_count: int
    edge_count: int
    warnings: list[str]


class GraphResponse(BaseModel):
    """A graph snapshot: what it was built from, and what it contains."""

    #: ``None`` when the case has no snapshot. A graph that has not been
    #: built is not a graph with nothing in it, and the response says which
    #: of the two the reader is looking at.
    snapshot: GraphSnapshotResponse | None
    nodes: GraphNodeListResponse
    edges: GraphEdgeListResponse
    #: The normalizer version the graph's indicators were produced under.
    normalizer_version: str = GRAPH_NORMALIZER_VERSION
    #: The schema version of the graph contract.
    schema_version: str = GRAPH_SCHEMA_VERSION


@router.get(
    "/cases/{case_id}",
    response_model=GraphResponse,
    responses={404: {"description": "Case not found"}},
)
async def get_case_graph(
    case_id: UUID,
    principal: CurrentPrincipal,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> GraphResponse:
    """The latest graph snapshot of a case, with its nodes and edges.

    A case whose graph has never been built has no snapshot: that is reported
    as an empty result rather than as a graph with nothing in it.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    snapshot = await latest_snapshot(db, case_id=case_id)
    if snapshot is None:
        return GraphResponse(
            snapshot=None,
            nodes=GraphNodeListResponse(total=0, limit=limit, offset=offset, items=[]),
            edges=GraphEdgeListResponse(total=0, limit=limit, offset=offset, items=[]),
        )

    nodes, node_total = await list_graph_nodes(db, case_id=case_id, limit=limit, offset=offset)
    edges, edge_total = await list_graph_edges(db, case_id=case_id, limit=limit, offset=offset)
    return GraphResponse(
        snapshot=GraphSnapshotResponse.model_validate(snapshot),
        nodes=GraphNodeListResponse(
            total=node_total,
            limit=limit,
            offset=offset,
            items=[GraphNodeResponse.model_validate(node) for node in nodes],
        ),
        edges=GraphEdgeListResponse(
            total=edge_total,
            limit=limit,
            offset=offset,
            items=[GraphEdgeResponse.model_validate(edge) for edge in edges],
        ),
    )


@router.get(
    "/cases/{case_id}/nodes",
    response_model=GraphNodeListResponse,
    responses={404: {"description": "Case not found"}},
)
async def list_nodes(
    case_id: UUID,
    principal: CurrentPrincipal,
    node_type: str | None = Query(default=None, description="Restrict to one node type"),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> GraphNodeListResponse:
    """The nodes of a case's graph, filtered and paginated."""
    await require_object_access(db, case_id=case_id, principal=principal)
    nodes, total = await list_graph_nodes(
        db, case_id=case_id, node_type=node_type, limit=limit, offset=offset
    )
    return GraphNodeListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[GraphNodeResponse.model_validate(node) for node in nodes],
    )


@router.get(
    "/cases/{case_id}/edges",
    response_model=GraphEdgeListResponse,
    responses={404: {"description": "Case not found"}},
)
async def list_edges(
    case_id: UUID,
    principal: CurrentPrincipal,
    edge_type: str | None = Query(default=None, description="Restrict to one edge type"),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> GraphEdgeListResponse:
    """The edges of a case's graph, filtered and paginated.

    Every edge carries the findings and artifact digests it is supported by,
    so an edge can always be resolved to its source evidence.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    edges, total = await list_graph_edges(
        db, case_id=case_id, edge_type=edge_type, limit=limit, offset=offset
    )
    return GraphEdgeListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[GraphEdgeResponse.model_validate(edge) for edge in edges],
    )


class EdgeEvidenceResponse(BaseModel):
    """The evidence behind one edge, and where the values came from."""

    edge: GraphEdgeResponse
    #: The nodes the edge relates, with the identity the normalization kept:
    #: the original value, the canonical value and the normalization method.
    source_node: GraphNodeResponse | None = None
    target_node: GraphNodeResponse | None = None
    #: Where each of the edge's indicators was observed: the finding, the
    #: engine run, the artifact and the evidence item the value was read
    #: from. Every entry names a record that really exists.
    observations: list[dict[str, Any]] = Field(default_factory=list)


@router.get(
    "/edges/{edge_id}/evidence",
    response_model=EdgeEvidenceResponse,
    responses={404: {"description": "Edge not found"}},
)
async def get_edge_evidence(
    edge_id: UUID,
    principal: CurrentPrincipal,
    case_id: UUID = Query(..., description="Case the edge must belong to"),
    db: AsyncSession = Depends(get_db),
) -> EdgeEvidenceResponse:
    """The evidence that backs one edge.

    This is the exit-gate requirement "every edge opens its supporting
    evidence": the response carries the edge's supporting finding ids and
    artifact digests, the nodes it relates with the original values their
    normalization kept, and the sites the values were observed at. Every one
    of them resolves to a record the analysis really stored.

    The caller must name the case the edge is expected to live in. An edge id
    alone is not a sufficient authority: the graph tables hold ids for every
    case in the deployment, so a lookup that trusted the id alone would let a
    caller read another case's evidence by guessing or leaking a uuid.
    """
    from droidtrace.db.models import GraphEdge as GraphEdgeRow

    await require_object_access(db, case_id=case_id, principal=principal)
    edge = await db.get(GraphEdgeRow, edge_id)
    if edge is None or edge.case_id != case_id:
        # A mismatch is reported as "not found" rather than "forbidden" so the
        # response does not confirm that the id exists in another case.
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Edge not found")

    nodes = await _nodes_of_snapshot(db, edge.snapshot_id)
    source = nodes.get(edge.source_node_key)
    target = nodes.get(edge.target_node_key)
    observations: list[dict[str, Any]] = []
    for node in (source, target):
        if node is not None:
            observations.extend(node.evidence or [])

    return EdgeEvidenceResponse(
        edge=GraphEdgeResponse.model_validate(edge),
        source_node=GraphNodeResponse.model_validate(source) if source else None,
        target_node=GraphNodeResponse.model_validate(target) if target else None,
        observations=observations,
    )


async def _nodes_of_snapshot(db: AsyncSession, snapshot_id: UUID) -> dict[str, Any]:
    """The nodes of a snapshot, keyed by their node key."""
    from sqlalchemy import select

    from droidtrace.db.models import GraphNode as GraphNodeRow

    result = await db.execute(select(GraphNodeRow).where(GraphNodeRow.snapshot_id == snapshot_id))
    return {node.node_key: node for node in result.scalars().all()}


@router.post(
    "/cases/{case_id}/build",
    response_model=GraphResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        404: {"description": "Case not found"},
        409: {"description": "The graph could not be produced"},
    },
)
async def build_graph(
    case_id: UUID,
    principal: CurrentPrincipal,
    _limit: ExpensiveRateLimit,
    db: AsyncSession = Depends(get_db),
) -> GraphResponse:
    """Build (or refresh) the graph of a case from its persisted findings.

    The build is a read of the analysis records and a write of a derived
    snapshot: it never modifies a finding, an artifact or a raw report. A
    rebuild over the same inputs refreshes the same snapshot; a rebuild under a
    changed normalizer or policy writes a new one.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    try:
        snapshot, built = await build_and_store_case_graph(
            db, case_id=case_id, created_by=principal.user_id
        )
        db.add(
            AuditEvent(
                case_id=case_id,
                action=AuditAction.GRAPH_GENERATE,
                actor=principal.user_id,
                details={
                    "snapshot_id": str(snapshot.id),
                    "node_count": snapshot.node_count,
                    "edge_count": snapshot.edge_count,
                    "graph_schema_version": GRAPH_SCHEMA_VERSION,
                    "indicator_normalizer_version": GRAPH_NORMALIZER_VERSION,
                    "warnings": snapshot.warnings,
                },
            )
        )
        await db.commit()
    except (OperationConflictError, ResourceNotFoundError, ServiceError) as exc:
        await db.rollback()
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    # The build route answers with the first page of the graph it wrote. The
    # page envelope reports the limit that was actually applied, so a reader
    # can tell that a graph larger than one page exists.
    limit = BUILD_PAGE_LIMIT
    nodes, node_total = await list_graph_nodes(db, case_id=case_id, limit=limit)
    edges, edge_total = await list_graph_edges(db, case_id=case_id, limit=limit)
    return GraphResponse(
        snapshot=GraphSnapshotResponse.model_validate(snapshot),
        nodes=GraphNodeListResponse(
            total=node_total,
            limit=limit,
            offset=0,
            items=[GraphNodeResponse.model_validate(node) for node in nodes],
        ),
        edges=GraphEdgeListResponse(
            total=edge_total,
            limit=limit,
            offset=0,
            items=[GraphEdgeResponse.model_validate(edge) for edge in edges],
        ),
    )


# ──────────────────────────────────────────────────────────────────────
# The timeline and correlation routes
# ──────────────────────────────────────────────────────────────────────


class TimelineEntryResponse(BaseModel):
    entry_id: str
    event_id: str | None
    event_type: str
    sequence_number: int | None
    timestamp: str | None
    timestamp_basis: str
    time_quality: str
    monotonic_elapsed_seconds: float | None
    origin: str
    classification: str
    package_name: str | None = None
    source_artifact_id: UUID | None = None
    source_artifact_sha256: str | None = None
    limitations: list[str]


class TimelineResponse(BaseModel):
    schema_version: str = TIMELINE_SCHEMA_VERSION
    entries: list[TimelineEntryResponse]
    ordering_rule: str
    limitations: list[str]
    coverage: dict[str, object]


@router.get(
    "/cases/{case_id}/timeline",
    response_model=TimelineResponse,
    responses={404: {"description": "Case not found"}},
)
async def get_case_timeline(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> TimelineResponse:
    """The evidence timeline of a case.

    Every entry says what its ordering is based on and what it could not tell
    us. A case with no recorded trace reports the absence as a limitation
    rather than as an empty timeline with no explanation.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    findings = await load_case_findings(db, case_id)
    runs = await _load_case_engine_runs(db, case_id)
    artifact = await _case_primary_artifact(db, case_id)
    if artifact is None:
        return TimelineResponse(
            entries=[],
            ordering_rule="",
            limitations=["the case has no artifact"],
            coverage={"runtime_events": 0, "has_trace": False},
        )

    timeline = build_timeline_from_findings(findings=findings, engine_runs=runs, artifact=artifact)
    return TimelineResponse(
        entries=[
            TimelineEntryResponse(
                entry_id=entry.entry_id,
                event_id=entry.event_id,
                event_type=entry.event_type,
                sequence_number=entry.sequence_number,
                timestamp=entry.timestamp,
                timestamp_basis=entry.timestamp_basis.value,
                time_quality=entry.time_quality.value,
                monotonic_elapsed_seconds=entry.monotonic_elapsed_seconds,
                origin=entry.origin.value,
                classification=entry.classification,
                package_name=entry.package_name,
                source_artifact_id=entry.source_artifact_id,
                source_artifact_sha256=entry.source_artifact_sha256,
                limitations=list(entry.limitations),
            )
            for entry in timeline.entries
        ],
        ordering_rule=timeline.ordering_rule,
        limitations=timeline.limitations,
        coverage=timeline.coverage,
    )


class CorrelationResponse(BaseModel):
    correlation_type: str
    canonical_value: str
    indicator_type: str
    relationship_class: str
    caveats: list[str]
    left: dict[str, object]
    right: dict[str, object]


@router.get(
    "/cases/{case_id}/correlations",
    response_model=list[CorrelationResponse],
    responses={404: {"description": "Case not found"}},
)
async def get_case_correlations(
    case_id: UUID,
    principal: CurrentPrincipal,
    db: AsyncSession = Depends(get_db),
) -> list[CorrelationResponse]:
    """The cross-source correlations of a case.

    A correlation is an assertion that two evidence records agree on one
    canonical value. It is never an assertion of causation, and every response
    says so.
    """
    await require_object_access(db, case_id=case_id, principal=principal)
    findings = await load_case_findings(db, case_id)
    static = [finding for finding in findings if finding.engine != "dynamic-trace"]
    runtime = [finding for finding in findings if finding.engine == "dynamic-trace"]

    correlations = correlate_static_and_runtime(static_findings=static, runtime_findings=runtime)
    return [
        CorrelationResponse(
            correlation_type=item.correlation_type,
            canonical_value=item.canonical_value,
            indicator_type=item.indicator_type,
            relationship_class=item.relationship_class,
            caveats=list(item.caveats),
            left={
                "finding_id": item.left.finding_id,
                "rule_id": item.left.rule_id,
                "engine": item.left.engine,
                "origin": item.left.origin,
                "evidence_identifier": item.left.evidence_identifier,
            },
            right={
                "finding_id": item.right.finding_id,
                "rule_id": item.right.rule_id,
                "engine": item.right.engine,
                "origin": item.right.origin,
                "evidence_identifier": item.right.evidence_identifier,
            },
        )
        for item in correlations
    ]


async def _load_case_engine_runs(db: AsyncSession, case_id: UUID) -> list[EngineRun]:
    """Every engine run of a case, in a deterministic order."""
    from sqlalchemy import select

    result = await db.execute(
        select(EngineRun)
        .join(AnalysisRun, EngineRun.analysis_run_id == AnalysisRun.id)
        .where(AnalysisRun.case_id == case_id)
        .order_by(EngineRun.engine, EngineRun.id)
    )
    return list(result.scalars().all())


async def _case_primary_artifact(db: AsyncSession, case_id: UUID) -> Artifact | None:
    """The case's first artifact by digest and id, both stable columns."""
    from sqlalchemy import select

    result = await db.execute(
        select(Artifact)
        .where(Artifact.case_id == case_id)
        .order_by(Artifact.sha256, Artifact.id)
        .limit(1)
    )
    return result.scalars().first()


__all__ = [
    "CorrelationResponse",
    "GraphEdgeListResponse",
    "GraphEdgeResponse",
    "GraphNodeListResponse",
    "GraphNodeResponse",
    "GraphResponse",
    "GraphSnapshotResponse",
    "TimelineEntryResponse",
    "TimelineResponse",
]
