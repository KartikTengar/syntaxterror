"""The JSON report service (Phase 13, Slice B).

Assembles a versioned, digest-addressed report from saved, authorized
evidence. A report is a *view* of persisted records: it never re-runs an
engine, never rewrites a finding, and never copies a finding's payload into
a new table. Everything it reports was already stored by the analysis that
produced it.

Every report is stored as a row: regenerating over the same snapshot writes
a new row with the same digest, and a changed report writes a new row with
a new digest. Nothing is ever overwritten.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AnalysisRun,
    Artifact,
    AuditAction,
    AuditEvent,
    Case,
    EngineRun,
    Finding,
    ReportRecord,
    TriageScore,
)
from droidtrace.db.models import (
    CoverageResult as CoverageResultRow,
)
from droidtrace.db.models import (
    OpacityResult as OpacityResultRow,
)
from droidtrace.services.authorization import (
    Action,
    CurrentPrincipal,
    require_object_access,
)
from droidtrace.services.errors import ResourceNotFoundError, ServiceError
from droidtrace.services.graph_service import (
    latest_snapshot,
    list_graph_edges,
    list_graph_nodes,
)
from droidtrace.services.report_schema import (
    Report,
    ReportArtifact,
    ReportCase,
    ReportCoverage,
    ReportCoverageModule,
    ReportEngineRun,
    ReportFinding,
    ReportFindingEvidence,
    ReportGraph,
    ReportGraphEdge,
    ReportGraphNode,
    ReportOpacity,
    ReportOpacitySignal,
    ReportTimeline,
    ReportTimelineEntry,
    ReportTriageContribution,
    ReportTriageScore,
    report_digest,
    report_payload,
)
from droidtrace.services.scoring_service import (
    get_latest_coverage,
    get_latest_opacity,
    list_score_contributions,
)
from droidtrace.services.timeline_service import (
    TIMELINE_SCHEMA_VERSION,
    build_timeline_from_findings,
)

logger = get_logger(__name__)


class ReportIntegrityError(ServiceError):
    """A saved report's payload does not match its recorded digest.

    This is a failure, never a silent rebuild: rebuilding would present
    current evidence under the identity of an older conclusion.
    """

    status_code = 500


#: The newest timeline/build a report may read. Bounded so a large case
#: cannot inflate a report without bound.
MAX_FINDINGS_IN_REPORT = 5000
MAX_NODES_IN_REPORT = 2000
MAX_EDGES_IN_REPORT = 2000


# ── Loading ────────────────────────────────────────────────────────────


async def _case_or_404(db: AsyncSession, case_id: UUID) -> Case:
    case = await db.get(Case, case_id)
    if case is None or case.deleted_at is not None:
        raise ResourceNotFoundError("Case not found")
    return case


async def _primary_artifact(db: AsyncSession, case_id: UUID) -> Artifact | None:
    """The case's first artifact by digest and id, both stable columns."""
    result = await db.execute(
        select(Artifact)
        .where(Artifact.case_id == case_id)
        .order_by(Artifact.sha256, Artifact.id)
        .limit(1)
    )
    return result.scalars().first()


async def _engine_runs_of_run(db: AsyncSession, analysis_run_id: UUID) -> list[EngineRun]:
    result = await db.execute(
        select(EngineRun)
        .where(EngineRun.analysis_run_id == analysis_run_id)
        .order_by(EngineRun.engine, EngineRun.id)
    )
    return list(result.scalars().all())


async def _findings_of_run(db: AsyncSession, analysis_run_id: UUID) -> list[Finding]:
    result = await db.execute(
        select(Finding)
        .where(Finding.analysis_run_id == analysis_run_id)
        .order_by(Finding.finding_id, Finding.engine, Finding.id)
        .limit(MAX_FINDINGS_IN_REPORT)
    )
    return list(result.scalars().all())


async def _triage_for_run(db: AsyncSession, analysis_run_id: UUID) -> TriageScore | None:
    result = await db.execute(
        select(TriageScore)
        .where(TriageScore.analysis_run_id == analysis_run_id)
        .order_by(TriageScore.created_at.desc(), TriageScore.id.desc())
        .limit(1)
    )
    return result.scalars().first()


# ── Conversion: persistence -> report schema ───────────────────────────


def _case_to_report(case: Case) -> ReportCase:
    return ReportCase(
        case_id=str(case.id),
        name=case.name,
        created_at=case.created_at.isoformat() if case.created_at else "",
        created_by=case.created_by,
        retention_policy=case.retention_policy,
        legal_hold=bool(case.legal_hold),
    )


def _artifact_to_report(artifact: Artifact) -> ReportArtifact:
    return ReportArtifact(
        artifact_id=str(artifact.id),
        object_id=artifact.object_id,
        original_filename=artifact.original_filename,
        sha256=artifact.sha256,
        size_bytes=artifact.size_bytes,
        mime_type=artifact.mime_type,
        source=artifact.source.value,
        status=artifact.status.value,
        acquired_at=artifact.acquired_at.isoformat() if artifact.acquired_at else "",
        acquired_by=artifact.acquired_by,
        parent_object_id=artifact.parent_object_id,
        transform=artifact.transform,
    )


def _engine_run_to_report(run: EngineRun) -> ReportEngineRun:
    return ReportEngineRun(
        engine=run.engine,
        engine_version=run.engine_version,
        ruleset_version=run.ruleset_version,
        config_digest=run.config_digest,
        adapter_version=run.adapter_version,
        normalizer_version=run.normalizer_version,
        tool_version=run.tool_version,
        tool_digest=run.tool_digest,
        outcome=run.outcome.value,
        status=run.status.value,
        started_at=run.started_at.isoformat() if run.started_at else None,
        completed_at=run.completed_at.isoformat() if run.completed_at else None,
        duration_ms=None,
        reason=None,
        errors=list(run.errors or []),
        skipped_reasons=list(run.skipped_reasons or []),
        raw_output_object_id=run.raw_output_object_id,
        raw_output_sha256=run.raw_output_sha256,
        raw_output_format=run.raw_output_format,
        raw_output_size_bytes=run.raw_output_size_bytes,
        findings_count=len(run.findings_summary or []),
        coverage=dict(run.coverage or {}),
    )


def _evidence_location_text(location: Any) -> str | None:
    """Render a stored source location as the report's stable string.

    The evidence contract stores the location as a structured object (type,
    path, element, ...), while the report contract publishes a short string.
    Returning the object unchanged made report generation fail validation as
    soon as an engine recorded a location, so the structure is reduced here
    without dropping any of the place information.
    """
    if location is None:
        return None
    if isinstance(location, str):
        return location
    if hasattr(location, "model_dump"):
        location = location.model_dump()
    if not isinstance(location, dict):
        return str(location)
    if location.get("unavailable_reason") and not any(
        location.get(key)
        for key in ("path", "archive_member", "class_name", "symbol", "element", "attribute")
    ):
        return None
    segments: list[str] = []
    place = (
        location.get("path")
        or location.get("archive_member")
        or location.get("class_name")
        or location.get("symbol")
    )
    if place:
        segments.append(str(place))
    if location.get("element"):
        segments.append(f"<{location['element']}>")
    if location.get("attribute"):
        segments.append(f"@{location['attribute']}")
    if location.get("method_name"):
        segments.append(f".{location['method_name']}")
    if location.get("offset") is not None:
        segments.append(f"offset {location['offset']}")
    if location.get("line") is not None:
        segments.append(f"line {location['line']}")
    if location.get("index") is not None:
        segments.append(f"index {location['index']}")
    if not segments:
        return None
    location_type = location.get("type")
    prefix = f"{location_type}: " if location_type else ""
    return prefix + " ".join(segments)


def _evidence_ref_to_report(item: dict[str, Any]) -> ReportFindingEvidence:
    return ReportFindingEvidence(
        type=str(item.get("type", "")),
        identifier=str(item.get("identifier", "")),
        location=_evidence_location_text(item.get("location")),
        description=item.get("description"),
        raw_output_object_id=item.get("raw_output_object_id"),
        raw_output_sha256=item.get("raw_output_sha256"),
        data=item.get("data") or {},
    )


def _finding_to_report(finding: Finding) -> ReportFinding:
    return ReportFinding(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        title=finding.title,
        category=finding.category,
        severity=finding.severity,
        evidence_strength=finding.evidence_strength,
        evidence_classification=finding.evidence_classification,
        confidence=finding.confidence,
        engine=finding.engine,
        engine_version=finding.engine_version,
        rule_version=finding.rule_version,
        rule_title=finding.rule_title,
        description=finding.description,
        remediation=finding.remediation,
        source_artifact_sha256=finding.source_artifact_sha256,
        source_location=finding.source_location,
        evidence=[_evidence_ref_to_report(item) for item in (finding.evidence or [])],
        observed_at=finding.observed_at.isoformat() if finding.observed_at else "",
        provenance=dict(finding.provenance or {}),
        tags=list(finding.tags or []),
        mitre_attack=list(finding.mitre_attack or []),
        triage_status=finding.triage_status,
        raw_output_object_id=finding.raw_output_object_id,
        raw_output_sha256=finding.raw_output_sha256,
    )


def _coverage_to_report(
    row: CoverageResultRow | None,
) -> ReportCoverage | None:
    if row is None:
        return None
    return ReportCoverage(
        schema_version=row.coverage_schema_version,
        intended_module_count=row.intended_module_count,
        succeeded_count=row.succeeded_count,
        partial_count=row.partial_count,
        failed_count=row.failed_count,
        skipped_count=row.skipped_count,
        not_applicable_count=row.not_applicable_count,
        not_started_count=row.not_started_count,
        completed_module_percent=row.completed_module_percent,
        modules=[
            ReportCoverageModule(
                module=str(module.get("module", "")),
                state=str(module.get("state", "")),
                outcome=str(module.get("outcome", "")),
                explanation=str(module.get("explanation", "")),
                engine_version=module.get("engine_version"),
                ruleset_version=module.get("ruleset_version"),
                config_digest=module.get("config_digest"),
                coverage=dict(module.get("coverage") or {}),
                errors=list(module.get("errors") or []),
                skipped_reasons=list(module.get("skipped_reasons") or []),
                findings_count=int(module.get("findings_count") or 0),
                duration_ms=module.get("duration_ms"),
                engine_run_id=module.get("engine_run_id"),
            )
            for module in (row.modules or [])
        ],
        gaps=list(row.gaps or []),
        covered_regions=dict(row.covered_regions or {}),
        not_integrated_engines=list(row.not_integrated_engines or []),
        state=row.state,
        interpretation=row.interpretation,
        limitations=row.limitations,
        warnings=list(row.warnings or []),
    )


def _opacity_to_report(row: OpacityResultRow | None) -> ReportOpacity | None:
    if row is None:
        return None
    return ReportOpacity(
        schema_version=row.opacity_schema_version,
        score=row.score,
        concealment_score=row.concealment_score,
        limit_score=row.limit_score,
        dimension_scores=dict(row.dimension_scores or {}),
        state=row.state,
        signals=[
            ReportOpacitySignal(
                dimension=str(signal.get("dimension", "")),
                family=str(signal.get("family", "")),
                description=str(signal.get("description", "")),
                weight=float(signal.get("weight") or 0.0),
                source_finding_ids=list(signal.get("source_finding_ids") or []),
            )
            for signal in (row.signals or [])
        ],
        contributing_finding_ids=list(row.contributing_finding_ids or []),
        contributing_engine_run_ids=list(row.contributing_engine_run_ids or []),
        interpretation=row.interpretation,
        limitations=row.limitations,
        warnings=list(row.warnings or []),
    )


def _triage_to_report(
    row: TriageScore | None,
    contributions: list[Any] | None = None,
) -> ReportTriageScore | None:
    if row is None:
        return None
    return ReportTriageScore(
        schema_version=row.policy_schema_version,
        policy_name=row.policy_name,
        policy_version=row.policy_version,
        policy_digest=row.policy_digest,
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
        contributions=[
            ReportTriageContribution(
                contribution_id=c.contribution_id,
                group_id=c.group_id,
                issue_key=c.issue_key,
                rule_id=c.rule_id,
                category=c.category,
                engines=list(c.engines or []),
                supporting_finding_ids=list(c.supporting_finding_ids or []),
                severity=c.severity,
                evidence_strength=c.evidence_strength,
                classification=c.classification,
                confidence=c.confidence,
                raw_amount=c.raw_amount,
                amount=c.amount,
                state=c.state,
                exclusion_reason=c.exclusion_reason,
                explanation=c.explanation,
                evidence_references=list(c.evidence_references or []),
            )
            for c in (contributions or [])
        ],
    )


async def _graph_to_report_async(db: AsyncSession, case_id: UUID) -> ReportGraph | None:
    snapshot = await latest_snapshot(db, case_id=case_id)
    if snapshot is None:
        return None
    nodes, _node_total = await list_graph_nodes(
        db, case_id=case_id, limit=MAX_NODES_IN_REPORT, offset=0
    )
    edges, _edge_total = await list_graph_edges(
        db, case_id=case_id, limit=MAX_EDGES_IN_REPORT, offset=0
    )
    return ReportGraph(
        schema_version=snapshot.graph_schema_version,
        normalizer_version=snapshot.indicator_normalizer_version,
        node_count=snapshot.node_count,
        edge_count=snapshot.edge_count,
        nodes=[
            ReportGraphNode(
                node_key=node.node_key,
                node_type=node.node_type,
                label=node.label,
                artifact_id=str(node.artifact_id) if node.artifact_id else None,
                analysis_run_id=str(node.analysis_run_id) if node.analysis_run_id else None,
                engine_run_id=str(node.engine_run_id) if node.engine_run_id else None,
                finding_id=node.finding_id,
                indicator_type=node.indicator_type,
                indicator_digest=node.indicator_digest,
                attributes=dict(node.attributes or {}),
                evidence=list(node.evidence or []),
            )
            for node in nodes
        ],
        edges=[
            ReportGraphEdge(
                edge_key=edge.edge_key,
                edge_type=edge.edge_type,
                relationship_class=edge.relationship_class,
                match_method=edge.match_method,
                normalizer_version=edge.normalizer_version,
                source_node_key=edge.source_node_key,
                target_node_key=edge.target_node_key,
                supporting_finding_ids=list(edge.supporting_finding_ids or []),
                supporting_artifact_sha256=list(edge.supporting_artifact_sha256 or []),
                policy_id=edge.policy_id,
                policy_rationale=edge.policy_rationale,
                caveats=list(edge.caveats or []),
            )
            for edge in edges
        ],
        warnings=list(snapshot.warnings or []),
    )


async def _timeline_to_report(
    db: AsyncSession,
    case_id: UUID,
    findings: list[Finding],
    engine_runs: list[EngineRun],
    artifact: Artifact | None,
) -> ReportTimeline | None:
    if artifact is None:
        return ReportTimeline(
            schema_version=TIMELINE_SCHEMA_VERSION,
            ordering_rule="",
            limitations=["the case has no artifact"],
            coverage={"runtime_events": 0, "has_trace": False},
        )
    timeline = build_timeline_from_findings(
        findings=findings, engine_runs=engine_runs, artifact=artifact
    )
    return ReportTimeline(
        schema_version=timeline.schema_version,
        ordering_rule=timeline.ordering_rule,
        entries=[
            ReportTimelineEntry(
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
                source_artifact_id=str(entry.source_artifact_id)
                if entry.source_artifact_id
                else None,
                source_artifact_sha256=entry.source_artifact_sha256,
                limitations=list(entry.limitations),
            )
            for entry in timeline.entries
        ],
        limitations=list(timeline.limitations),
        coverage=dict(timeline.coverage),
    )


# ── The public service ────────────────────────────────────────────────


async def build_report(
    db: AsyncSession,
    *,
    case_id: UUID,
    analysis_run_id: UUID,
    principal: CurrentPrincipal,
    created_by: str,
) -> tuple[Report, ReportRecord]:
    """Build one versioned, digest-addressed report from saved evidence.

    The caller must name the case and the analysis run; the run must belong
    to the case. The report is authorized exactly as the case is: a caller
    who may not read the case receives nothing that confirms the run exists.
    """
    case = await _case_or_404(db, case_id)
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.READ)

    run = await db.get(AnalysisRun, analysis_run_id)
    if run is None or run.case_id != case_id:
        raise ResourceNotFoundError("Analysis run not found in this case")

    artifact = await _primary_artifact(db, case_id)
    engine_runs = await _engine_runs_of_run(db, run.id)
    findings = await _findings_of_run(db, run.id)

    triage_row = await _triage_for_run(db, run.id)
    contributions = (
        await list_score_contributions(db, triage_score_id=triage_row.id)
        if triage_row is not None
        else []
    )
    opacity_row = await get_latest_opacity(db, case_id=case_id)
    coverage_row = await get_latest_coverage(db, case_id=case_id)
    graph = await _graph_to_report_async(db, case_id)
    timeline = await _timeline_to_report(db, case_id, findings, engine_runs, artifact)

    created_at = datetime.now(UTC)
    report = Report(
        case=_case_to_report(case),
        analysis_run_id=str(run.id),
        artifact=(_artifact_to_report(artifact) if artifact is not None else _missing_artifact()),
        configuration_digest=run.config_digests.get("scoring_policy", "")
        or run.config_digests.get("coverage_schema", "")
        or "not_computed",
        engine_versions=dict(run.engine_versions or {}),
        ruleset_versions=dict(run.ruleset_versions or {}),
        config_digests=dict(run.config_digests or {}),
        engine_runs=[_engine_run_to_report(r) for r in engine_runs],
        findings=[_finding_to_report(f) for f in findings],
        triage_score=_triage_to_report(triage_row, contributions),
        opacity=_opacity_to_report(opacity_row),
        coverage=_coverage_to_report(coverage_row),
        graph=graph,
        comparison=None,
        timeline=timeline,
        created_at=created_at.isoformat(),
        created_by=created_by,
    )
    #: The model is frozen, so the digest is applied by copy. The digest
    #: function excludes the digest and generation metadata, so filling them
    #: in does not change the content digest.
    digest = report_digest(report)
    report = report.model_copy(update={"digest": digest})

    # A report over unchanged evidence is the same report. Returning the
    # existing row keeps the digest unique (content identity) and makes
    # regeneration idempotent, while changed evidence produces a new digest
    # and therefore a new row.
    existing_result = await db.execute(
        select(ReportRecord).where(ReportRecord.digest == digest).limit(1)
    )
    existing = existing_result.scalars().first()
    if existing is not None:
        if existing.case_id != case.id:
            raise ReportIntegrityError("Report content identity collision")
        logger.info(
            "report_regenerated",
            report_id=existing.report_id,
            case_id=str(case.id),
            analysis_run_id=str(run.id),
            digest=digest,
            actor=created_by,
        )
        return await _row_to_report(existing), existing

    row = ReportRecord(
        report_id=report.report_id,
        case_id=case.id,
        analysis_run_id=run.id,
        schema_version=report.schema_version,
        digest=report.digest,
        payload=report_payload(report),
        created_at=created_at,
        created_by=created_by,
    )
    db.add(row)
    db.add(
        AuditEvent(
            case_id=case.id,
            action=AuditAction.REPORT_GENERATE,
            actor=created_by,
            details={
                "report_id": report.report_id,
                "analysis_run_id": str(run.id),
                "artifact_sha256": artifact.sha256 if artifact else None,
                "schema_version": report.schema_version,
                "digest": report.digest,
                "finding_count": len(report.findings),
                "has_triage_score": report.triage_score is not None,
                "has_opacity": report.opacity is not None,
                "has_coverage": report.coverage is not None,
                "has_graph": report.graph is not None,
                "has_timeline": report.timeline is not None,
            },
        )
    )
    await db.commit()
    await db.refresh(row)
    logger.info(
        "report_generated",
        report_id=report.report_id,
        case_id=str(case.id),
        analysis_run_id=str(run.id),
        digest=report.digest,
        finding_count=len(report.findings),
        actor=created_by,
    )
    return report, row


async def get_report(
    db: AsyncSession, *, report_id: str, principal: CurrentPrincipal
) -> Report | None:
    """Retrieve one saved report, only when the caller may read its case."""
    result = await db.execute(select(ReportRecord).where(ReportRecord.report_id == report_id))
    row = result.scalars().first()
    if row is None:
        return None
    await require_object_access(db, case_id=row.case_id, principal=principal, action=Action.READ)
    return await _row_to_report(row)


async def get_latest_report_for_run(
    db: AsyncSession, *, analysis_run_id: UUID, principal: CurrentPrincipal
) -> Report | None:
    """The most recent saved report of one analysis run, if the caller may read it."""
    result = await db.execute(
        select(ReportRecord)
        .where(ReportRecord.analysis_run_id == analysis_run_id)
        .order_by(ReportRecord.created_at.desc(), ReportRecord.id.desc())
        .limit(1)
    )
    row = result.scalars().first()
    if row is None:
        return None
    await require_object_access(db, case_id=row.case_id, principal=principal, action=Action.READ)
    return await _row_to_report(row)


async def _row_to_report(row: ReportRecord) -> Report:
    """Rehydrate a saved report from its stored payload, preserving its digest.

    The payload is the authority. Rebuilding from current evidence would
    let a report be presented under a digest that no longer describes its
    content, which is exactly the failure the digest exists to prevent.
    """
    if not row.payload:
        raise ReportIntegrityError("Saved report has no stored payload")
    try:
        report = Report.model_validate(row.payload)
    except Exception as exc:  # noqa: BLE001 - any malformed payload is integrity failure
        logger.error(
            "saved_report_payload_invalid",
            report_id=row.report_id,
            error=type(exc).__name__,
        )
        raise ReportIntegrityError("Saved report payload is not valid") from None

    if report.report_id != row.report_id or report.schema_version != row.schema_version:
        raise ReportIntegrityError("Saved report identity does not match its row")
    if report_digest(report) != row.digest:
        logger.error(
            "saved_report_digest_mismatch",
            report_id=row.report_id,
            recorded=row.digest,
            computed=report_digest(report),
        )
        raise ReportIntegrityError("Saved report payload does not match its digest")

    return report.model_copy(
        update={
            "digest": row.digest,
            "export_id": row.export_id,
            "export_at": row.export_at.isoformat() if row.export_at else None,
        }
    )


def _missing_artifact() -> ReportArtifact:
    return ReportArtifact(
        artifact_id="",
        object_id=None,
        original_filename="",
        sha256="",
        size_bytes=0,
        mime_type=None,
        source="",
        status="",
        acquired_at="",
        acquired_by="",
    )


async def get_report_row(db: AsyncSession, *, report_id: str) -> ReportRecord | None:
    """One report row by its public id, with no authorization decision made."""
    result = await db.execute(
        select(ReportRecord).where(ReportRecord.report_id == report_id).limit(1)
    )
    return result.scalars().first()


async def require_report_row(
    db: AsyncSession, *, report_id: str, principal: CurrentPrincipal
) -> ReportRecord:
    """One report row the caller may read, or a 404 indistinguishable from absent."""
    row = await get_report_row(db, report_id=report_id)
    if row is None:
        raise ResourceNotFoundError("Report not found")
    await require_object_access(db, case_id=row.case_id, principal=principal, action=Action.READ)
    return row


async def get_report_row_for_case(
    db: AsyncSession,
    *,
    report_id: str,
    case_id: UUID,
    principal: CurrentPrincipal,
) -> ReportRecord:
    """A report row that must belong to the named case.

    Naming both ids makes a nested id from another case a 404 even when the
    caller may read both cases: the path says where the record is expected.
    """
    row = await require_report_row(db, report_id=report_id, principal=principal)
    if row.case_id != case_id:
        raise ResourceNotFoundError("Report not found")
    return row


async def list_report_rows_for_case(
    db: AsyncSession,
    *,
    case_id: UUID,
    principal: CurrentPrincipal,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[ReportRecord], int]:
    """The reports of one case, newest first, and the matching total."""
    await require_object_access(db, case_id=case_id, principal=principal, action=Action.READ)
    base = select(ReportRecord).where(ReportRecord.case_id == case_id)
    total = await db.scalar(select(func.count()).select_from(base.subquery()))
    result = await db.execute(
        base.order_by(ReportRecord.created_at.desc(), ReportRecord.report_id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(result.scalars().all()), int(total or 0)


async def list_report_rows_for_run(
    db: AsyncSession,
    *,
    analysis_run_id: UUID,
    principal: CurrentPrincipal,
) -> list[ReportRecord]:
    """All saved reports of one analysis run, newest first."""
    run = await db.get(AnalysisRun, analysis_run_id)
    if run is None:
        raise ResourceNotFoundError("Analysis run not found")
    await require_object_access(db, case_id=run.case_id, principal=principal, action=Action.READ)
    result = await db.execute(
        select(ReportRecord)
        .where(ReportRecord.analysis_run_id == analysis_run_id)
        .order_by(ReportRecord.created_at.desc(), ReportRecord.report_id.desc())
    )
    return list(result.scalars().all())


async def rehydrate_report(row: ReportRecord) -> Report:
    """The public parser for a saved report row (used by exports and briefs)."""
    return await _row_to_report(row)


__all__ = [
    "ReportIntegrityError",
    "build_report",
    "get_report",
    "get_latest_report_for_run",
    "get_report_row",
    "get_report_row_for_case",
    "require_report_row",
    "list_report_rows_for_case",
    "list_report_rows_for_run",
    "rehydrate_report",
    "MAX_FINDINGS_IN_REPORT",
    "MAX_NODES_IN_REPORT",
    "MAX_EDGES_IN_REPORT",
]
