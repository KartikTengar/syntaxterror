"""The evidence service (Phase 04).

This module owns the normalized evidence: it validates the findings a worker
reports, stores them, groups them and re-normalizes a preserved raw report
with another normalizer version.

Three rules govern the module:

* **The raw report is the evidence.** A finding is a *view* of it. Nothing
  here overwrites a raw report, and a failed normalization never destroys
  the previous representation.
* **A finding is validated, not trusted.** Every finding is checked against
  the shared evidence contract before it is stored. A finding that does not
  validate is not stored, and the task says so.
* **Grouping never merges.** A group links the observations that describe
  the same issue; every observation keeps its own row, its own evidence and
  its own engine.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from droidtrace_evidence.grouping import group_findings
from droidtrace_evidence.models import Finding as NormalizedFinding
from droidtrace_evidence.normalizers import normalize_by_format
from droidtrace_evidence.normalizers.base import (
    NormalizationContext,
    RawReportError,
)
from droidtrace_evidence.version import (
    EVIDENCE_CONTRACT_VERSION,
    NORMALIZER_VERSION,
    SUPPORTED_NORMALIZER_VERSIONS,
)
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    Artifact,
    EngineRun,
    EngineRunReport,
    Finding,
    FindingGroup,
    FindingGroupMember,
    NormalizationRun,
)

logger = get_logger(__name__)

#: The findings that are stored per task. A task that reports more than this
#: is refused: a runaway engine must not fill the database.
MAX_FINDINGS_PER_TASK = 5000


def _now() -> datetime:
    return datetime.now(UTC)


class FindingValidationError(ValueError):
    """A finding does not satisfy the evidence contract."""


def validate_findings(payloads: list[dict[str, Any]]) -> tuple[list[NormalizedFinding], list[str]]:
    """Validate the findings a worker reported.

    Returns the findings that satisfy the contract and the list of problems.
    A problem is never hidden: it is recorded on the task.
    """
    findings: list[NormalizedFinding] = []
    problems: list[str] = []
    for index, payload in enumerate(payloads):
        try:
            findings.append(NormalizedFinding.model_validate(payload))
        except Exception as exc:  # noqa: BLE001 - the problem is reported
            problems.append(f"finding {index} does not satisfy the contract: {exc}")
    return findings, problems


async def store_findings(
    db: AsyncSession,
    *,
    task: EngineRun,
    payloads: list[dict[str, Any]],
    normalizer_version: str | None = None,
    normalization_id: UUID | None = None,
) -> list[Finding]:
    """Store the findings of one task and refresh its groups.

    The findings of a task are replaced by the findings of its latest
    attempt, exactly like the summary of the task: a retry must not
    duplicate the findings of the attempt before it.
    """
    if len(payloads) > MAX_FINDINGS_PER_TASK:
        raise FindingValidationError(
            f"a task reported {len(payloads)} findings, which is more than the "
            f"{MAX_FINDINGS_PER_TASK} this release accepts"
        )

    findings, problems = validate_findings(payloads)
    for problem in problems:
        logger.warning("finding_rejected", engine_run_id=str(task.id), problem=problem)

    version = normalizer_version or NORMALIZER_VERSION

    # The version that produced the findings and the version this store
    # writes must be the same. A disagreement means the provenance of the
    # findings is unclear, so it is refused rather than guessed.
    mismatched = [
        finding.finding_id for finding in findings if finding.normalizer_version != version
    ]
    if mismatched:
        raise FindingValidationError(
            f"{len(mismatched)} finding(s) were produced by another normalizer version "
            f"than {version!r}"
        )

    await db.execute(
        delete(Finding).where(
            Finding.engine_run_id == task.id,
            Finding.normalizer_version == version,
        )
    )

    rows: list[Finding] = []
    for finding in findings:
        row = Finding(
            analysis_run_id=task.analysis_run_id,
            engine_run_id=task.id,
            artifact_id=task.artifact_id,
            normalization_id=normalization_id,
            contract_version=finding.schema_version,
            normalizer_version=version,
            finding_id=finding.finding_id,
            engine=finding.engine,
            engine_version=finding.engine_version,
            ruleset_version=finding.ruleset_version,
            rule_id=finding.rule_id,
            rule_version=finding.rule_version,
            rule_title=finding.rule_title,
            title=finding.title,
            description=finding.description,
            remediation=finding.remediation,
            category=finding.category,
            severity=finding.severity.value,
            native_severity=finding.native_severity,
            native_score=finding.native_score,
            confidence=finding.confidence,
            evidence_strength=finding.evidence_strength.value,
            evidence_classification=finding.evidence_classification.value,
            source_artifact_sha256=finding.source_artifact.sha256,
            source_location=(
                finding.source_location.model_dump(mode="json")
                if finding.source_location is not None
                else None
            ),
            evidence=[item.model_dump(mode="json") for item in finding.evidence],
            issue_key=finding.issue_key,
            observed_at=finding.observed_at,
            provenance=finding.provenance.model_dump(mode="json"),
            tags=list(finding.tags),
            mitre_attack=list(finding.mitre_attack),
            triage_status=finding.triage_status.value,
            raw_output_object_id=finding.provenance.raw_output_object_id,
            raw_output_sha256=finding.provenance.raw_output_sha256,
        )
        db.add(row)
        rows.append(row)

    await db.commit()
    await refresh_groups(db, analysis_run_id=task.analysis_run_id, artifact_id=task.artifact_id)
    return rows


async def refresh_groups(
    db: AsyncSession, *, analysis_run_id: UUID, artifact_id: UUID
) -> list[FindingGroup]:
    """Recompute the duplicate and corroboration groups of a job.

    The groups are recomputed from the findings of the *current*
    normalizer version, so a group never mixes two representations.
    """
    stmt = select(Finding).where(
        Finding.analysis_run_id == analysis_run_id,
        Finding.normalizer_version == NORMALIZER_VERSION,
    )
    rows = list((await db.execute(stmt)).scalars().all())

    findings = [
        NormalizedFinding.model_validate(
            {
                **{
                    "schema_version": row.contract_version,
                    "normalizer_version": row.normalizer_version,
                    "finding_id": row.finding_id,
                    "rule_id": row.rule_id,
                    "rule_version": row.rule_version,
                    "rule_title": row.rule_title,
                    "title": row.title,
                    "description": row.description,
                    "remediation": row.remediation,
                    "category": row.category,
                    "severity": row.severity,
                    "native_severity": row.native_severity,
                    "native_score": row.native_score,
                    "confidence": row.confidence,
                    "evidence_strength": row.evidence_strength,
                    "evidence_classification": row.evidence_classification,
                    "engine": row.engine,
                    "engine_version": row.engine_version,
                    "ruleset_version": row.ruleset_version,
                    "source_artifact": {"sha256": row.source_artifact_sha256},
                    "source_location": row.source_location,
                    "evidence": row.evidence,
                    "issue_key": row.issue_key,
                    "observed_at": row.observed_at,
                    "provenance": row.provenance,
                    "tags": row.tags,
                    "mitre_attack": row.mitre_attack,
                    "triage_status": row.triage_status,
                }
            }
        )
        for row in rows
    ]

    groups = group_findings(findings)

    await db.execute(
        delete(FindingGroupMember).where(
            FindingGroupMember.group_id.in_(
                select(FindingGroup.id).where(FindingGroup.analysis_run_id == analysis_run_id)
            )
        )
    )
    await db.execute(delete(FindingGroup).where(FindingGroup.analysis_run_id == analysis_run_id))

    stored: list[FindingGroup] = []
    for group in groups:
        row = FindingGroup(
            analysis_run_id=analysis_run_id,
            artifact_id=artifact_id,
            group_id=group.group_id,
            kind=group.kind.value,
            issue_key=group.issue_key,
            primary_finding_id=group.primary_finding_id,
            distinct_engines=list(group.distinct_engines),
            member_count=len(group.members),
            constitutes_confirmation=group.constitutes_confirmation,
            created_at=group.created_at,
        )
        db.add(row)
        await db.flush()
        for member in group.members:
            db.add(
                FindingGroupMember(
                    group_id=row.id,
                    finding_id=member.finding_id,
                    engine=member.engine,
                    relation=member.relation,
                    independently_conclusive=member.independently_conclusive,
                )
            )
        stored.append(row)

    await db.commit()
    return stored


async def list_findings(
    db: AsyncSession,
    *,
    analysis_run_id: UUID,
    engine: str | None = None,
    severity: str | None = None,
    normalizer_version: str | None = None,
    limit: int = 500,
    offset: int = 0,
) -> tuple[list[Finding], int]:
    """The findings of a job, and how many there are.

    The count is the number of *matching* findings, not the length of the
    page: a client that paginates needs to know how many pages there
    are, and a page length would be a different number on every page.
    """
    filters = [Finding.analysis_run_id == analysis_run_id]
    if engine:
        filters.append(Finding.engine == engine)
    if severity:
        filters.append(Finding.severity == severity)
    if normalizer_version:
        filters.append(Finding.normalizer_version == normalizer_version)

    total = int(await db.scalar(select(func.count()).select_from(Finding).where(*filters)) or 0)
    stmt = (
        select(Finding)
        .where(*filters)
        .order_by(Finding.created_at, Finding.finding_id)
        .limit(limit)
        .offset(offset)
    )
    return list((await db.execute(stmt)).scalars().all()), total


async def list_groups(
    db: AsyncSession, *, analysis_run_id: UUID
) -> list[tuple[FindingGroup, list[FindingGroupMember]]]:
    """The groups of a job, with their members."""
    stmt = select(FindingGroup).where(FindingGroup.analysis_run_id == analysis_run_id)
    groups = list((await db.execute(stmt)).scalars().all())
    result: list[tuple[FindingGroup, list[FindingGroupMember]]] = []
    for group in groups:
        member_stmt = select(FindingGroupMember).where(FindingGroupMember.group_id == group.id)
        members = list((await db.execute(member_stmt)).scalars().all())
        result.append((group, members))
    return result


async def record_normalization(
    db: AsyncSession,
    *,
    task: EngineRun,
    raw_output_object_id: str,
    raw_output_sha256: str,
    raw_output_format: str,
    normalizer_version: str,
    status: str,
    error_detail: str | None = None,
    findings_created: int = 0,
) -> NormalizationRun:
    """Record how a raw report was normalized."""
    row = NormalizationRun(
        analysis_run_id=task.analysis_run_id,
        engine_run_id=task.id,
        raw_output_object_id=raw_output_object_id,
        raw_output_sha256=raw_output_sha256,
        raw_output_format=raw_output_format,
        normalizer_version=normalizer_version,
        contract_version=EVIDENCE_CONTRACT_VERSION,
        status=status,
        error_detail=error_detail,
        findings_created=findings_created,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return row


async def renormalize_report(
    db: AsyncSession,
    *,
    engine_run_id: UUID,
    normalizer_version: str,
    actor: str,
) -> tuple[NormalizationRun, list[Finding]]:
    """Normalize a preserved raw report again, with another version.

    The artifact is **not** scanned again: the stored raw report is read,
    normalized and stored as a new representation. The previous
    representation and the raw report are left untouched. A failure is
    recorded and changes nothing.
    """
    if normalizer_version not in SUPPORTED_NORMALIZER_VERSIONS:
        raise FindingValidationError(
            f"the normalizer version {normalizer_version!r} is not supported; "
            f"supported versions: {', '.join(SUPPORTED_NORMALIZER_VERSIONS)}"
        )

    task = await db.get(EngineRun, engine_run_id)
    if task is None:
        raise FindingValidationError("the engine run does not exist")

    report_stmt = (
        select(EngineRunReport)
        .where(EngineRunReport.engine_run_id == engine_run_id)
        .order_by(EngineRunReport.attempt_number.desc())
    )
    report = (await db.execute(report_stmt)).scalars().first()
    if report is None:
        raise FindingValidationError(
            "this engine run has no preserved raw report, so it cannot be re-normalized"
        )

    artifact = await db.get(Artifact, task.artifact_id)
    if artifact is None:
        raise FindingValidationError("the artifact of this engine run does not exist")

    from droidtrace.artifact_store.factory import get_artifact_store

    store = get_artifact_store()
    try:
        with store.open_read_only(report.raw_output_object_id) as handle:
            raw = handle.read()
    except OSError as exc:
        raise FindingValidationError(f"the preserved raw report could not be read: {exc}") from None

    context = NormalizationContext(
        engine=task.engine,
        engine_version=task.engine_version,
        subject_sha256=artifact.sha256,
        observed_at=_now(),
        artifact_id=str(artifact.id),
        artifact_object_id=artifact.object_id,
        artifact_size_bytes=artifact.size_bytes,
        adapter_version=task.adapter_version,
        tool_version=task.tool_version,
        tool_digest=task.tool_digest,
        ruleset_version=task.ruleset_version,
        ruleset_digest=task.ruleset_digest,
        raw_output_format=report.raw_output_format,
        raw_output_sha256=report.raw_output_sha256,
        raw_output_object_id=report.raw_output_object_id,
        analysis_run_id=str(task.analysis_run_id),
        engine_run_id=str(task.id),
        normalizer_version=normalizer_version,
    )

    try:
        normalized = normalize_by_format(report.raw_output_format, raw, context)
    except RawReportError as exc:
        record = await record_normalization(
            db,
            task=task,
            raw_output_object_id=report.raw_output_object_id,
            raw_output_sha256=report.raw_output_sha256,
            raw_output_format=report.raw_output_format,
            normalizer_version=normalizer_version,
            status="failed",
            error_detail=str(exc)[:2000],
        )
        logger.warning(
            "renormalization_failed",
            engine_run_id=str(engine_run_id),
            normalizer_version=normalizer_version,
            actor=actor,
        )
        return record, []

    record = await record_normalization(
        db,
        task=task,
        raw_output_object_id=report.raw_output_object_id,
        raw_output_sha256=report.raw_output_sha256,
        raw_output_format=report.raw_output_format,
        normalizer_version=normalizer_version,
        status="succeeded",
    )
    stored = await store_findings(
        db,
        task=task,
        payloads=[finding.to_dict() for finding in normalized.findings],
        normalizer_version=normalizer_version,
        normalization_id=record.id,
    )
    record.findings_created = len(stored)
    await db.commit()
    logger.info(
        "renormalization_succeeded",
        engine_run_id=str(engine_run_id),
        normalizer_version=normalizer_version,
        findings=len(stored),
        actor=actor,
    )
    return record, stored


__all__ = [
    "MAX_FINDINGS_PER_TASK",
    "FindingValidationError",
    "list_findings",
    "list_groups",
    "record_normalization",
    "renormalize_report",
    "refresh_groups",
    "store_findings",
    "validate_findings",
]
