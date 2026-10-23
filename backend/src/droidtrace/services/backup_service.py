"""Backup and restore service (Phase 02).

A backup bundle is a self-contained directory:

    <backup_root>/<backup_id>/
        manifest.json      # case, artifacts, audit events and every digest
        objects/<sha256>   # artifact bytes, one file per distinct digest

The bundle never contains absolute storage paths: the artifact bytes are
addressed by digest inside the bundle, so a bundle can be moved to another
machine and restored there.

Restoring verifies every digest *independently* (the bytes are re-hashed and
compared with the digest recorded in the manifest and in the database), then
recreates the case, its artifacts and its audit trail, and finally verifies the
reconstructed case again through the artifact store.
"""

import base64
import hashlib
import json
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, LargeBinary, Uuid, select
from sqlalchemy.ext.asyncio import AsyncSession

from droidtrace.artifact_store.interface import ArtifactStore, generate_object_id
from droidtrace.core.logging import get_logger
from droidtrace.db.models import (
    AIBrief,
    AnalysisRun,
    ApkComparison,
    Artifact,
    ArtifactSource,
    ArtifactStatus,
    AuditAction,
    AuditEvent,
    Case,
    CoverageResult,
    DataTombstone,
    EngineRun,
    EngineRunAttempt,
    EngineRunReport,
    Finding,
    FindingDisposition,
    FindingGroup,
    FindingGroupMember,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    IntelProviderQuery,
    JobStateTransition,
    NormalizationRun,
    OpacityResult,
    ReportRecord,
    ScoreContribution,
    TriageScore,
)

logger = get_logger(__name__)

BACKUP_SCHEMA_VERSION = "1.1"
_MANIFEST_NAME = "manifest.json"
_OBJECTS_DIR = "objects"


class BackupError(Exception):
    """Raised when a backup bundle is missing, malformed or fails verification."""


class TombstonedRestoreError(BackupError):
    """The bundle predates a deliberate, permanent deletion."""


@dataclass(frozen=True)
class BackupManifest:
    """Summary of a created backup bundle."""

    backup_id: str
    case_id: str
    artifact_count: int
    total_size_bytes: int
    manifest_sha256: str
    created_at: datetime
    schema_version: str = BACKUP_SCHEMA_VERSION
    record_count: int = 0


@dataclass(frozen=True)
class BackupVerification:
    """Result of verifying a backup bundle without restoring it."""

    backup_id: str
    case_id: str
    artifact_count: int
    verified: bool
    failures: tuple[str, ...] = ()
    record_count: int = 0


def _bundle_dir(backup_root: Path, backup_id: str) -> Path:
    return backup_root / backup_id


def _canonical_json(payload: Any) -> bytes:
    """Stable JSON encoding, so the manifest digest is reproducible."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _case_payload(case: Case) -> dict[str, Any]:
    return {
        "id": str(case.id),
        "name": case.name,
        "description": case.description,
        "created_at": case.created_at.isoformat() if case.created_at else None,
        "updated_at": case.updated_at.isoformat() if case.updated_at else None,
        "deleted_at": case.deleted_at.isoformat() if case.deleted_at else None,
        "retention_policy": case.retention_policy,
        "legal_hold": case.legal_hold,
        "tags": list(case.tags or []),
        # The owner travels with the bundle: a restore that dropped it
        # would hand the case to whoever happened to restore it.
        "created_by": case.created_by,
    }


def _artifact_payload(artifact: Artifact) -> dict[str, Any]:
    """Artifact metadata for the manifest.

    ``storage_path`` is deliberately excluded: absolute storage locations must
    not leak into a portable backup (Phase 02 guardrail).
    """
    source = (
        artifact.source.value
        if isinstance(artifact.source, ArtifactSource)
        else str(artifact.source)
    )
    status = (
        artifact.status.value
        if isinstance(artifact.status, ArtifactStatus)
        else str(artifact.status)
    )
    return {
        "id": str(artifact.id),
        "object_id": artifact.object_id,
        "sha256": artifact.sha256,
        "size_bytes": artifact.size_bytes,
        "mime_type": artifact.mime_type,
        "original_filename": artifact.original_filename,
        "source": source,
        "status": status,
        "acquired_at": artifact.acquired_at.isoformat() if artifact.acquired_at else None,
        "acquired_by": artifact.acquired_by,
        "parent_object_id": artifact.parent_object_id,
        "transform": artifact.transform,
        "validation_warnings": list(artifact.validation_warnings or []),
        "storage_backend": artifact.storage_backend,
    }


def _audit_payload(event: AuditEvent) -> dict[str, Any]:
    action = event.action.value if hasattr(event.action, "value") else str(event.action)
    return {
        "id": str(event.id),
        "case_id": str(event.case_id) if event.case_id else None,
        "artifact_id": str(event.artifact_id) if event.artifact_id else None,
        "action": action,
        "actor": event.actor,
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        "details": dict(event.details or {}),
        "previous_state": event.previous_state,
        "new_state": event.new_state,
        "ip_address": event.ip_address,
        "user_agent": event.user_agent,
    }


_RECORD_MODELS: tuple[type[Any], ...] = (
    AnalysisRun,
    EngineRun,
    EngineRunAttempt,
    NormalizationRun,
    EngineRunReport,
    Finding,
    FindingGroup,
    FindingGroupMember,
    FindingDisposition,
    JobStateTransition,
    GraphSnapshot,
    GraphNode,
    GraphEdge,
    ApkComparison,
    TriageScore,
    ScoreContribution,
    OpacityResult,
    CoverageResult,
    ReportRecord,
    AIBrief,
    IntelProviderQuery,
)


def _jsonable(value: Any) -> Any:
    """A portable JSON value for a database column."""
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return {"__base64__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return value


def _row_payload(instance: Any) -> dict[str, Any]:
    """Serialize one ORM row without relationships or storage paths."""
    return {
        column.key: _jsonable(getattr(instance, column.key))
        for column in instance.__table__.columns
    }


def _record_scope(case_id: UUID) -> dict[type[Any], Any]:
    """The query filter for every case-scoped derived table.

    The filters are explicit rather than inferred from relationships so a new
    table is a visible addition here, and a missing table cannot silently make
    a backup look complete.
    """
    analysis_ids = select(AnalysisRun.id).where(AnalysisRun.case_id == case_id)
    engine_ids = select(EngineRun.id).where(EngineRun.analysis_run_id.in_(analysis_ids))
    group_ids = select(FindingGroup.id).where(FindingGroup.analysis_run_id.in_(analysis_ids))
    return {
        AnalysisRun: AnalysisRun.case_id == case_id,
        EngineRun: EngineRun.analysis_run_id.in_(analysis_ids),
        EngineRunAttempt: EngineRunAttempt.engine_run_id.in_(engine_ids),
        NormalizationRun: NormalizationRun.analysis_run_id.in_(analysis_ids),
        EngineRunReport: EngineRunReport.analysis_run_id.in_(analysis_ids),
        Finding: Finding.analysis_run_id.in_(analysis_ids),
        FindingGroup: FindingGroup.analysis_run_id.in_(analysis_ids),
        FindingGroupMember: FindingGroupMember.group_id.in_(group_ids),
        FindingDisposition: FindingDisposition.case_id == case_id,
        JobStateTransition: (
            JobStateTransition.analysis_run_id.in_(analysis_ids)
            | JobStateTransition.engine_run_id.in_(engine_ids)
        ),
        GraphSnapshot: GraphSnapshot.case_id == case_id,
        GraphNode: GraphNode.case_id == case_id,
        GraphEdge: GraphEdge.case_id == case_id,
        ApkComparison: ApkComparison.case_id == case_id,
        TriageScore: TriageScore.case_id == case_id,
        ScoreContribution: ScoreContribution.case_id == case_id,
        OpacityResult: OpacityResult.case_id == case_id,
        CoverageResult: CoverageResult.case_id == case_id,
        ReportRecord: ReportRecord.case_id == case_id,
        AIBrief: AIBrief.case_id == case_id,
        IntelProviderQuery: IntelProviderQuery.case_id == case_id,
    }


async def _collect_records(db: AsyncSession, case_id: UUID) -> dict[str, list[dict[str, Any]]]:
    records: dict[str, list[dict[str, Any]]] = {}
    for model in _RECORD_MODELS:
        stmt = (
            select(model)
            .where(_record_scope(case_id)[model])
            .order_by(*model.__table__.primary_key.columns)
        )
        rows = list((await db.execute(stmt)).scalars().all())
        records[model.__tablename__] = [_row_payload(row) for row in rows]
    return records


def _decode_value(column: Any, value: Any) -> Any:
    """Turn a manifest value back into what SQLAlchemy expects for a column."""
    if value is None:
        return None
    if isinstance(value, dict) and "__base64__" in value:
        return base64.b64decode(str(value["__base64__"]))
    column_type = column.type
    if isinstance(column_type, Uuid):
        return UUID(str(value))
    if isinstance(column_type, DateTime):
        return datetime.fromisoformat(str(value))
    if isinstance(column_type, LargeBinary) and isinstance(value, str):
        return base64.b64decode(value)
    enum_class = getattr(column_type, "enum_class", None)
    if enum_class is not None:
        try:
            return enum_class(value)
        except ValueError:
            return value
    return value


async def _restore_records(db: AsyncSession, records: dict[str, Any]) -> int:
    """Insert the case-scoped derived rows in foreign-key order.

    The rows are inserted through the ORM table mapping, with values converted
    from their portable JSON representation. Existing rows are left untouched:
    a restore is additive and never overwrites evidence that is already there.
    """
    restored = 0
    for model in _RECORD_MODELS:
        table_name = model.__tablename__
        row_payloads = records.get(table_name, [])
        if not isinstance(row_payloads, list):
            raise BackupError(f"Backup record section {table_name!r} is not a list")
        for payload in row_payloads:
            if not isinstance(payload, dict):
                raise BackupError(f"Backup record in {table_name!r} is malformed")
            primary_keys = list(model.__table__.primary_key.columns)
            if not primary_keys:
                raise BackupError(f"Backup model {table_name!r} has no primary key")
            pk_values = {
                column.key: _decode_value(column, payload.get(column.key))
                for column in primary_keys
            }
            existing = await db.get(
                model,
                tuple(pk_values.values()) if len(pk_values) > 1 else next(iter(pk_values.values())),
            )
            if existing is not None:
                continue
            columns = {column.key: column for column in model.__table__.columns}
            values: dict[str, Any] = {}
            for key, value in payload.items():
                column = columns.get(key)
                if column is None:
                    continue
                values[key] = _decode_value(column, value)
            db.add(model(**values))
            restored += 1
        await db.flush()
    return restored


async def _verify_records(db: AsyncSession, records: dict[str, Any]) -> None:
    """Every row written into the manifest must be present after restore."""
    model_by_table = {model.__tablename__: model for model in _RECORD_MODELS}
    for table_name, row_payloads in records.items():
        model = model_by_table.get(table_name)
        if model is None:
            raise BackupError(f"Backup contains an unsupported record section: {table_name}")
        for payload in row_payloads:
            primary_keys = list(model.__table__.primary_key.columns)
            values = tuple(
                _decode_value(column, payload.get(column.key)) for column in primary_keys
            )
            key = values if len(values) > 1 else values[0]
            if await db.get(model, key) is None:
                raise BackupError(
                    f"Restored record {table_name}/{key!r} is missing after the restore"
                )


async def create_backup(
    db: AsyncSession,
    case_id: UUID,
    backup_root: Path,
    artifact_store: ArtifactStore,
) -> BackupManifest:
    """Create a backup bundle of a case and return its manifest summary."""
    case = await db.get(Case, case_id)
    if case is None:
        raise BackupError("Case not found")

    artifacts = list(
        (await db.execute(select(Artifact).where(Artifact.case_id == case_id))).scalars().all()
    )
    events = list(
        (await db.execute(select(AuditEvent).where(AuditEvent.case_id == case_id))).scalars().all()
    )
    records = await _collect_records(db, case_id)

    backup_id = uuid4().hex
    bundle = _bundle_dir(backup_root, backup_id)
    objects_dir = bundle / _OBJECTS_DIR
    backup_root.mkdir(parents=True, exist_ok=True)
    objects_dir.mkdir(parents=True, exist_ok=True)

    for artifact in artifacts:
        target_path = objects_dir / artifact.sha256
        if not target_path.exists():
            # Copy through the store's read interface so the backup works for
            # every adapter, not only the local filesystem one.
            with artifact_store.open_read_only(artifact.object_id) as source:
                with target_path.open("wb") as target:
                    shutil.copyfileobj(source, target)
            # A backup that contains the wrong bytes is worse than no backup.
            copied_digest = _sha256_file(target_path)
            if copied_digest != artifact.sha256:
                target_path.unlink(missing_ok=True)
                raise BackupError(
                    f"Artifact {artifact.object_id} failed verification while backing up: "
                    f"expected {artifact.sha256}, got {copied_digest}"
                )

    payload: dict[str, Any] = {
        "schema_version": BACKUP_SCHEMA_VERSION,
        "backup_id": backup_id,
        "created_at": datetime.now(UTC).isoformat(),
        "case": _case_payload(case),
        "artifacts": [_artifact_payload(a) for a in artifacts],
        "audit_events": [_audit_payload(e) for e in events],
        # Derived rows are included so a restore does not resurrect artifacts
        # without the reports, findings, graph snapshots and provenance that
        # explain them. Provider cache ciphertext is deliberately excluded:
        # it is not evidence and its encryption key is deployment-local.
        "records": records,
    }
    manifest_sha256 = hashlib.sha256(_canonical_json(payload)).hexdigest()
    payload["manifest_sha256"] = manifest_sha256

    manifest_path = bundle / _MANIFEST_NAME
    manifest_path.write_bytes(_canonical_json(payload))

    logger.info(
        "case_backup_created",
        backup_id=backup_id,
        case_id=str(case_id),
        artifacts=len(artifacts),
        manifest_sha256=manifest_sha256,
    )

    return BackupManifest(
        backup_id=backup_id,
        case_id=str(case_id),
        artifact_count=len(artifacts),
        total_size_bytes=sum(a.size_bytes for a in artifacts),
        manifest_sha256=manifest_sha256,
        created_at=datetime.now(UTC),
        record_count=sum(len(rows) for rows in records.values()),
    )


def load_manifest(backup_root: Path, backup_id: str) -> dict[str, Any]:
    """Read a bundle manifest."""
    manifest_path = _bundle_dir(backup_root, backup_id) / _MANIFEST_NAME
    if not manifest_path.exists():
        raise BackupError(f"Backup not found: {backup_id}")
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BackupError(f"Backup manifest is not valid JSON: {backup_id}") from exc
    if not isinstance(payload, dict):
        raise BackupError(f"Backup manifest is malformed: {backup_id}")
    return payload


def verify_backup(backup_root: Path, backup_id: str) -> BackupVerification:
    """Verify a bundle independently: manifest digest and every artifact digest."""
    manifest = load_manifest(backup_root, backup_id)
    bundle = _bundle_dir(backup_root, backup_id)
    objects_dir = bundle / _OBJECTS_DIR

    failures: list[str] = []

    recorded = manifest.get("manifest_sha256")
    payload = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    recomputed = hashlib.sha256(_canonical_json(payload)).hexdigest()
    if recorded != recomputed:
        failures.append("manifest_sha256 mismatch")

    artifacts = manifest.get("artifacts", [])
    for artifact in artifacts:
        digest = artifact["sha256"]
        object_path = objects_dir / digest
        if not object_path.exists():
            failures.append(f"missing object {digest}")
            continue
        actual = _sha256_file(object_path)
        if actual != digest:
            failures.append(f"digest mismatch for {digest}")

    records = manifest.get("records", {})
    record_count = 0
    if isinstance(records, dict):
        record_count = sum(len(rows) for rows in records.values() if isinstance(rows, list))
    else:
        failures.append("records section is malformed")

    return BackupVerification(
        backup_id=backup_id,
        case_id=str(manifest.get("case", {}).get("id", "")),
        artifact_count=len(artifacts),
        verified=not failures,
        failures=tuple(failures),
        record_count=record_count,
    )


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


async def restore_backup(
    db: AsyncSession,
    backup_root: Path,
    backup_id: str,
    artifact_store: ArtifactStore,
) -> Case:
    """Restore a case, its artifacts and its audit trail from a bundle.

    Every artifact digest is verified before anything is written. The case is
    then reconstructed in the database and the bytes are committed back into
    the artifact store, where they are verified once more.
    """
    manifest = load_manifest(backup_root, backup_id)
    bundle = _bundle_dir(backup_root, backup_id)
    objects_dir = bundle / _OBJECTS_DIR

    artifacts = manifest.get("artifacts", [])
    for artifact in artifacts:
        digest = artifact["sha256"]
        object_path = objects_dir / digest
        if not object_path.exists():
            raise BackupError(f"Backup {backup_id} is incomplete: missing object {digest}")
        actual = _sha256_file(object_path)
        if actual != digest:
            raise BackupError(f"Backup {backup_id} failed verification for object {digest}")

    case_payload = manifest.get("case", {})
    case_id = UUID(case_payload["id"])

    # A tombstone outlives the case row. Restoring a bundle that predates a
    # deliberate destruction would resurrect exactly the data that was
    # destroyed, so the restore is refused rather than silently skipped.
    case_tombstone = (
        await db.execute(
            select(DataTombstone)
            .where(
                DataTombstone.object_type == "case",
                DataTombstone.object_id == str(case_id),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if case_tombstone is not None:
        raise TombstonedRestoreError(
            f"Case {case_id} was permanently deleted and is tombstoned; "
            "the backup cannot be restored."
        )
    object_ids = [str(item.get("object_id")) for item in artifacts if item.get("object_id")]
    if object_ids:
        artifact_tombstone = (
            await db.execute(
                select(DataTombstone)
                .where(
                    DataTombstone.object_type == "artifact",
                    DataTombstone.object_id.in_(object_ids),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if artifact_tombstone is not None:
            raise TombstonedRestoreError(
                "The backup contains an artifact that was permanently deleted "
                "and is tombstoned; the backup cannot be restored."
            )

    case = await db.get(Case, case_id)
    if case is None:
        case = Case(
            id=case_id,
            name=case_payload.get("name") or "restored case",
            description=case_payload.get("description"),
            retention_policy=case_payload.get("retention_policy"),
            legal_hold=bool(case_payload.get("legal_hold")),
            tags=list(case_payload.get("tags") or []),
            created_by=case_payload.get("created_by") or "local-user",
        )
        created_at = _parse_datetime(case_payload.get("created_at"))
        if created_at:
            case.created_at = created_at
        updated_at = _parse_datetime(case_payload.get("updated_at"))
        if updated_at:
            case.updated_at = updated_at
        deleted_at = _parse_datetime(case_payload.get("deleted_at"))
        if deleted_at:
            case.deleted_at = deleted_at
        db.add(case)
        await db.flush()

    for artifact_payload in artifacts:
        existing = (
            (
                await db.execute(
                    select(Artifact).where(Artifact.object_id == artifact_payload["object_id"])
                )
            )
            .scalars()
            .first()
        )
        if existing is not None:
            continue

        digest = artifact_payload["sha256"]
        source_path = objects_dir / digest
        object_id = artifact_payload.get("object_id") or generate_object_id()

        committed = _commit_bytes(
            artifact_store,
            object_id=object_id,
            source_path=source_path,
            expected_sha256=digest,
            metadata=artifact_payload,
        )

        source = artifact_payload.get("source", ArtifactSource.UPLOAD.value)
        status = artifact_payload.get("status", ArtifactStatus.COMMITTED.value)
        artifact = Artifact(
            id=UUID(artifact_payload["id"]),
            case_id=case_id,
            object_id=committed.object_id,
            sha256=committed.sha256,
            size_bytes=committed.size_bytes,
            mime_type=artifact_payload.get("mime_type"),
            original_filename=artifact_payload.get("original_filename") or "",
            source=ArtifactSource(source)
            if source in {s.value for s in ArtifactSource}
            else ArtifactSource.UPLOAD,
            status=ArtifactStatus(status)
            if status in {s.value for s in ArtifactStatus}
            else ArtifactStatus.COMMITTED,
            acquired_at=_parse_datetime(artifact_payload.get("acquired_at")) or datetime.now(UTC),
            acquired_by=artifact_payload.get("acquired_by") or "restore",
            parent_object_id=artifact_payload.get("parent_object_id"),
            transform=artifact_payload.get("transform"),
            validation_warnings=list(artifact_payload.get("validation_warnings") or []),
            storage_backend=artifact_payload.get("storage_backend") or "local",
        )
        db.add(artifact)

    records = manifest.get("records", {})
    if records and not isinstance(records, dict):
        raise BackupError(f"Backup {backup_id} has a malformed records section")
    if records:
        restored_records = await _restore_records(db, records)
    else:
        restored_records = 0

    for event_payload in manifest.get("audit_events", []):
        event_id = UUID(event_payload["id"])
        existing_event = await db.get(AuditEvent, event_id)
        if existing_event is not None:
            continue
        action = event_payload.get("action", "case_update")
        artifact_ref = event_payload.get("artifact_id")
        db.add(
            AuditEvent(
                id=event_id,
                case_id=case_id,
                artifact_id=UUID(artifact_ref) if artifact_ref else None,
                action=AuditAction(action)
                if action in {a.value for a in AuditAction}
                else AuditAction.CASE_UPDATE,
                actor=event_payload.get("actor") or "restore",
                timestamp=_parse_datetime(event_payload.get("timestamp")) or datetime.now(UTC),
                details=dict(event_payload.get("details") or {}),
                previous_state=event_payload.get("previous_state"),
                new_state=event_payload.get("new_state"),
                ip_address=event_payload.get("ip_address"),
                user_agent=event_payload.get("user_agent"),
            )
        )

    await db.commit()
    await db.refresh(case)

    # The reconstructed case must verify end to end: every record named by
    # the manifest, and every artifact digest, is checked after commit.
    if records:
        await _verify_records(db, records)

    for artifact_payload in artifacts:
        if not artifact_store.verify_integrity(artifact_payload["object_id"]):
            raise BackupError(
                f"Restored artifact {artifact_payload['object_id']} failed integrity verification"
            )

    logger.info(
        "case_backup_restored",
        backup_id=backup_id,
        case_id=str(case_id),
        artifacts=len(artifacts),
        records=restored_records,
    )

    return case


def _commit_bytes(
    artifact_store: ArtifactStore,
    object_id: str,
    source_path: Path,
    expected_sha256: str,
    metadata: dict[str, Any],
) -> Any:
    """Commit bytes from a bundle into the artifact store."""
    from droidtrace.artifact_store.interface import ArtifactMetadata

    hint = ArtifactMetadata(
        object_id=object_id,
        sha256=expected_sha256,
        size_bytes=source_path.stat().st_size,
        mime_type=metadata.get("mime_type"),
        original_filename=metadata.get("original_filename") or "",
        acquired_at=_parse_datetime(metadata.get("acquired_at")) or datetime.now(UTC),
        acquired_by=metadata.get("acquired_by") or "restore",
        source=metadata.get("source") or "import",
        parent_object_id=metadata.get("parent_object_id"),
        transform=metadata.get("transform"),
        validation_warnings=tuple(metadata.get("validation_warnings") or []),
    )
    staged = artifact_store.stage(hint)
    with source_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            staged.stream.write(chunk)
    staged.stream.close()
    return artifact_store.commit(staged.staging_id, expected_sha256)
